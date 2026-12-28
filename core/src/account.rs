//! Signing in to Apple and getting a signer for this account, through isideload.
//!
//! The password is passed straight to isideload, which sends it (as an SRP proof, not in the clear) to
//! Apple through the anisette server. Nothing here stores or logs it, and the installer installs no
//! tracing subscriber, so isideload's own logging goes nowhere.
use isideload::{
    auth::apple_account::AppleAccount,
    dev::{certificates::{CertificatesApi, DevelopmentCertificate}, developer_session::DeveloperSession, teams::TeamsApi},
    sideload::{builder::MaxCertsBehavior, sideloader::Sideloader, SideloaderBuilder},
    util::callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
};
use serde::Serialize;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub use isideload::auth::apple_account::{TwoFactorCallbackParams as TwoFactorPrompt, TwoFactorCallbackResponse as TwoFactorReply};
pub use isideload::util::callbacks::TwoFactorCallback;
pub use rootcause::Report;

use crate::identity::{self, Client, Signing};
use crate::storage::{self, SecretStorage};
use isideload::util::storage::SideloadingStorage;
use sha2::{Digest, Sha256};

/// The name Apple lists our signing certificate under in the account. Also how we recognise certificates
/// we may revoke ourselves (see `only_ours`).
pub const MACHINE_NAME: &str = "Nuvio Z Installer";

pub type Signer = Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>;

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum SignInErrorKind {
    /// Apple -80045, "This action cannot be completed at this time": Apple refusing sideloading tools.
    Refused,
    WrongPassword,
    Locked,
    WrongCode,
    /// The anisette server or Apple answered 503.
    ServerUnavailable,
    /// A free account allows only a few development certificates and they are all in use by other tools.
    CertificateLimit,
    /// Apple -22410 "This action could not be completed. Try again.": usually a stale sign-in identity on this
    /// device; resetting the sign-in data and signing in again clears it.
    TryAgain,
    /// Apple no longer accepts this device's saved sign-in identity: -29004 "possible environment mismatch", or a 503
    /// from Apple's own sign-in address (see `identity::refused`).
    /// A sign-in with a person there makes a new one by itself; this is what is left when that didn't help either.
    IdentityRejected,
    /// The app was signed with another Apple Account (team) than the one signed in now.
    OtherAccount,
    /// The certificate this copy was signed with is gone from the account: only signing it again helps.
    NeedsRepair,
    /// An unattended refresh (Shortcuts, background) reached Apple's two-factor prompt, which only a person
    /// can answer: renew once by hand from inside the app.
    CodeNeeded,
    Network,
    Cancelled,
    Other,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SignInError {
    pub kind: SignInErrorKind,
    /// Apple's own error code, when there is one.
    pub code: Option<i64>,
    /// The innermost cause, one line, for the screen.
    pub summary: String,
    /// The technical text, for Help's diagnostics. Never contains the password.
    pub detail: String,
}

/// isideload's reports put each cause on a line starting with "●"; the last one is where it really failed.
fn innermost(text: &str) -> String {
    text.lines().filter_map(|l| l.trim().strip_prefix('●')).map(str::trim).last()
        .unwrap_or_else(|| text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or(""))
        .to_string()
}

/// Apple's code from isideload's "Auth error <code>: <message>" or "Developer error <code>: <message>".
fn apple_code(text: &str) -> Option<i64> {
    for marker in ["Auth error ", "Developer error "] {
        if let Some(rest) = text.split(marker).nth(1) {
            let digits: String = rest.chars().take_while(|c| *c == '-' || c.is_ascii_digit()).collect();
            if let Ok(code) = digits.parse() {
                return Some(code);
            }
        }
    }
    None
}

/// Best effort: the codes are the ones sideloading tools report for these cases, and the text checks catch
/// the same failures when Apple or the anisette server words them differently. Anything else is `Other`,
/// shown with Apple's own message.
pub fn classify(text: &str) -> SignInError {
    let code = apple_code(text);
    let lower = text.to_lowercase();
    let kind = match code {
        Some(-80045) => SignInErrorKind::Refused,
        // From 2026-12-26 Apple also said it to every account, known or not, when the request didn't name the app it
        // came from. The first step carries no password, so there it can't mean a wrong one: blame Apple, not the person.
        _ if identity::refused_unseen(text) => SignInErrorKind::Refused,
        // -20970 "Your account information was entered incorrectly": seen from Apple on 2026-10-17 for an unknown account.
        Some(-20101) | Some(-22406) | Some(-20970) => SignInErrorKind::WrongPassword,
        Some(-20209) => SignInErrorKind::Locked,
        Some(-21669) => SignInErrorKind::WrongCode,
        Some(7460) => SignInErrorKind::CertificateLimit,
        // -22410 seen from Apple on 2026-10-17 on a friend's first sign-in; -22411/-22421 are its neighbours
        // that other tools report with the same "try again" wording.
        Some(-22410) | Some(-22411) | Some(-22421) => SignInErrorKind::TryAgain,
        Some(-29004) => SignInErrorKind::IdentityRejected,
        _ if identity::refused(text) => SignInErrorKind::IdentityRejected,
        _ if lower.contains("cannot be completed at this time") => SignInErrorKind::Refused,
        _ if lower.contains("could not be completed") && lower.contains("try again") => SignInErrorKind::TryAgain,
        _ if ["502", "503", "504", "bad gateway", "service temporarily unavailable", "gateway timeout"].iter().any(|s| lower.contains(s)) => SignInErrorKind::ServerUnavailable,
        _ if lower.contains("maximum number of certificates") || lower.contains("already have a current") => SignInErrorKind::CertificateLimit,
        _ if lower.contains("abort") => SignInErrorKind::Cancelled,
        _ if ["dns error", "error sending request", "tcp connect error", "connection refused", "timed out"].iter().any(|s| lower.contains(s)) => SignInErrorKind::Network,
        _ => SignInErrorKind::Other,
    };
    SignInError { kind, code, summary: innermost(text), detail: text.to_string() }
}

impl SignInError {
    /// Our own finding rather than Apple's: the summary is written for the person.
    pub fn new(kind: SignInErrorKind, summary: impl Into<String>) -> Self {
        let summary = summary.into();
        SignInError { kind, code: None, detail: summary.clone(), summary }
    }
}

/// The anisette identity and the signing key, in the system keychain (see `storage`).
fn storage() -> Box<SecretStorage> {
    Box::new(SecretStorage::new())
}

/// One of the account's signing certificates, as the person is shown it when the account is full.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CertificateChoice {
    pub serial: String,
    /// The tool that made it, as Apple records it ("SideStore", "iloader", "AltStore", ours…).
    pub made_by: Option<String>,
    pub name: Option<String>,
    pub expires: Option<String>,
    /// How many active certificates Apple allows this account, as Apple reports it.
    pub limit: Option<i64>,
}

/// Asked when the account is out of certificates and none of them is ours: returns the serials to revoke,
/// or `None` to give up. Free accounts cannot revoke on developer.apple.com, so this is the only place to.
pub type ChooseCertificates = Arc<dyn Fn(Vec<CertificateChoice>) -> Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>> + Send + Sync>;

/// Certificates this installer made; revoking these never breaks another tool's apps.
pub fn ours(certs: &[DevelopmentCertificate]) -> Vec<String> {
    certs.iter()
        .filter(|c| c.machine_name.as_deref() == Some(MACHINE_NAME))
        .filter_map(|c| c.serial_number.clone())
        .collect()
}

pub fn choices(certs: &[DevelopmentCertificate]) -> Vec<CertificateChoice> {
    certs.iter().filter_map(|c| Some(CertificateChoice {
        serial: c.serial_number.clone()?,
        made_by: c.machine_name.clone(),
        name: c.name.clone(),
        expires: c.expiration_date.as_ref().map(|d| d.to_xml_format()),
        limit: c.certificate_type.as_ref().and_then(|t| t.max_active_certs),
    })).collect()
}

/// At the certificate limit: revoke our own old certificates without asking; otherwise ask the person which
/// of the other tools' certificates to revoke (that stops the apps it signed until that tool signs them again).
fn when_full(choose: Option<ChooseCertificates>) -> MaxCertsCallbackBox {
    Box::new(move |certs: Vec<DevelopmentCertificate>| {
        let choose = choose.clone();
        Box::pin(async move {
            let mine = ours(&certs);
            if !mine.is_empty() {
                return Ok(Some(mine));
            }
            let Some(choose) = choose else { return Ok(None) };
            Ok(choose(choices(&certs)).await.filter(|picked| !picked.is_empty()))
        })
    })
}

/// Connects to `server`. Nothing about the account has been sent at this point, so moving to the next server never
/// becomes a second sign-in attempt at Apple.
async fn account_via(email: &str, server: &str, client: &Client) -> Result<AppleAccount, SignInError> {
    let provider = identity::provider(storage(), server, client).map_err(|e| classify(&format!("{e}")))?;
    AppleAccount::builder(email).anisette_provider(provider).build().await.map_err(|e| classify(&format!("{server}: {e}")))
}

/// What to do after a failed login through `server`.
#[derive(Debug, PartialEq)]
enum AfterFailure {
    /// Same server again, once: a brand-new sign-in identity is often refused with -22421/-22410 on its first login,
    /// at Apple's initial request (before the password is checked; a made-up account gets the same answer), and the
    /// next login with that identity, now provisioned, goes through. Seen 2026-10-18.
    RetrySame,
    /// The sign-in server itself failed (5xx) before Apple saw anything: the next server.
    NextServer,
    /// Apple refused the saved identity itself (-29004), again before the password is checked: make a new one. Only
    /// with a person there, because Apple then asks for a code.
    NewIdentity,
    GiveUp,
}

fn after_failure(e: &SignInError, server: &str, retried: bool, unattended: bool) -> AfterFailure {
    let host = server.trim_start_matches("https://");
    match e.kind {
        SignInErrorKind::TryAgain if !retried => AfterFailure::RetrySame,
        SignInErrorKind::ServerUnavailable if e.detail.contains(host) => AfterFailure::NextServer,
        // -80045 depends on the anisette server's client identity, and Apple refuses it before the password is
        // checked, so another server can't lock the account.
        SignInErrorKind::Refused => AfterFailure::NextServer,
        SignInErrorKind::IdentityRejected if !unattended => AfterFailure::NewIdentity,
        _ => AfterFailure::GiveUp,
    }
}

/// Signs in and returns a signer for the account's (only, or first) team. Moves down the server list when one is not
/// answering, retries a first-login -22421/-22410 once, and replaces an identity Apple refuses (see `AfterFailure`).
pub async fn sign_in<C: TwoFactorCallback + Clone>(email: &str, password: &str, two_factor: C, choose: Option<ChooseCertificates>) -> Result<Signer, SignInError> {
    sign_in_with(email, password, two_factor, choose, false).await
}

/// What the last sign-in on this device used, for the reports: `{ server, newIdentity, ok }`.
pub fn last_sign_in() -> Option<String> {
    SecretStorage::new().retrieve(storage::LAST_SIGN_IN).ok().flatten()
}

fn identity_fingerprint() -> Option<String> {
    identity::saved(&SecretStorage::new()).map(|d| hex::encode(Sha256::digest(&d)))
}

/// `sign_in`, keeping this device's anisette identity on the server that made it (see `identity::server_order`).
pub async fn sign_in_with<C: TwoFactorCallback + Clone>(email: &str, password: &str, two_factor: C, choose: Option<ChooseCertificates>, unattended: bool) -> Result<Signer, SignInError> {
    let signing = Signing::current().await;
    let store = SecretStorage::new();
    let pinned = store.retrieve(identity::SERVER).ok().flatten().filter(|s| s.starts_with("https://"));
    let before = identity_fingerprint();
    // A new identity always ends at Apple's code: don't send one to somebody who isn't looking.
    if unattended && before.is_none() {
        return Err(SignInError::new(SignInErrorKind::CodeNeeded, "Apple needs a code for this device again. Renew once by hand."));
    }
    let order = identity::server_order(&signing.servers, pinned.as_deref(), before.is_some(), unattended);
    let mut used = None;
    let result = sign_in_on(email, password, &order, &signing.client, two_factor, choose, unattended, &mut used).await;
    // Remembered either way: a sign-in that made a new identity and then stopped at Apple's code still made it here.
    if let Some(server) = used {
        let new_identity = identity_fingerprint() != before;
        if new_identity || pinned.as_deref() != Some(server.as_str()) {
            let _ = store.store(identity::SERVER, &server);
        }
        let _ = store.store(storage::LAST_SIGN_IN, &serde_json::json!({
            "server": server, "newIdentity": new_identity, "ok": result.is_ok(), "unattended": unattended,
        }).to_string());
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn sign_in_on<C: TwoFactorCallback + Clone>(email: &str, password: &str, servers: &[String], client: &Client, two_factor: C, choose: Option<ChooseCertificates>, unattended: bool, used: &mut Option<String>) -> Result<Signer, SignInError> {
    let email = email.trim().to_lowercase();
    let mut last = None;
    let mut retried = false;
    let mut waits = identity::WAITS.iter();
    let mut index = 0;
    let mut account = loop {
        let Some(server) = servers.get(index) else {
            return Err(last.unwrap_or_else(|| classify("no anisette server answered")));
        };
        *used = Some(server.clone());
        let had_identity = identity::exists(&SecretStorage::new());
        let mut account = match account_via(&email, server, client).await {
            Ok(account) => account,
            Err(e) => {
                last = Some(e);
                index += 1;
                continue;
            }
        };
        match account.login(password, two_factor.clone()).await {
            Ok(()) => break account,
            Err(e) => {
                let mut e = classify(&format!("{e}"));
                if identity::turned_away(&e.detail) {
                    // Now and then Apple says this to an identity it takes the next second. The account was not looked at.
                    if let Some(wait) = waits.next() {
                        tokio::time::sleep(std::time::Duration::from_secs(*wait)).await;
                        last = Some(e);
                        continue;
                    }
                    if !identity::apple_answers(client).await {
                        e.kind = SignInErrorKind::ServerUnavailable;
                        return Err(e);
                    }
                }
                match after_failure(&e, server, retried, unattended) {
                    AfterFailure::RetrySame => {
                        retried = true;
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    AfterFailure::NextServer => index += 1,
                    AfterFailure::NewIdentity => {
                        identity::reset(&SecretStorage::new()).map_err(|e| classify(&format!("{e}")))?;
                        waits = identity::WAITS.iter();
                        // Refused although it was made a moment ago: this server's identities don't work today.
                        if !had_identity {
                            index += 1;
                        }
                    }
                    AfterFailure::GiveUp => {
                        // Nobody is there to type the code a new identity needs: ask for one renewal by hand.
                        if e.kind == SignInErrorKind::IdentityRejected {
                            e.kind = SignInErrorKind::CodeNeeded;
                        }
                        return Err(e);
                    }
                }
                last = Some(e);
            }
        }
    };
    let mut session = DeveloperSession::from_account(&mut account).await.map_err(|e| classify(&format!("{e}")))?;
    // Only when something will be signed: a plain renewal uses no certificate.
    let machine = match &choose {
        Some(_) => certificate_name(&mut session, &email).await,
        None => None,
    };
    Ok(SideloaderBuilder::new(session, email)
        .machine_name(machine.unwrap_or_else(|| MACHINE_NAME.to_string()))
        .storage(storage())
        .max_certs_behavior(MaxCertsBehavior::Prompt(when_full(choose)))
        .build())
}

/// Under which name Apple lists the certificate made with this device's key. isideload only finds a certificate again
/// under the name it was made with, and a copy repaired from an Android phone was signed under that installer's own
/// name: without this, its next update asks Apple for one more certificate, which a free account may not have left.
async fn certificate_name(session: &mut DeveloperSession, email: &str) -> Option<String> {
    let key = storage::private_key(email)?;
    let team = session.list_teams().await.ok()?.into_iter().next()?;
    let certs = session.list_ios_certs(&team).await.ok()?;
    certs.iter()
        .find(|c| c.cert_content.as_ref().is_some_and(|der| certificate_matches_key(der.as_ref(), &key)))
        .and_then(|c| c.machine_name.clone())
}

/// Whether a certificate (DER) was made with this private key (PKCS#8 DER): it carries the key's public half.
pub fn certificate_matches_key(certificate: &[u8], key: &[u8]) -> bool {
    use rsa::{pkcs1::EncodeRsaPublicKey, pkcs8::DecodePrivateKey, RsaPrivateKey};
    let Ok(public) = RsaPrivateKey::from_pkcs8_der(key).map(|k| k.to_public_key()) else { return false };
    let Ok(public) = public.to_pkcs1_der() else { return false };
    certificate.windows(public.as_bytes().len()).any(|w| w == public.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_apple_codes() {
        assert_eq!(apple_code("Auth error -80045: This action cannot be completed at this time."), Some(-80045));
        assert_eq!(apple_code("Failed to log in\nCaused by: Developer error 7460: You already have a current certificate"), Some(7460));
        assert_eq!(apple_code("no code here"), None);
    }

    #[test]
    fn classifies_the_errors_people_actually_hit() {
        assert_eq!(classify("Auth error -80045: This action cannot be completed at this time.").kind, SignInErrorKind::Refused);
        assert_eq!(classify("Auth error -20101: Your Apple Account or password was incorrect.").kind, SignInErrorKind::WrongPassword);
        assert_eq!(classify("Auth error -21669: Incorrect verification code.").kind, SignInErrorKind::WrongCode);
        assert_eq!(classify("Auth error -20970: Your account information was entered incorrectly.").kind, SignInErrorKind::WrongPassword);
        assert_eq!(classify(" ● GrandSlam error during initial login request\n │\n ● Auth error -20970: Your account information was entered incorrectly.").kind, SignInErrorKind::Refused);
        assert_eq!(classify("anisette server returned an error: HTTP status server error (503 Service Temporarily Unavailable)").kind, SignInErrorKind::ServerUnavailable);
        assert_eq!(classify("Developer error 7460: You already have a current iOS Development certificate").kind, SignInErrorKind::CertificateLimit);
        assert_eq!(classify("something new").kind, SignInErrorKind::Other);
        let e = classify("Auth error -22410: This action could not be completed. Try again.");
        assert_eq!((e.kind, e.code), (SignInErrorKind::TryAgain, Some(-22410)));
        assert_eq!(classify("This action could not be completed. Try again.").kind, SignInErrorKind::TryAgain);
    }

    #[test]
    fn keeps_the_code_and_detail() {
        let e = classify("Auth error -20209: This Apple Account has been locked for security reasons.");
        assert_eq!((e.kind, e.code), (SignInErrorKind::Locked, Some(-20209)));
        assert!(e.detail.contains("locked"));
    }

    fn cert(serial: &str, machine: &str) -> DevelopmentCertificate {
        serde_json::from_value(serde_json::json!({ "serialNumber": serial, "machineName": machine, "name": "iOS Development" })).unwrap()
    }

    #[test]
    fn only_our_own_certificates_are_revoked_without_asking() {
        let certs = vec![cert("A1", "SideStore"), cert("B2", MACHINE_NAME), cert("C3", "iloader")];
        assert_eq!(ours(&certs), vec!["B2".to_string()]);
        assert!(ours(&certs[..1]).is_empty());
        let shown = choices(&certs);
        assert_eq!(shown.len(), 3);
        assert_eq!(shown[0].made_by.as_deref(), Some("SideStore"));
    }

    #[test]
    fn retries_a_first_try_again_once_and_skips_a_broken_server() {
        let try_again = classify("Auth error -22421: This action could not be completed. Try again.");
        assert_eq!(after_failure(&try_again, "https://ani.jkcoxson.com", false, false), AfterFailure::RetrySame);
        assert_eq!(after_failure(&try_again, "https://ani.jkcoxson.com", true, false), AfterFailure::GiveUp);
        let refused = classify("-80045 This action cannot be completed at this time.");
        assert_eq!(refused.kind, SignInErrorKind::Refused);
        assert_eq!(after_failure(&refused, "https://new.ani.sidestore.io", false, false), AfterFailure::NextServer);
        let busy = classify(" ● HTTP status server error (502 Bad Gateway) for url (https://mac-ani.jkcoxson.com/v3/client_info)");
        assert_eq!(after_failure(&busy, "https://mac-ani.jkcoxson.com", false, false), AfterFailure::NextServer);
        // Apple's own 503 (not the sign-in server's) is not retried elsewhere: Apple has seen the attempt.
        assert_eq!(after_failure(&busy, "https://ani2.stikstore.app", false, false), AfterFailure::GiveUp);
        let wrong = classify("Auth error -20101: Your Apple Account or password was incorrect.");
        assert_eq!(after_failure(&wrong, "https://ani.jkcoxson.com", false, false), AfterFailure::GiveUp);
    }

    #[test]
    fn a_refused_identity_is_replaced_only_with_a_person_there() {
        let mismatch = classify("Auth error -29004: This action could not be completed due to possible environment mismatch.");
        assert_eq!((mismatch.kind, mismatch.code), (SignInErrorKind::IdentityRejected, Some(-29004)));
        assert_eq!(after_failure(&mismatch, "https://ani.iloader.app", false, false), AfterFailure::NewIdentity);
        assert_eq!(after_failure(&mismatch, "https://ani.iloader.app", false, true), AfterFailure::GiveUp);
        // Apple's own 503 is the same refusal; the anisette server's 503 is not.
        assert_eq!(classify("HTTP status server error (503 Service Temporarily Unavailable) for url (https://gsa.apple.com/grandslam/GsService2)").kind, SignInErrorKind::IdentityRejected);
        assert_eq!(classify("HTTP status server error (503 Service Temporarily Unavailable) for url (https://mac-ani.jkcoxson.com/v3/get_headers)").kind, SignInErrorKind::ServerUnavailable);
    }

    #[test]
    fn a_failing_sign_in_server_is_busy_not_offline() {
        let report = " ● Failed to get anisette client info
 ├ apple_account.rs:164
 │
 ● HTTP status server error (502 Bad Gateway) for url (https://mac-ani.jkcoxson.com/v3/client_info)
 ╰ mod.rs:131";
        let e = classify(report);
        assert_eq!(e.kind, SignInErrorKind::ServerUnavailable);
        assert_eq!(e.summary, "HTTP status server error (502 Bad Gateway) for url (https://mac-ani.jkcoxson.com/v3/client_info)");
        assert_eq!(classify("Failed to connect to lockdown: device locked").kind, SignInErrorKind::Other);
    }
}
