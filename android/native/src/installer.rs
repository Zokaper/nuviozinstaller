//! Direct Android install proof, using the desktop installer's exact isideload/idevice pins.
//! No credentials, certificate material, phone identity or raw SDK errors enter diagnostics.
use crate::pairing::{Failure, Store};
use idevice::{IdeviceService, provider::IdeviceProvider};
use isideload::{
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{
        certificates::{CertificatesApi, DevelopmentCertificate}, developer_session::DeveloperSession,
        devices::DevicesApi, teams::TeamsApi,
    },
    sideload::{SideloaderBuilder, builder::MaxCertsBehavior, sideloader::Sideloader},
    util::{callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox}, storage::SideloadingStorage},
};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JCharArray, JObject, JString, JValue},
};
use rootcause::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::oneshot;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosted_entry_accepts_only_this_repositorys_pinned_downloads() {
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ok = format!(r#"{{"schema":1,"stable":{{"url":"https://github.com/Zokaper/nuvio-z/releases/download/1/a.ipa","sha256":"{sha}"}}}}"#);
        assert_eq!(hosted_entry(&ok, false).unwrap().1, sha);
        assert!(hosted_entry(&ok, true).is_none());
        assert!(hosted_entry(&ok.replace("Zokaper/nuvio-z", "someone/else"), false).is_none());
        assert!(hosted_entry(&ok.replace(sha, "abc"), false).is_none());
        assert!(hosted_entry(&ok.replace(r#""schema":1"#, r#""schema":2"#), false).is_none());
    }

    #[test]
    fn failures_map_to_the_shared_ui_error_kinds() {
        for (text, kind) in [
            ("Apple rejected the account/password; enter it again directly in the app", "wrongPassword"),
            ("Apple rejected the verification code", "wrongCode"),
            ("Apple refused this anisette identity; retry with the next configured server", "refused"),
            ("Apple certificate limit; no certificate was revoked without an explicit choice", "certificateLimit"),
            ("Operation cancelled; no automatic certificate revocation", "cancelled"),
        ] {
            assert_eq!(error_kind(text), kind);
        }
    }

    #[test]
    fn sdk_errors_never_echo_credentials_or_private_material() {
        for text in [
            "request failed for account private@example.invalid password example-secret",
            "unknown error: private@example.invalid example-secret private-key-marker",
        ] {
            let (_, safe) = safe_failure("signing", text);
            assert!(!safe.contains("private@example.invalid"));
            assert!(!safe.contains("example-secret"));
            assert!(!safe.contains("private-key-marker"));
        }
    }
}
/// The hosted build list desktop reads too (core/src/nuvio.rs): which stable and Debug IPA to install.
const CONFIG_URL: &str = "https://raw.githubusercontent.com/Zokaper/nuvio-z/main/distribution/ios-installer/nuvio.json";
/// The only place a hosted entry may point at.
const ALLOWED_DOWNLOADS: &str = "https://github.com/Zokaper/nuvio-z/releases/download/";
const STABLE_BUNDLE: &str = "com.nuvio.app.z";
const DEBUG_BUNDLE: &str = "com.nuvio.app.z.debug";
#[derive(Clone)]
pub struct SigningStorage {
    vm: Arc<JavaVM>,
    object: GlobalRef,
}
impl SigningStorage {
    fn call<T>(
        &self,
        f: impl FnOnce(&mut JNIEnv, &JObject) -> Result<T, jni::errors::Error>,
    ) -> Result<T, rootcause::Report> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| report!("Android storage thread unavailable"))?;
        let result = f(&mut env, self.object.as_obj());
        if result.is_err() {
            let _ = env.exception_clear();
        }
        result.map_err(|_| {
            report!("Encrypted Android signing storage unavailable; no secret details logged")
        })
    }
}
impl SideloadingStorage for SigningStorage {
    fn store_data(&self, key: &str, value: &[u8]) -> Result<(), rootcause::Report> {
        self.call(|env, obj| {
            let key = env.new_string(key)?;
            let bytes = env.byte_array_from_slice(value)?;
            env.call_method(
                obj,
                "putSecret",
                "(Ljava/lang/String;[B)V",
                &[JValue::Object(&key), JValue::Object(&bytes)],
            )?;
            Ok(())
        })
    }
    fn retrieve_data(&self, key: &str) -> Result<Option<Vec<u8>>, rootcause::Report> {
        self.call(|env, obj| {
            let key = env.new_string(key)?;
            let bytes = env
                .call_method(
                    obj,
                    "getSecret",
                    "(Ljava/lang/String;)[B",
                    &[JValue::Object(&key)],
                )?
                .l()?;
            if bytes.is_null() {
                Ok(None)
            } else {
                env.convert_byte_array(JByteArray::from(bytes)).map(Some)
            }
        })
    }
    fn store(&self, key: &str, value: &str) -> Result<(), rootcause::Report> {
        self.store_data(key, value.as_bytes())
    }
    fn retrieve(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        Ok(self
            .retrieve_data(key)?
            .map(|v| String::from_utf8_lossy(&v).into_owned()))
    }
    fn delete(&self, key: &str) -> Result<bool, rootcause::Report> {
        let existed = self.retrieve_data(key)?.is_some();
        self.call(|env, obj| {
            let key = env.new_string(key)?;
            env.call_method(
                obj,
                "deleteSecret",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&key)],
            )?;
            Ok(existed)
        })
    }
}

pub struct Request {
    email: Zeroizing<String>,
    password: Zeroizing<String>,
    cache: PathBuf,
    storage: SigningStorage,
    /// Nuvio Z Debug instead of Nuvio Z (the installer's hidden Debug switch).
    debug: bool,
    /// Repair: only over the copy already there, never a second one signed by another account next to it.
    repair: bool,
}
impl Request {
    pub fn from_java(env: &mut JNIEnv, object: JObject) -> Result<Self, Failure> {
        let email = env
            .get_field(&object, "email", "Ljava/lang/String;")
            .and_then(|v| v.l())
            .map_err(|_| ("install_input", "Account input unavailable"))?;
        let email: String = env
            .get_string(&JString::from(email))
            .map_err(|_| ("install_input", "Account input unavailable"))?
            .into();
        let cache = env
            .get_field(&object, "cacheDirectory", "Ljava/lang/String;")
            .and_then(|v| v.l())
            .map_err(|_| ("install_input", "Cache unavailable"))?;
        let cache: String = env
            .get_string(&JString::from(cache))
            .map_err(|_| ("install_input", "Cache unavailable"))?
            .into();
        let password = env
            .get_field(&object, "password", "[C")
            .and_then(|v| v.l())
            .map_err(|_| ("install_input", "Password input unavailable"))?;
        let password = JCharArray::from(password);
        let length = env
            .get_array_length(&password)
            .map_err(|_| ("install_input", "Password input unavailable"))?;
        let mut chars = vec![0u16; length as usize];
        env.get_char_array_region(&password, 0, &mut chars)
            .map_err(|_| ("install_input", "Password input unavailable"))?;
        let secret =
            String::from_utf16(&chars).map_err(|_| ("install_input", "Invalid password input"))?;
        chars.as_mut_slice().zeroize();
        let _ = env.set_char_array_region(&password, 0, &chars);
        let debug = env
            .get_field(&object, "debugBuild", "Z")
            .and_then(|v| v.z())
            .map_err(|_| ("install_input", "Build choice unavailable"))?;
        let repair = env
            .get_field(&object, "repair", "Z")
            .and_then(|v| v.z())
            .map_err(|_| ("install_input", "Repair choice unavailable"))?;
        let storage = env
            .get_field(&object, "signingStore", "Lcom/nuvio/usbprobe/PairingStore;")
            .and_then(|v| v.l())
            .map_err(|_| ("install_input", "Signing store unavailable"))?;
        let vm = env
            .get_java_vm()
            .map_err(|_| ("install_input", "Java VM unavailable"))?;
        let object = env
            .new_global_ref(storage)
            .map_err(|_| ("install_input", "Signing store unavailable"))?;
        let handoff_only = env
            .get_field(&object, "handoffOnly", "Z")
            .and_then(|v| v.z())
            .map_err(|_| ("install_input", "Request kind unavailable"))?;
        if !handoff_only && (email.trim().is_empty() || secret.is_empty()) {
            return Err((
                "install_input",
                "Enter account and password directly in the Android app",
            ));
        }
        Ok(Self {
            email: Zeroizing::new(email.trim().to_lowercase()),
            password: Zeroizing::new(secret),
            cache: cache.into(),
            storage: SigningStorage {
                vm: Arc::new(vm),
                object,
            },
            debug,
            repair,
        })
    }
}

struct CodePrompt {
    tx: oneshot::Sender<TwoFactorCallbackResponse>,
    sms: Option<u32>,
}
struct CertPrompt {
    id: u64,
    tx: oneshot::Sender<Option<Vec<String>>>,
    serials: Vec<String>,
    choices: Vec<String>,
    /// The same rows for the shared installer UI: { madeBy, expires }.
    certs: Vec<serde_json::Value>,
}
static CODE: Mutex<Option<CodePrompt>> = Mutex::new(None);
static CERTS: Mutex<Option<CertPrompt>> = Mutex::new(None);
static PROMPTS: AtomicU64 = AtomicU64::new(0);
pub fn certificate_choices() -> String {
    CERTS
        .lock()
        .ok()
        .and_then(|p| {
            p.as_ref()
                .map(|p| serde_json::json!({"id":p.id,"choices":p.choices,"certs":p.certs}).to_string())
        })
        .unwrap_or_default()
}
pub fn answer(value: &str) -> bool {
    if value == "abort" || value.starts_with("cert:") {
        if let Some(prompt) = CERTS.lock().unwrap().take() {
            // "cert:0" or "cert:0,2": the rows to revoke, by position.
            let picked: Option<Vec<String>> = value.strip_prefix("cert:").and_then(|v| {
                v.split(',')
                    .map(|i| i.parse::<usize>().ok().and_then(|i| prompt.serials.get(i).cloned()))
                    .collect()
            });
            return prompt.tx.send(picked.filter(|p| !p.is_empty())).is_ok();
        }
    }
    let Some(prompt) = CODE.lock().unwrap().take() else {
        return false;
    };
    let reply = match value {
        "devices" => TwoFactorCallbackResponse::SendToDevices,
        "sms" => match prompt.sms {
            Some(id) => TwoFactorCallbackResponse::SendSms(id),
            None => {
                *CODE.lock().unwrap() = Some(prompt);
                return false;
            }
        },
        "resend" => TwoFactorCallbackResponse::ResendCode,
        "abort" => TwoFactorCallbackResponse::Abort,
        code if code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit()) => {
            TwoFactorCallbackResponse::SubmitCode(code.into())
        }
        _ => {
            *CODE.lock().unwrap() = Some(prompt);
            return false;
        }
    };
    prompt.tx.send(reply).is_ok()
}
struct PromptGuard;
impl Drop for PromptGuard {
    fn drop(&mut self) {
        CODE.lock().unwrap().take();
        CERTS.lock().unwrap().take();
    }
}
fn status(stage: &str, text: impl AsRef<str>) {
    #[cfg(target_os = "android")]
    crate::android::notice(stage, text.as_ref());
    #[cfg(not(target_os = "android"))]
    let _ = (stage, text);
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn safe_failure(stage: &'static str, error: impl std::fmt::Display) -> Failure {
    let text = error.to_string().to_lowercase();
    let message = if crate::identity::refused(&text) {
        "Apple refused this device's sign-in identity; no attempt was made on the account"
    } else if crate::identity::refused_unseen(&text) {
        "Apple refused this anisette identity; retry with the next configured server"
    } else if text.contains("7460") || text.contains("certificate limit") {
        "Apple certificate limit; no certificate was revoked without an explicit choice"
    } else if text.contains("20101") || text.contains("20970") || text.contains("password") {
        "Apple rejected the account/password; enter it again directly in the app"
    } else if text.contains("21669") || text.contains("verification code") {
        "Apple rejected the verification code"
    } else if text.contains("80045") {
        "Apple refused this anisette identity; retry with the next configured server"
    } else if text.contains("applicationverificationfailed") {
        "iOS rejected application signature verification"
    } else if text.contains("locked") || text.contains("passwordprotected") {
        "Unlock the iPhone and retry"
    } else if text.contains("abort") || text.contains("cancel") {
        "Operation cancelled; no automatic certificate revocation"
    } else if text.contains("network") || text.contains("request") || text.contains("connect") {
        "Network/device request failed; check Android Internet and the unlocked USB-connected iPhone"
    } else {
        "Signing/install operation failed; sensitive SDK error details are withheld"
    };
    (stage, message)
}

/// The shared installer UI's sign-in error kind for one of `safe_failure`'s fixed messages.
pub fn error_kind(message: &str) -> &'static str {
    if message.contains("certificate limit") {
        "certificateLimit"
    } else if message.contains("account/password") {
        "wrongPassword"
    } else if message.contains("verification code") {
        "wrongCode"
    } else if message.contains("refused this anisette") {
        "refused"
    } else if message.contains("refused this device's sign-in identity") {
        "identityRejected"
    } else if message.contains("different Apple Account") {
        "otherAccount"
    } else if message.contains("cancelled") {
        "cancelled"
    } else if message.contains("Network/device request failed") {
        "network"
    } else if message.contains("No configured sign-in server") {
        "serverUnavailable"
    } else {
        "other"
    }
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReport {
    pub download_verified: bool,
    pub apple_authenticated: bool,
    pub app_installed: bool,
    pub pairing_handoff: bool,
    pub signing_key_handoff: bool,
    pub remote_pairing_handoff: bool,
    /// Set when the operation failed: `error_kind` of its message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<&'static str>,
    pub debug: bool,
}

/// The hosted entry for this build: only this repository's release downloads, pinned to a SHA-256.
fn hosted_entry(text: &str, debug: bool) -> Option<(String, String)> {
    let config: serde_json::Value = serde_json::from_str(text).ok()?;
    if config.get("schema")?.as_u64()? != 1 {
        return None;
    }
    let entry = config.get(if debug { "debug" } else { "stable" })?;
    let url = entry.get("url")?.as_str()?;
    let sha = entry.get("sha256")?.as_str()?.to_lowercase();
    let valid = url.starts_with(ALLOWED_DOWNLOADS)
        && url.ends_with(".ipa")
        && !url.contains("..")
        && sha.len() == 64
        && sha.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| (url.to_string(), sha))
}

async fn download(request: &Request) -> Result<PathBuf, Failure> {
    std::fs::create_dir_all(&request.cache)
        .map_err(|_| ("download", "Private cache unavailable"))?;
    status("download", "Finding the newest Nuvio Z: 0%");
    let client = reqwest::Client::builder()
        .user_agent("NuvioZ-Android-Installer")
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| safe_failure("download", e))?;
    let config = client
        .get(CONFIG_URL)
        .send()
        .await
        .map_err(|e| safe_failure("download", e))?
        .error_for_status()
        .map_err(|e| safe_failure("download", e))?
        .text()
        .await
        .map_err(|e| safe_failure("download", e))?;
    let (url, sha) = hosted_entry(&config, request.debug)
        .ok_or(("download", "No Nuvio Z build of this kind is published for direct install yet"))?;
    let path = request.cache.join(format!("NuvioZ-{}.ipa", &sha[..16]));
    if let Ok(bytes) = std::fs::read(&path) {
        if hex(&Sha256::digest(&bytes)) == sha {
            return Ok(path);
        }
    }
    // Each IPA is about 100 MB: keep only the one being installed.
    if let Ok(entries) = std::fs::read_dir(&request.cache) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("NuvioZ-") && entry.path() != path {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let mut response = client
        .get(&url)
        .send()
        .await
        .map_err(|e| safe_failure("download", e))?
        .error_for_status()
        .map_err(|e| safe_failure("download", e))?;
    let expected = response.content_length().filter(|n| *n > 0);
    let partial = path.with_extension("partial");
    let mut output = std::fs::File::create(&partial)
        .map_err(|_| ("download", "Cannot write private IPA cache"))?;
    let mut digest = Sha256::new();
    let mut total = 0u64;
    let mut last = u64::MAX;
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|e| safe_failure("download", e))?
    {
        use std::io::Write;
        total += bytes.len() as u64;
        if total > 300 * 1024 * 1024 {
            return Err(("download", "IPA exceeds download limit"));
        }
        digest.update(&bytes);
        output
            .write_all(&bytes)
            .map_err(|_| ("download", "IPA cache write failed"))?;
        let percent = expected.map(|n| (total * 100 / n).min(99)).unwrap_or(0);
        if percent != last {
            last = percent;
            status("download", format!("Downloading Nuvio Z: {percent}%"));
        }
    }
    if hex(&digest.finalize()) != sha {
        let _ = std::fs::remove_file(&partial);
        return Err((
            "download_checksum",
            "IPA SHA-256 mismatch; nothing was signed or installed",
        ));
    }
    output
        .sync_all()
        .map_err(|_| ("download", "IPA cache sync failed"))?;
    std::fs::rename(partial, &path).map_err(|_| ("download", "IPA cache finalization failed"))?;
    Ok(path)
}

type Signer = Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>;

/// The name desktop and the iPhone make their certificates under (core/src/account.rs, MACHINE_NAME).
const MACHINE_NAME: &str = "Nuvio Z Installer";
/// What this installer called its own up to 3.1.0-alpha.1. isideload only finds a certificate again under its name.
const OLD_MACHINE_NAME: &str = "Nuvio Z Android Installer experiment";

/// The old name while this phone's key still has a certificate under it, so a repair doesn't use up another one.
async fn certificate_name(session: &mut DeveloperSession, request: &Request) -> String {
    let had_key = request.storage
        .retrieve_data(&format!("{}/key", hex(&Sha256::digest(request.email.as_bytes()))))
        .ok().flatten().is_some();
    let old = async {
        let team = session.list_teams().await.ok()?.into_iter().next()?;
        let certs = session.list_ios_certs(&team).await.ok()?;
        certs.iter().any(|c| c.machine_name.as_deref() == Some(OLD_MACHINE_NAME)).then_some(())
    };
    if had_key && old.await.is_some() { OLD_MACHINE_NAME.into() } else { MACHINE_NAME.into() }
}

fn is_debug(id: &str) -> bool {
    id.to_lowercase().starts_with(DEBUG_BUNDLE)
}

fn is_stable(id: &str) -> bool {
    let id = id.to_lowercase();
    id == STABLE_BUNDLE || (id.starts_with(&format!("{STABLE_BUNDLE}.")) && !id.starts_with(DEBUG_BUNDLE))
}

/// The bundle ids of the apps on the iPhone.
async fn installed_apps(provider: &crate::pairing::IdentifiedProvider<'_>, stage: &'static str) -> Result<Vec<String>, Failure> {
    let apps = tokio::time::timeout(Duration::from_secs(20), async {
        let mut proxy = idevice::installation_proxy::InstallationProxyClient::connect(provider).await?;
        proxy.get_apps(Some("User"), None).await
    })
    .await
    .map_err(|_| (stage, "The iPhone didn't list its apps in time"))?
    .map_err(|e| safe_failure(stage, e))?;
    Ok(apps.keys().cloned().collect())
}

pub async fn perform(
    raw: &dyn IdeviceProvider,
    pair_store: &mut dyn Store,
    request: Request,
    report: &mut InstallReport,
) -> Result<(), Failure> {
    let _prompts = PromptGuard;
    report.debug = request.debug;
    crate::installer_vfs::configure(request.cache.clone());
    let provider = crate::pairing::saved_provider(raw, pair_store).await?;
    let mut last = None;
    // The same rules as desktop's core/src/account.rs: this device's identity stays on the server that made it, with
    // the client info it was made with, and one that Apple refuses is replaced.
    let signing = crate::identity::Signing::current().await;
    let pinned = request.storage.retrieve(crate::identity::SERVER).ok().flatten();
    let order = crate::identity::server_order(&signing.servers, pinned.as_deref(), crate::identity::exists(&request.storage), false);
    let mut signed_in = None;
    let mut index = 0;
    while let Some(server) = order.get(index) {
        index += 1;
        status(
            "apple_sign_in",
            "Connecting to Apple through the existing isideload sign-in flow",
        );
        let had_identity = crate::identity::exists(&request.storage);
        let anisette = crate::identity::provider(Box::new(request.storage.clone()), server, &signing.client)
            .map_err(|e| safe_failure("apple_sign_in", e))?;
        let mut account = match AppleAccount::builder(request.email.as_str())
            .anisette_provider(anisette)
            .build()
            .await
        {
            Ok(a) => a,
            Err(e) => {
                last = Some(safe_failure("apple_sign_in", e));
                continue;
            }
        };
        let callback = |params: TwoFactorCallbackParams| {
            Box::pin(async move {
                status(
                    "apple_two_factor",
                    "Enter the Apple verification code in this app, or choose Send code to devices / SMS",
                );
                let (tx, rx) = oneshot::channel();
                *CODE.lock().unwrap() = Some(CodePrompt {
                    tx,
                    sms: params.numbers.first().map(|n| n.id),
                });
                Ok::<_, rootcause::Report>(
                    tokio::time::timeout(Duration::from_secs(300), rx)
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or(TwoFactorCallbackResponse::Abort),
                )
            })
        };
        let mut retried = false;
        let mut waits = crate::identity::WAITS.iter();
        loop {
            match account.login(request.password.as_str(), callback).await {
                Ok(()) => {
                    let _ = request.storage.store(crate::identity::SERVER, server);
                    signed_in = Some(account);
                    break;
                }
                Err(e) => {
                    let details = e.to_string();
                    let safe = safe_failure("apple_sign_in", &e);
                    if !retried && (details.contains("-22410") || details.contains("-22421")) {
                        retried = true;
                        continue;
                    }
                    if crate::identity::turned_away(&details) {
                        // As in the core's `sign_in_on`: ask again first, and keep the identity when Apple is down.
                        if let Some(wait) = waits.next() {
                            tokio::time::sleep(Duration::from_secs(*wait)).await;
                            continue;
                        }
                        if !crate::identity::apple_answers(&signing.client).await {
                            return Err(("apple_sign_in", "No configured sign-in server succeeded"));
                        }
                    }
                    if crate::identity::refused(&details) {
                        crate::identity::reset(&request.storage)
                            .map_err(|e| safe_failure("apple_sign_in", e))?;
                        // The saved identity was refused: the same server again, with a new one. A new one refused
                        // too means this server's don't work today: the next.
                        if had_identity {
                            index -= 1;
                        }
                        last = Some(safe);
                        break;
                    }
                    if details.contains("-80045")
                        || details.contains("502")
                        || details.contains("503")
                    {
                        last = Some(safe);
                        break;
                    }
                    return Err(safe);
                }
            }
        }
        if signed_in.is_some() {
            break;
        }
    }
    let mut account = signed_in
        .ok_or(last.unwrap_or(("apple_sign_in", "No configured sign-in server succeeded")))?;
    report.apple_authenticated = true;
    // The shared UI's sign-in finishes here; the rest of this call is its install screen.
    status("apple_authenticated", "Signed in to Apple");
    let ipa = download(&request).await?;
    report.download_verified = true;
    let session = DeveloperSession::from_account(&mut account)
        .await
        .map_err(|e| safe_failure("apple_developer", e))?;
    let mut session = session;
    let machine = certificate_name(&mut session, &request).await;
    let max_certs: MaxCertsCallbackBox = Box::new(|certs: Vec<DevelopmentCertificate>| {
        Box::pin(async move {
            let mut serials = Vec::new();
            let mut choices = Vec::new();
            let mut rows = Vec::new();
            for cert in certs {
                if let Some(serial) = cert.serial_number {
                    serials.push(serial);
                    let made_by = cert
                        .machine_name
                        .unwrap_or_else(|| "Existing signing certificate".into());
                    let expires = cert.expiration_date.map(|d| d.to_xml_format());
                    choices.push(format!(
                        "{made_by} · expires {}",
                        expires.as_deref().unwrap_or("unknown")
                    ));
                    rows.push(serde_json::json!({ "madeBy": made_by, "name": "iOS Development", "expires": expires }));
                }
            }
            let (tx, rx) = oneshot::channel();
            let id = PROMPTS.fetch_add(1, Ordering::Relaxed) + 1;
            *CERTS.lock().unwrap() = Some(CertPrompt {
                id,
                tx,
                serials,
                choices,
                certs: rows,
            });
            status(
                "certificate_choice",
                "Apple certificate limit: choose explicitly in the app; revocation can stop other signed apps",
            );
            Ok(tokio::time::timeout(Duration::from_secs(300), rx)
                .await
                .ok()
                .and_then(Result::ok)
                .flatten())
        })
    });
    let mut signer: Signer = SideloaderBuilder::new(session, request.email.to_string())
        .machine_name(machine)
        .storage(Box::new(request.storage.clone()))
        .max_certs_behavior(MaxCertsBehavior::Prompt(max_certs))
        .build();
    let team = signer
        .get_team()
        .await
        .map_err(|e| safe_failure("apple_team", e))?;
    signer
        .get_dev_session()
        .ensure_device_registered(&team, "Nuvio Z iPhone", &provider.udid, None)
        .await
        .map_err(|e| safe_failure("register_device", e))?;
    if request.repair {
        let ours = |id: &&String| if request.debug { is_debug(id) } else { is_stable(id) };
        let apps = installed_apps(&provider, "signing").await?;
        if apps.iter().find(ours).is_some_and(|id| crate::identity::signed_by_another(id, &team.team_id)) {
            return Err(("signing", "This Nuvio Z was installed with a different Apple Account"));
        }
    }
    let name = if request.debug { "Nuvio Z Debug" } else { "Nuvio Z" };
    status("signing", format!("Signing {name}: 0%"));
    let (signed, _) = signer
        .sign_app(
            ipa,
            Some(team.clone()),
            Some(|f: f32| {
                status("signing", format!("Signing {name}: {:.0}%", f * 100.0));
                std::future::ready(())
            }),
            None,
            Some(&provider.udid),
        )
        .await
        .map_err(|e| safe_failure("signing", e))?;
    status("installing", format!("Sending {name} to the iPhone: 0%"));
    isideload::sideload::install::install_app(&provider, &signed, |f| {
        status("installing", format!("Sending {name} to the iPhone: {f}%"))
    })
    .await
    .map_err(|e| safe_failure("installing", e))?;
    report.app_installed = true;
    let info = plist::Value::from_file(signed.join("Info.plist"))
        .map_err(|e| safe_failure("handoff", e))?;
    let bundle = info
        .as_dictionary()
        .and_then(|d| d.get("CFBundleIdentifier"))
        .and_then(plist::Value::as_string)
        .filter(|id| {
            let id = id.to_lowercase();
            if request.debug {
                id.starts_with(DEBUG_BUNDLE)
            } else {
                id.starts_with(STABLE_BUNDLE) && !id.starts_with(DEBUG_BUNDLE)
            }
        })
        .ok_or(("handoff", "Signed app is not the Nuvio Z build that was chosen"))?
        .to_string();
    status(
        "self_refresh_handoff",
        "Building the existing Nuvio Z self-refresh pairing handoff",
    );
    place_pairing(&provider, &request.storage, bundle.clone()).await?;
    report.pairing_handoff = true;
    report.remote_pairing_handoff = true;
    let ha = idevice::house_arrest::HouseArrestClient::connect(&provider)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    let mut afc = ha
        .vend_documents(bundle)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    let hash = hex(&Sha256::digest(request.email.as_bytes()));
    let key = request
        .storage
        .retrieve_data(&format!("{hash}/key"))
        .map_err(|e| safe_failure("handoff", e))?
        .ok_or(("handoff", "Signing key missing from encrypted store"))?;
    let mut key_file = plist::Dictionary::new();
    key_file.insert("emailHash".into(), hash.into());
    key_file.insert("key".into(), plist::Value::Data(key));
    let mut bytes = Vec::new();
    plist::Value::Dictionary(key_file)
        .to_writer_xml(&mut bytes)
        .map_err(|e| safe_failure("handoff", e))?;
    put(&mut afc, "NuvioZSigningKey.plist", &bytes).await?;
    bytes.zeroize();
    report.signing_key_handoff = true;
    status("installed", format!("{name} installed with its connection file and signing key"));
    Ok(())
}

/// Nuvio Z's connection file: the saved Lockdown record merged with a remote-pairing identity (made once and kept
/// in the encrypted signing store), with Wi-Fi debugging on, written into the app's Documents and read back. The
/// same file desktop places (core/src/pairing.rs) and the iPhone's own refresh reads (core/src/ondevice.rs).
async fn place_pairing(
    provider: &crate::pairing::IdentifiedProvider<'_>,
    storage: &SigningStorage,
    bundle: String,
) -> Result<(), Failure> {
    let mut lockdown = crate::paired_tls::start(
        idevice::lockdown::LockdownClient::connect(provider)
            .await
            .map_err(|e| safe_failure("handoff", e))?,
        &provider.record,
    )
    .await
    .map_err(|e| safe_failure("handoff", e))?;
    lockdown
        .set_value(
            "EnableWifiDebugging",
            true.into(),
            Some("com.apple.mobile.wireless_lockdown"),
        )
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    let host = "nuvioz-android";
    let rp_key = format!("rp:{}", hex(&Sha256::digest(provider.udid.as_bytes())));
    let mut rp = match storage
        .retrieve_data(&rp_key)
        .map_err(|e| safe_failure("handoff", e))?
    {
        Some(bytes) => idevice::remote_pairing::RpPairingFile::from_bytes(&bytes)
            .map_err(|e| safe_failure("handoff", e))?,
        None => idevice::remote_pairing::RpPairingFile::generate(host),
    };
    let service = idevice::remote_pairing::RemotePairingLockdownService::connect(provider)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    let mut remote = service
        .into_client(host)
        .map_err(|e| safe_failure("handoff", e))?;
    remote
        .connect(&mut rp, async || "000000".to_string())
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    storage
        .store_data(&rp_key, &rp.to_bytes())
        .map_err(|e| safe_failure("handoff", e))?;
    let mut record = plist::Value::from_reader(std::io::Cursor::new(
        provider
            .record
            .clone()
            .serialize()
            .map_err(|e| safe_failure("handoff", e))?,
    ))
    .map_err(|e| safe_failure("handoff", e))?
    .into_dictionary()
    .ok_or(("handoff", "Invalid Lockdown handoff record"))?;
    let remote = plist::Value::from_reader(std::io::Cursor::new(rp.to_bytes()))
        .map_err(|e| safe_failure("handoff", e))?
        .into_dictionary()
        .ok_or(("handoff", "Invalid remote pairing record"))?;
    for (k, v) in remote {
        record.insert(k, v);
    }
    let mut pairing = Vec::new();
    plist::Value::Dictionary(record)
        .to_writer_xml(&mut pairing)
        .map_err(|e| safe_failure("handoff", e))?;
    let ha = idevice::house_arrest::HouseArrestClient::connect(provider)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    let mut afc = ha
        .vend_documents(bundle)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    put(&mut afc, "NuvioZPairing.plist", &pairing).await?;
    pairing.zeroize();
    Ok(())
}

/// "Add it again" on the "Open Nuvio Z" step: places the connection file again for the installed Nuvio Z (the
/// chosen build when both are installed), without signing anything.
pub async fn place_again(
    raw: &dyn IdeviceProvider,
    pair_store: &mut dyn Store,
    request: Request,
) -> Result<(), Failure> {
    let provider = crate::pairing::saved_provider(raw, pair_store).await?;
    let apps = installed_apps(&provider, "handoff").await?;
    let bundle = apps
        .iter()
        .find(|id| if request.debug { is_debug(id) } else { is_stable(id) })
        .or_else(|| apps.iter().find(|id| is_debug(id) || is_stable(id)))
        .ok_or(("handoff", "Nuvio Z isn't on this iPhone"))?
        .clone();
    status("self_refresh_handoff", "Adding Nuvio Z's connection file again");
    place_pairing(&provider, &request.storage, bundle).await
}

async fn put(afc: &mut idevice::afc::AfcClient, name: &str, bytes: &[u8]) -> Result<(), Failure> {
    let path = format!("/Documents/{name}");
    let mut file = afc
        .open(path.clone(), idevice::afc::opcode::AfcFopenMode::Wr)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    file.write_entire(bytes)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    file.close().await.map_err(|e| safe_failure("handoff", e))?;
    let mut file = afc
        .open(path, idevice::afc::opcode::AfcFopenMode::RdOnly)
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    let mut read = file
        .read_entire()
        .await
        .map_err(|e| safe_failure("handoff", e))?;
    file.close().await.map_err(|e| safe_failure("handoff", e))?;
    let same = read == bytes;
    read.zeroize();
    if !same {
        return Err((
            "handoff_verify",
            "Phone handoff file did not read back correctly",
        ));
    }
    Ok(())
}
