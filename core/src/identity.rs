//! This device's sign-in identity at Apple ("anisette"), and what a new one is made with.
//!
//! One file for every platform: the core uses it on Windows, Mac and inside Nuvio Z on the iPhone, and the Android
//! installer includes it by path (`android/native/src/lib.rs`), so the server list and the rules exist once.
//!
//! Apple ties an identity to the kind of Mac that made it (the client info sent along). Sending another one later is
//! refused with -29004, "possible environment mismatch". So an identity keeps the client info it was made with, for
//! life, and only a new identity gets the current one. Since 2026-10 nearly every "Apple broke sideloading" week was
//! fixed upstream by a different server or client info, so both can also come from a small hosted file (`signing.json`
//! on this repository's main branch): installers and iPhones pick the fix up without an update.
use isideload::{
    anisette::{
        AnisetteClientInfo,
        remote_v3::{ANISETTE_STATE_KEY, RemoteV3AnisetteProvider},
    },
    util::storage::SideloadingStorage,
};
use rootcause::Report;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// iloader 2.4.5's anisette servers, in its order (2026-12-13). Sign-in moves down the list when one isn't answering
/// or Apple refuses it.
pub const ANISETTE_SERVERS: &[&str] = &[
    "https://mac-ani.jkcoxson.com",
    "https://ani.iloader.app",
    "https://new.ani.sidestore.io",
    "https://ani3.stikstore.app",
    "https://ani2.iloader.app",
];

/// iloader 2.4.5's client info (isideload 0.6.4's default too): what a new identity says it is.
const CLIENT_INFO: &str = "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
const USER_AGENT: &str = "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0";

/// The hosted copy of the two things above.
pub const CONFIG_URL: &str = "https://raw.githubusercontent.com/Zokaper/nuviozinstaller/main/signing.json";
const CONFIG_SCHEMA: u32 = 1;

/// The key isideload up to 0.4.6 kept the identity under.
const OLD_STATE_KEY: &str = "anisette_state";
/// The client info the saved identity was made with: JSON, or `FROM_SERVER`.
pub const CLIENT: &str = "anisette_client";
/// Identities from isideload 0.4.6 used whatever their server reported, and must go on doing so.
const FROM_SERVER: &str = "server";
/// The server that made the saved identity (see `server_order`).
pub const SERVER: &str = "anisette_server";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Client {
    pub client_info: String,
    pub user_agent: String,
}

/// What a new identity is made with.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Signing {
    schema: u32,
    pub servers: Vec<String>,
    pub client: Client,
}

impl Signing {
    pub fn built_in() -> Self {
        Signing {
            schema: CONFIG_SCHEMA,
            servers: ANISETTE_SERVERS.iter().map(|s| s.to_string()).collect(),
            client: Client { client_info: CLIENT_INFO.into(), user_agent: USER_AGENT.into() },
        }
    }

    /// Only for a fixed list of servers (tests and the probe).
    pub fn with_servers(servers: &[&str]) -> Self {
        Signing { servers: servers.iter().map(|s| s.to_string()).collect(), ..Self::built_in() }
    }

    /// The hosted file, or `None` for anything malformed, of another schema, or not plainly a server list.
    pub fn parse(text: &str) -> Option<Self> {
        let found: Signing = serde_json::from_str(text).ok()?;
        let server = |s: &String| {
            s.strip_prefix("https://").is_some_and(|host| {
                host.contains('.') && host.len() < 100 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            })
        };
        // Both are sent as HTTP headers.
        let header = |s: &String| (10..300).contains(&s.len()) && s.bytes().all(|b| (b' '..=b'~').contains(&b));
        let valid = found.schema == CONFIG_SCHEMA
            && (1..=12).contains(&found.servers.len())
            && found.servers.iter().all(server)
            && header(&found.client.client_info)
            && header(&found.client.user_agent);
        valid.then_some(found)
    }

    /// The hosted file when it can be had quickly, else what this build carries.
    pub async fn current() -> Self {
        let hosted = async {
            let client = reqwest::Client::builder().timeout(Duration::from_secs(6)).build().ok()?;
            let response = client.get(CONFIG_URL).send().await.ok()?.error_for_status().ok()?;
            Self::parse(&response.text().await.ok()?)
        };
        hosted.await.unwrap_or_else(Self::built_in)
    }
}

/// Whether this device has an identity.
pub fn exists(store: &dyn SideloadingStorage) -> bool {
    [ANISETTE_STATE_KEY, OLD_STATE_KEY].iter().any(|key| state(store, key).is_some())
}

/// The identity itself, to tell whether a sign-in changed it.
pub fn saved(store: &dyn SideloadingStorage) -> Option<Vec<u8>> {
    state(store, ANISETTE_STATE_KEY).or_else(|| state(store, OLD_STATE_KEY))
}

fn state(store: &dyn SideloadingStorage, key: &str) -> Option<Vec<u8>> {
    store.retrieve_data(key).ok().flatten().filter(|d| !d.is_empty())
}

/// Forgets the identity: the next sign-in makes a new one, which Apple treats as a new device (it asks for a code).
pub fn reset(store: &dyn SideloadingStorage) -> Result<(), Report> {
    for key in [SERVER, CLIENT, OLD_STATE_KEY, ANISETTE_STATE_KEY] {
        store.delete(key)?;
    }
    Ok(())
}

/// Moves an identity made by isideload 0.4.6 to the key 0.6 reads. Without this every iPhone already set up would
/// look like a new device after updating, and its next unattended renewal would stop at Apple's code.
fn adopt_old(store: &dyn SideloadingStorage) -> Result<(), Report> {
    if state(store, ANISETTE_STATE_KEY).is_some() {
        return Ok(());
    }
    if let Some(old) = state(store, OLD_STATE_KEY) {
        store.store(CLIENT, FROM_SERVER)?;
        store.store_data(ANISETTE_STATE_KEY, &old)?;
        store.delete(OLD_STATE_KEY)?;
    }
    Ok(())
}

/// The client info to sign in with: the saved identity's own (`None`: its server's), or `current` for a new one,
/// remembered before the identity is made.
fn client_for(store: &dyn SideloadingStorage, current: &Client) -> Result<Option<Client>, Report> {
    adopt_old(store)?;
    if state(store, ANISETTE_STATE_KEY).is_some() {
        return Ok(store.retrieve(CLIENT)?.and_then(|saved| serde_json::from_str(&saved).ok()));
    }
    store.store(CLIENT, &serde_json::to_string(current).unwrap_or_default())?;
    Ok(Some(current.clone()))
}

/// isideload's provider for `server`, with the client info this device's identity needs.
pub fn provider(store: Box<dyn SideloadingStorage>, server: &str, current: &Client) -> Result<RemoteV3AnisetteProvider, Report> {
    let client = client_for(store.as_ref(), current)?;
    Ok(RemoteV3AnisetteProvider::default_provider()?
        .set_serial_number("0".to_string())
        .set_storage(store)
        .set_url(server)
        .set_client_info_override(client.map(|c| AnisetteClientInfo { client_info: c.client_info, user_agent: c.user_agent })))
}

/// The order to try `servers` in for this device. Apple trusts a device by its identity, and isideload makes a new
/// one whenever a server doesn't recognise the saved one (-45061), which Apple then treats as a new device and asks
/// for a code. So the server that made the saved identity goes first, like SideStore keeping one server. `unattended`
/// (Shortcuts, opening the app, background) uses only that server: switching could only end in a code nobody is there
/// to type, after throwing away the identity Apple already trusts.
pub fn server_order(servers: &[String], pinned: Option<&str>, has_identity: bool, unattended: bool) -> Vec<String> {
    match pinned.filter(|_| has_identity) {
        Some(p) if unattended => vec![p.to_string()],
        Some(p) => std::iter::once(p.to_string()).chain(servers.iter().filter(|s| *s != p).cloned()).collect(),
        None => servers.to_vec(),
    }
}

/// Whether Apple turned this device's identity away: -29004 "possible environment mismatch", or a bare 503 from the
/// sign-in address itself. Both come before Apple looks at the account. The 503 was seen 2026-12-24 with a made-up
/// account: every identity made as `mac-ani.jkcoxson.com` described itself got it, and the same server with the current
/// client info did not. A single 503 does not say that yet: see `WAITS`.
pub fn refused(error: &str) -> bool {
    let lower = error.to_lowercase();
    lower.contains("error -29004") || lower.contains("environment mismatch") || turned_away(error)
}

/// Apple's sign-in address answered with a bare 503.
pub fn turned_away(error: &str) -> bool {
    let error = error.to_lowercase();
    error.contains("503") && error.contains("(https://gsa.apple.com/grandslam/gsservice2)")
}

/// Seconds before asking Apple again after a 503. Measured 2026-12-28 with requests that name no account: the client
/// info of the jkcoxson servers got it every time, but the one of the SideStore and StikStore servers, which works, also
/// got it on 3 of 9. Giving that identity up after one would cost the person a code from Apple, or a renewal by hand.
/// Together short enough for a renewal in the background.
pub const WAITS: [u64; 3] = [1, 3, 6];

/// After a 503 that stayed: does Apple answer anybody? Sends an empty request, without an account, as `client`. False
/// when that gets a 5xx too, or nothing at all: then Apple is down for everyone and a new identity would be refused as well,
/// while the saved one is lost. Any other answer, also a refusal of the empty request, means the door is open.
pub async fn apple_answers(client: &Client) -> bool {
    const EMPTY: &str = concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Header</key><dict><key>Version</key>"#,
        r#"<string>1.0.1</string></dict><key>Request</key><dict></dict></dict></plist>"#
    );
    // isideload's own client: Apple's address has a certificate of Apple's, which nothing else trusts.
    let Ok(http) = isideload::auth::grandslam::GrandSlam::build_reqwest_client(false, None) else { return false };
    for wait in [0, 1, 2] {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        let sent = http.post("https://gsa.apple.com/grandslam/GsService2")
            .timeout(Duration::from_secs(8))
            .header("X-Mme-Client-Info", &client.client_info)
            .header("User-Agent", &client.user_agent)
            .header("Content-Type", "text/x-xml-plist")
            .header("Accept", "text/x-xml-plist")
            .header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
            .body(EMPTY)
            .send().await;
        if sent.is_ok_and(|answer| !answer.status().is_server_error()) {
            return true;
        }
    }
    false
}

/// The team id the signer put at the end of an installed copy's bundle id (`com.nuvio.app.z.TEAM123456`), if any.
pub fn team_suffix(bundle_id: &str) -> Option<&str> {
    let last = bundle_id.rsplit('.').next()?;
    (last.len() == 10 && last.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())).then_some(last)
}

/// Whether signing for `team` would leave the installed copy alone and add a second Nuvio Z next to it: another
/// account's app is another app to iOS. A repair stops there, or the person would keep opening the broken one.
pub fn signed_by_another(installed_bundle_id: &str, team: &str) -> bool {
    team_suffix(installed_bundle_id).is_some_and(|theirs| theirs != team)
}

#[cfg(test)]
mod tests {
    use super::*;
    use isideload::util::storage::InMemoryStorage;

    fn list(servers: &[&str]) -> Vec<String> {
        servers.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_server_that_made_the_identity_goes_first_and_alone_when_unattended() {
        let all = list(&["https://a", "https://b", "https://c"]);
        // No identity yet: the list as it is.
        assert_eq!(server_order(&all, Some("https://b"), false, false), all);
        assert_eq!(server_order(&all, None, true, true), all);
        // An identity made on b: b first, the rest after, by hand; only b without a person.
        assert_eq!(server_order(&all, Some("https://b"), true, false), list(&["https://b", "https://a", "https://c"]));
        assert_eq!(server_order(&all, Some("https://b"), true, true), list(&["https://b"]));
        // A server dropped from the list since still made the identity, so it is still tried first.
        assert_eq!(server_order(&all, Some("https://old"), true, false), list(&["https://old", "https://a", "https://b", "https://c"]));
    }

    #[test]
    fn an_identity_keeps_the_client_info_it_was_made_with() {
        let store = InMemoryStorage::new();
        let first = Signing::built_in().client;
        let later = Client { client_info: "<Mac99,1> <macOS;30.0;1A1> <x>".into(), user_agent: "akd/2.0 later".into() };
        assert!(!exists(&store));
        // Nothing saved yet: whatever is current, even if an earlier attempt never finished making an identity.
        assert_eq!(client_for(&store, &later).unwrap(), Some(later.clone()));
        assert_eq!(client_for(&store, &first).unwrap(), Some(first.clone()));
        store.store_data(ANISETTE_STATE_KEY, b"identity").unwrap();
        assert_eq!(client_for(&store, &later).unwrap(), Some(first));
        reset(&store).unwrap();
        assert!(!exists(&store));
        assert_eq!(client_for(&store, &later).unwrap(), Some(later));
    }

    #[test]
    fn an_identity_from_before_the_upgrade_is_kept_with_its_servers_client_info() {
        let store = InMemoryStorage::new();
        store.store_data(OLD_STATE_KEY, b"already trusted by Apple").unwrap();
        store.store(SERVER, "https://new.ani.sidestore.io").unwrap();
        assert!(exists(&store));
        let before = saved(&store);
        assert_eq!(client_for(&store, &Signing::built_in().client).unwrap(), None);
        assert_eq!(store.retrieve_data(ANISETTE_STATE_KEY).unwrap().as_deref(), Some(&b"already trusted by Apple"[..]));
        assert_eq!(saved(&store), before, "moving it is not a new identity");
        assert_eq!(store.retrieve(OLD_STATE_KEY).unwrap(), None);
        // And it stays that way on every later sign-in.
        assert_eq!(client_for(&store, &Signing::built_in().client).unwrap(), None);
    }

    #[test]
    fn only_apples_own_503_is_worth_asking_again() {
        let apple = "HTTP status server error (503 Service Temporarily Unavailable) for url (https://gsa.apple.com/grandslam/GsService2)";
        assert!(turned_away(apple) && refused(apple));
        let mismatch = "Auth error -29004: This action could not be completed due to possible environment mismatch.";
        assert!(refused(mismatch) && !turned_away(mismatch), "final: Apple looked at the identity");
        assert!(!refused("HTTP status server error (503 Service Temporarily Unavailable) for url (https://mac-ani.jkcoxson.com/v3/get_headers)"));
        assert!(WAITS.iter().sum::<u64>() <= 10);
    }

    #[test]
    fn tells_a_copy_another_account_signed() {
        assert!(signed_by_another("com.nuvio.app.z.AAAA123456", "BBBB123456"));
        assert!(!signed_by_another("com.nuvio.app.z.AAAA123456", "AAAA123456"));
        assert!(!signed_by_another("com.nuvio.app.z.debug", "BBBB123456"));
    }

    #[test]
    fn takes_only_a_plain_hosted_file() {
        let ok = include_str!("../../signing.json");
        assert!(Signing::parse(ok).is_some(), "the file in this repository");
        assert!(Signing::parse(&ok.replace("\"schema\": 1", "\"schema\": 2")).is_none());
        assert!(Signing::parse(&ok.replacen("https://", "http://", 1)).is_none());
        assert!(Signing::parse(&ok.replacen("https://", "https://x.example/", 1)).is_none());
        assert!(Signing::parse(&ok.replace("\"userAgent\": \"", "\"userAgent\": \"X\\nEvil: 1 ")).is_none());
        assert!(Signing::parse("<html>rate limited</html>").is_none());
    }
}
