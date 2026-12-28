//! Phase 2: Nuvio Z keeps itself signed, without SideStore.
//!
//! A refresh does what SideStore's `RefreshAppOperation` does: no re-signing and no reinstall. It downloads a
//! fresh 7-day team provisioning profile for each of the app's bundle ids (the app and its extension) and
//! installs them through the phone's `misagent` service, reached from inside the app over LocalDevVPN (see
//! `ondevice`). Seconds of work, so it fits in a background App Intent run by a Shortcuts automation.
//!
//! An update (`install_update`) is the other job: a newer unsigned IPA, signed with the same certificate the
//! computer made (its private key is handed over through `SIGNING_KEY_FILE`), installed over this app last. When Apple
//! refuses the sign-in, the update is signed with what this iPhone already holds instead (`sign_with_installed`), so a
//! copy whose signing broke can still take the version that fixes it, as long as it still opens.
use std::path::{Path, PathBuf};

use idevice::{misagent::MisagentClient, IdeviceService, RsdService};
use rootcause::Report;
use isideload::dev::{
    app_groups::AppGroupsApi,
    app_ids::{AppId, AppIdsApi, Profile},
    developer_session::DeveloperSession,
    teams::{DeveloperTeam, TeamsApi},
};
use isideload::sideload::{application::Application, cert_identity::CertificateIdentity, install, sign};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::account::{self, classify, ChooseCertificates, SignInError, SignInErrorKind, Signer, TwoFactorCallback};
use crate::device::err;
use crate::{identity, ondevice, storage};

/// The bundle directories that carry their own profile: the app, then each extension in `PlugIns`.
fn bundle_dirs(app_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![app_dir.to_path_buf()];
    if let Ok(entries) = std::fs::read_dir(app_dir.join("PlugIns")) {
        let mut extensions: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "appex")).collect();
        extensions.sort();
        dirs.extend(extensions);
    }
    dirs
}

/// The bundle ids of an installed app (the app, then each extension in `PlugIns`), as installed, i.e. with the
/// team id suffix the signer added.
pub fn bundle_ids(app_dir: &Path) -> Result<Vec<String>, String> {
    bundle_dirs(app_dir).iter().map(|dir| bundle_id_of(dir)).collect()
}

/// The plist inside a provisioning profile (it is CMS-signed; the XML sits in the clear between the markers).
pub fn profile_plist(bytes: &[u8]) -> Option<plist::Dictionary> {
    let start = bytes.windows(5).position(|w| w == b"<?xml")?;
    let end = bytes.windows(8).rposition(|w| w == b"</plist>")? + 8;
    plist::Value::from_reader_xml(std::io::Cursor::new(&bytes[start..end])).ok()?.into_dictionary()
}

/// When the app's current signature stops working: its embedded profile's ExpirationDate (ISO 8601).
pub fn expiry(app_dir: &Path) -> Option<String> {
    let bytes = std::fs::read(app_dir.join("embedded.mobileprovision")).ok()?;
    profile_plist(&bytes)?.get("ExpirationDate")?.as_date().map(|d| d.to_xml_format())
}

/// The bundle id a profile is for: its `application-identifier` entitlement minus the team prefix.
pub fn profile_bundle_id(profile: &plist::Dictionary) -> Option<String> {
    let app_id = profile.get("Entitlements")?.as_dictionary()?.get("application-identifier")?.as_string()?;
    app_id.split_once('.').map(|(_, bundle)| bundle.to_string())
}

/// The latest expiry among the profiles installed on the phone for each of `ids`. After a refresh this is what
/// moves; the profile embedded in the app bundle keeps its original date.
pub fn latest_expiries(installed: &[Vec<u8>], ids: &[String]) -> Vec<Renewed> {
    ids.iter().map(|id| {
        let expires = installed.iter()
            .filter_map(|bytes| profile_plist(bytes))
            .filter(|p| profile_bundle_id(p).as_deref() == Some(id.as_str()))
            .filter_map(|p| p.get("ExpirationDate").and_then(|v| v.as_date()).map(|d| d.to_xml_format()))
            .max();
        Renewed { bundle_id: id.clone(), expires }
    }).collect()
}

/// Every profile installed on the phone, read through misagent over LocalDevVPN (either route).
async fn phone_profiles(pairing: &[u8], address: &str) -> Result<(&'static str, Vec<Vec<u8>>), String> {
    let lockdown = async {
        let provider = ondevice::lockdown_provider(pairing, address)?;
        let mut agent = MisagentClient::connect(&provider).await.map_err(|e| format!("misagent: {}", err(e)))?;
        agent.copy_all().await.map_err(|e| format!("list profiles: {}", err(e)))
    }.await;
    match lockdown {
        Ok(all) => Ok(("lockdown", all)),
        Err(first) => {
            let (mut adapter, mut handshake) = ondevice::tunnel(pairing, address).await.map_err(|e| format!("lockdown: {first}; remote pairing: {e}"))?;
            let mut agent = MisagentClient::connect_rsd(&mut adapter, &mut handshake).await.map_err(|e| format!("misagent: {}", err(e)))?;
            Ok(("remotePairing", agent.copy_all().await.map_err(|e| format!("list profiles: {}", err(e)))?))
        }
    }
}

/// What the phone has installed for this app.
pub async fn installed_profiles(app_dir: &Path, pairing: &[u8], address: &str) -> Result<(&'static str, Vec<Renewed>), String> {
    let ids = bundle_ids(app_dir)?;
    let (route, all) = phone_profiles(pairing, address).await?;
    Ok((route, latest_expiries(&all, &ids)))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Renewed {
    pub bundle_id: String,
    pub expires: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshReport {
    pub team: String,
    pub route: &'static str,
    pub profiles: Vec<Renewed>,
}

async fn install_via_lockdown(pairing: &[u8], address: &str, profiles: &[Vec<u8>]) -> Result<(), String> {
    let provider = ondevice::lockdown_provider(pairing, address)?;
    let mut agent = MisagentClient::connect(&provider).await.map_err(|e| format!("misagent: {}", err(e)))?;
    for p in profiles {
        agent.install(p.clone()).await.map_err(|e| format!("install profile: {}", err(e)))?;
    }
    Ok(())
}

async fn install_via_remote_pairing(pairing: &[u8], address: &str, profiles: &[Vec<u8>]) -> Result<(), String> {
    let (mut adapter, mut handshake) = ondevice::tunnel(pairing, address).await?;
    let mut agent = MisagentClient::connect_rsd(&mut adapter, &mut handshake).await.map_err(|e| format!("misagent: {}", err(e)))?;
    for p in profiles {
        agent.install(p.clone()).await.map_err(|e| format!("install profile: {}", err(e)))?;
    }
    Ok(())
}

/// One bundle of the installed copy, and what the profile it was signed with says.
#[derive(Debug, Clone)]
pub struct InstalledBundle {
    pub id: String,
    /// `CFBundleName`, for registering its App ID again.
    pub name: String,
    pub profile: Option<plist::Dictionary>,
}

pub fn installed_bundles(app_dir: &Path) -> Result<Vec<InstalledBundle>, String> {
    bundle_dirs(app_dir).iter().map(|dir| {
        let info = plist::Value::from_file(dir.join("Info.plist")).ok().and_then(|v| v.into_dictionary());
        let name = info.as_ref().and_then(|d| d.get("CFBundleName")).and_then(|v| v.as_string()).unwrap_or("Nuvio Z").to_string();
        let profile = std::fs::read(dir.join("embedded.mobileprovision")).ok().and_then(|b| profile_plist(&b));
        Ok(InstalledBundle { id: bundle_id_of(dir)?, name, profile })
    }).collect()
}

fn strings(value: Option<&plist::Value>) -> Vec<String> {
    value.and_then(|v| v.as_array()).map(|list| list.iter().filter_map(|v| v.as_string()).map(str::to_string).collect()).unwrap_or_default()
}

/// The team that signed the installed copy: from its profile, else the suffix the signer put on the bundle id.
pub fn installed_team(app: &InstalledBundle) -> Option<String> {
    if let Some(team) = app.profile.as_ref().and_then(|p| strings(p.get("TeamIdentifier")).into_iter().next()) {
        return Some(team);
    }
    identity::team_suffix(&app.id).map(str::to_string)
}

/// The App Groups a profile allows.
fn app_groups(profile: &plist::Dictionary) -> Vec<String> {
    strings(profile.get("Entitlements").and_then(|v| v.as_dictionary()).and_then(|d| d.get("com.apple.security.application-groups")))
}

fn developer_certificates(profile: &plist::Dictionary) -> Vec<Vec<u8>> {
    profile.get("DeveloperCertificates").and_then(|v| v.as_array())
        .map(|list| list.iter().filter_map(|v| v.as_data()).map(<[u8]>::to_vec).collect()).unwrap_or_default()
}

/// Why a fresh profile would not keep the installed copy opening, although Apple issued it. iOS runs a copy only on a
/// profile that lists the certificate it was signed with and every App Group in its signature.
pub fn unusable(installed: &plist::Dictionary, fresh: &plist::Dictionary) -> Option<&'static str> {
    let (ours, theirs) = (developer_certificates(installed), developer_certificates(fresh));
    if !ours.is_empty() && !theirs.is_empty() && !ours.iter().any(|c| theirs.contains(c)) {
        return Some("The certificate this copy was signed with is no longer in this Apple Account.");
    }
    let allowed = app_groups(fresh);
    app_groups(installed).iter().any(|g| !allowed.contains(g))
        .then_some("Apple’s new profile is missing something this copy was signed with.")
}

/// The signed-in account's team that signed the installed copy. An account can be in several teams, and Apple doesn't
/// promise their order, so "the first one" is not good enough here.
async fn team_of_installed(signer: &mut Signer, app: &InstalledBundle) -> Result<DeveloperTeam, SignInError> {
    let Some(want) = installed_team(app) else {
        return signer.get_team().await.map_err(|e| classify(&format!("{e}")));
    };
    let teams = signer.get_dev_session().list_teams().await.map_err(|e| classify(&format!("{e}")))?;
    let found = teams.iter().map(|t| t.team_id.clone()).collect::<Vec<_>>().join(", ");
    teams.into_iter().find(|t| t.team_id == want).ok_or_else(|| {
        let mut e = SignInError::new(SignInErrorKind::OtherAccount, "This copy of Nuvio Z was signed with a different Apple Account.");
        e.detail = format!("{} Signed by team {want}; this account has {found}.", e.summary);
        e
    })
}

/// Registers one of the app's bundle ids again. A free account's App IDs expire after 7 days, so an app that was
/// installed (or last registered) over a week ago can still open while its App ID is gone; SideStore does the same on
/// every refresh. The App Groups go back on it too, or the new profile wouldn't cover the installed signature.
async fn register_again(session: &mut DeveloperSession, team: &DeveloperTeam, bundle: &InstalledBundle) -> Result<AppId, Report> {
    let mut app_id = session.add_app_id(team, &bundle.name, &bundle.id, None).await?;
    let groups = bundle.profile.as_ref().map(app_groups).unwrap_or_default();
    if !groups.is_empty() {
        app_id.ensure_group_feature(session, team).await?;
    }
    for group in groups {
        let group = session.ensure_app_group(team, &bundle.name, &group, None).await?;
        session.assign_app_group(team, &group, &app_id, None).await?;
    }
    Ok(app_id)
}

/// Renews the app at `app_dir`: Apple sign-in, a fresh profile per bundle id, installed on this phone.
pub async fn refresh<C: TwoFactorCallback + Clone>(
    app_dir: &Path,
    pairing: &[u8],
    address: &str,
    email: &str,
    password: &str,
    two_factor: C,
    unattended: bool,
) -> Result<RefreshReport, SignInError> {
    let fail = |e: String| classify(&e);
    let bundles = installed_bundles(app_dir).map_err(fail)?;
    let mut signer = account::sign_in_with(email, password, two_factor, None, unattended).await?;
    let team = team_of_installed(&mut signer, &bundles[0]).await?;
    let session = signer.get_dev_session();
    let registered = session.list_app_ids(&team, None).await.map_err(|e| classify(&format!("{e}")))?;

    let mut renewed = Vec::new();
    let mut blobs = Vec::new();
    for bundle in &bundles {
        let app_id = match registered.app_ids.iter().find(|a| a.identifier.eq_ignore_ascii_case(&bundle.id)) {
            Some(app_id) => app_id.clone(),
            None => register_again(session, &team, bundle).await.map_err(|e| classify(&format!("registering {} again: {e}", bundle.id)))?,
        };
        let profile = session.download_team_provisioning_profile(&team, &app_id, None).await.map_err(|e| classify(&format!("{e}")))?;
        let bytes: Vec<u8> = profile.encoded_profile.into();
        let fresh = profile_plist(&bytes);
        if let Some(why) = bundle.profile.as_ref().zip(fresh.as_ref()).and_then(|(old, new)| unusable(old, new)) {
            return Err(SignInError::new(SignInErrorKind::NeedsRepair, why));
        }
        let expires = fresh.and_then(|d| d.get("ExpirationDate").and_then(|v| v.as_date()).map(|d| d.to_xml_format()));
        renewed.push(Renewed { bundle_id: bundle.id.clone(), expires });
        blobs.push(bytes);
    }

    let route = match install_via_lockdown(pairing, address, &blobs).await {
        Ok(()) => "lockdown",
        Err(lockdown) => match install_via_remote_pairing(pairing, address, &blobs).await {
            Ok(()) => "remotePairing",
            Err(rp) => return Err(fail(format!("installing the profiles failed. lockdown: {lockdown}; remote pairing: {rp}"))),
        },
    };
    Ok(RefreshReport { team: team.team_id, route, profiles: renewed })
}

/// The installer leaves the signing certificate's private key in the app's Documents under this name, so the app
/// signs its updates with the certificate the computer made instead of asking Apple for another (a free account
/// holds only a few, and a new one can revoke the one this app is signed with). Moved into the app's private
/// storage the first time the app starts, then deleted from Documents.
pub const SIGNING_KEY_FILE: &str = "NuvioZSigningKey.plist";

/// Builds the plist the installer places: `{ emailHash, key }` (the PKCS#8 DER key, never logged).
pub fn signing_key_plist(email: &str, key: &[u8]) -> Result<Vec<u8>, String> {
    let mut d = plist::Dictionary::new();
    d.insert("emailHash".into(), storage::email_hash(email).into());
    d.insert("key".into(), plist::Value::Data(key.to_vec()));
    let mut out = Vec::new();
    plist::Value::Dictionary(d).to_writer_xml(&mut out).map_err(err)?;
    Ok(out)
}

/// Moves a signing key the installer left in `documents` into this app's private storage. `Ok(false)`: none there.
pub fn import_signing_key(documents: &Path) -> Result<bool, String> {
    let path = documents.join(SIGNING_KEY_FILE);
    let Ok(bytes) = std::fs::read(&path) else { return Ok(false) };
    let dict = plist::Value::from_reader(std::io::Cursor::new(&bytes)).map_err(|e| format!("signing key: {e}"))?
        .into_dictionary().ok_or("signing key: not a dictionary")?;
    let hash = dict.get("emailHash").and_then(|v| v.as_string()).ok_or("signing key: no emailHash")?;
    let key = dict.get("key").and_then(|v| v.as_data()).ok_or("signing key: no key")?;
    storage::put_private_key(hash, key)?;
    std::fs::remove_file(&path).map_err(|e| format!("signing key: remove {}: {e}", path.display()))?;
    Ok(true)
}

/// `CFBundleIdentifier` of a bundle directory.
fn bundle_id_of(bundle: &Path) -> Result<String, String> {
    let path = bundle.join("Info.plist");
    plist::Value::from_file(&path).map_err(|e| format!("{}: {e}", path.display()))?
        .as_dictionary().and_then(|d| d.get("CFBundleIdentifier")).and_then(|v| v.as_string())
        .map(str::to_string).ok_or_else(|| format!("{}: no CFBundleIdentifier", path.display()))
}

fn set_bundle_id(bundle: &Path, id: &str) -> Result<(), String> {
    let path = bundle.join("Info.plist");
    let mut value = plist::Value::from_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    value.as_dictionary_mut().ok_or("Info.plist is not a dictionary")?.insert("CFBundleIdentifier".into(), id.into());
    value.to_file_binary(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// isideload appends `.<TEAMID>` to the app's bundle id (and puts it after the app's part of each extension's id)
/// when it signs. An IPA that has been through that once (re-signing an installed copy, or one pulled off a
/// phone) would come out as `id.TEAM.TEAM`, which iOS installs as a second app. Undo it before signing.
pub fn strip_team_suffix(app: &Path, team: &str) -> Result<bool, String> {
    let suffix = format!(".{team}");
    let main = bundle_id_of(app)?;
    let Some(base) = main.strip_suffix(&suffix) else { return Ok(false) };
    set_bundle_id(app, base)?;
    if let Ok(entries) = std::fs::read_dir(app.join("PlugIns")) {
        for ext in entries.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "appex")) {
            let id = bundle_id_of(&ext)?;
            if let Some(rest) = id.strip_prefix(&format!("{main}.")) {
                set_bundle_id(&ext, &format!("{base}.{rest}"))?;
            }
        }
    }
    Ok(true)
}

/// Unpacks an IPA into `into` and returns its `Payload/<name>.app`.
pub fn unpack_ipa(ipa: &Path, into: &Path) -> Result<PathBuf, String> {
    let _ = std::fs::remove_dir_all(into);
    std::fs::create_dir_all(into).map_err(|e| format!("create {}: {e}", into.display()))?;
    let file = std::fs::File::open(ipa).map_err(|e| format!("{}: {e}", ipa.display()))?;
    zip::ZipArchive::new(file).map_err(|e| format!("not an IPA: {e}"))?
        .extract(into).map_err(|e| format!("unpack: {e}"))?;
    let apps: Vec<_> = std::fs::read_dir(into.join("Payload")).map_err(|_| "not an IPA: no Payload folder".to_string())?
        .filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "app")).collect();
    match apps.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(format!("not an IPA: {} apps in Payload", apps.len())),
    }
}

/// The bundle id an IPA carries, without unpacking it (the installer reads it to know which app it installs).
pub fn ipa_bundle_id(ipa: &Path) -> Result<String, String> {
    let file = std::fs::File::open(ipa).map_err(|e| format!("{}: {e}", ipa.display()))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| format!("not an IPA: {e}"))?;
    let name = (0..zip.len()).filter_map(|i| zip.name_for_index(i).map(str::to_string))
        .find(|n| n.starts_with("Payload/") && n.ends_with(".app/Info.plist") && n.matches('/').count() == 2)
        .ok_or("not an IPA: no app Info.plist")?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut zip.by_name(&name).map_err(err)?, &mut bytes).map_err(err)?;
    plist::Value::from_reader(std::io::Cursor::new(bytes)).map_err(err)?
        .as_dictionary().and_then(|d| d.get("CFBundleIdentifier")).and_then(|v| v.as_string())
        .map(str::to_string).ok_or_else(|| "not an IPA: no CFBundleIdentifier".into())
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf).map_err(err)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Downloads `url` to `dest` without holding it in memory, and checks it against `sha256` when given.
pub async fn download(url: &str, dest: &Path, sha256: Option<&str>, progress: impl Fn(f32)) -> Result<(), String> {
    use std::io::Write;
    if !url.starts_with("https://") {
        return Err(format!("only https downloads: {url}"));
    }
    let mut response = reqwest::get(url).await.map_err(|e| format!("download: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("download: HTTP {}", response.status()));
    }
    let total = response.content_length().unwrap_or(0) as f32;
    let mut out = std::fs::File::create(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let mut hasher = Sha256::new();
    let mut done = 0f32;
    while let Some(chunk) = response.chunk().await.map_err(|e| format!("download: {e}"))? {
        out.write_all(&chunk).map_err(|e| format!("write: {e}"))?;
        hasher.update(&chunk);
        done += chunk.len() as f32;
        if total > 0.0 {
            progress(done / total);
        }
    }
    let got = hex::encode(hasher.finalize());
    if let Some(want) = sha256 {
        if !got.eq_ignore_ascii_case(want.trim()) {
            let _ = std::fs::remove_file(dest);
            return Err(format!("download: SHA-256 is {got}, expected {want}"));
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateReport {
    pub team: String,
    pub route: &'static str,
    pub bundle_id: String,
    pub version: Option<String>,
    /// Signed without Apple, with the certificate and profiles already on this iPhone: it runs no longer than the copy
    /// it replaced, until it renews itself.
    pub offline: bool,
}

/// Where an update is unpacked and signed: the app's own temporary folder on the phone.
/// (Debug 93 touched this comment on purpose: the first in-app update test needed a release marked as a signing change.)
fn work_dir() -> PathBuf {
    std::env::temp_dir().join("nuvioz-update")
}

fn now() -> String {
    plist::Date::from(std::time::SystemTime::now()).to_xml_format()
}

/// The newest profile for `id` that has not run out and lists the certificate made with `key`, with that certificate.
fn usable_profile<'a>(profiles: &'a [Vec<u8>], id: &str, key: &[u8], now: &str) -> Option<(&'a [u8], plist::Dictionary, Vec<u8>)> {
    profiles.iter().filter_map(|bytes| {
        let profile = profile_plist(bytes)?;
        if profile_bundle_id(&profile).as_deref() != Some(id) {
            return None;
        }
        // Both are Apple's "2026-12-24T10:00:00Z" form, which sorts as text.
        let expires = profile.get("ExpirationDate")?.as_date()?.to_xml_format();
        let certificate = developer_certificates(&profile).into_iter().find(|c| account::certificate_matches_key(c, key))?;
        (expires.as_str() > now).then_some((expires, bytes.as_slice(), profile, certificate))
    }).max_by(|a, b| a.0.cmp(&b.0)).map(|(_, bytes, profile, certificate)| (bytes, profile, certificate))
}

/// Signs the unpacked `app` with no request to Apple: this account's key, the certificate inside the profiles that
/// already keep the installed copy opening, and those profiles. It works for as long as the installed copy does and
/// adds no days. Refuses when the new version has a bundle the installed one doesn't (that needs a new App ID).
/// Returns the signed app and the team.
pub async fn sign_with_installed(app_dir: &Path, app: PathBuf, key: &[u8], on_phone: &[Vec<u8>], now: String) -> Result<(PathBuf, String), String> {
    use apple_codesign_quick::BundleInputs;
    use rsa::pkcs8::DecodePrivateKey;
    use std::collections::BTreeMap;
    use x509_cert::der::Decode;

    let bundles = installed_bundles(app_dir)?;
    let team = installed_team(&bundles[0]).ok_or("this copy doesn't say who signed it")?;
    let mut profiles = on_phone.to_vec();
    profiles.extend(bundle_dirs(app_dir).iter().filter_map(|d| std::fs::read(d.join("embedded.mobileprovision")).ok()));

    strip_team_suffix(&app, &team)?;
    let mut app = Application::new(app).map_err(|e| format!("{e}"))?;
    let base = app.main_bundle_id().map_err(|e| format!("{e}"))?;
    let main = format!("{base}.{team}");
    app.update_bundle_id(&base, &main).map_err(|e| format!("{e}"))?;
    if main != bundles[0].id {
        return Err(format!("this IPA would install as {main}, not as this app ({})", bundles[0].id));
    }

    // Each bundle with its place inside the app; the app itself is the empty path.
    let mut wanted = vec![(main.clone(), PathBuf::new())];
    for ext in app.bundle.app_extensions() {
        let place = ext.bundle_dir.strip_prefix(&app.bundle.bundle_dir).map_err(|e| format!("{e}"))?.to_path_buf();
        wanted.extend(ext.bundle_identifier().map(|id| (id.to_string(), place)));
    }
    let mut certificate = None;
    let mut main_profile = None;
    let mut signing: BTreeMap<PathBuf, BundleInputs> = BTreeMap::new();
    for (id, place) in wanted {
        let id = &id;
        let (bytes, profile, cert) = usable_profile(&profiles, id, key, &now).ok_or_else(|| format!("no usable profile for {id} on this iPhone"))?;
        let entitlements = profile.get("Entitlements").and_then(|v| v.as_dictionary()).cloned().ok_or("profile without entitlements")?;
        certificate.get_or_insert(cert);
        if place.as_os_str().is_empty() {
            main_profile = Some(as_downloaded(bytes, &profile));
        }
        signing.insert(place, BundleInputs { entitlements, profile: Some(bytes.to_vec()) });
    }
    let certificate = certificate.ok_or("no certificate")?;
    let identity = CertificateIdentity {
        machine_id: String::new(),
        machine_name: String::new(),
        private_key: rsa::RsaPrivateKey::from_pkcs8_der(key).map_err(|e| format!("signing key: {e}"))?,
        certificate: x509_cert::Certificate::from_der(&certificate).map_err(|e| format!("certificate: {e}"))?,
    };

    app.bundle.write_info().map_err(|e| format!("{e}"))?;
    for ext in app.bundle.app_extensions_mut() {
        ext.write_info().map_err(|e| format!("{e}"))?;
    }
    let main_profile = main_profile.ok_or("no profile for the app itself")?;
    sign::sign(&mut app, &identity, &main_profile, signing, None::<fn(f32) -> std::future::Ready<()>>).await.map_err(|e| format!("{e}"))?;
    Ok((app.bundle.bundle_dir.clone(), team))
}

/// A profile read off the phone in the shape isideload downloads them in; signing reads only the encoded bytes.
fn as_downloaded(bytes: &[u8], profile: &plist::Dictionary) -> Profile {
    let text = |key: &str| profile.get(key).and_then(|v| v.as_string()).unwrap_or_default().to_string();
    Profile {
        encoded_profile: plist::Data::new(bytes.to_vec()),
        filename: String::new(),
        provisioning_profile_id: String::new(),
        name: text("Name"),
        status: String::new(),
        r#type: String::new(),
        distribution_method: String::new(),
        pro_pro_platorm: None,
        uuid: text("UUID"),
        date_expire: profile.get("ExpirationDate").and_then(|v| v.as_date()).unwrap_or_else(|| std::time::SystemTime::now().into()),
        managing_app: None,
        app_id_id: String::new(),
        is_template_profile: false,
        is_team_profile: None,
        is_free_provisioning_profile: None,
    }
}

/// Installs a newer copy of this app over itself: `source` is an https URL (checked against `sha256` when given)
/// or a local IPA path. Signs with this account's certificate, then installs through LocalDevVPN, lockdown first,
/// the remote-pairing tunnel second. iOS ends this app when it replaces it, so on success this may never return.
/// `progress` gets a stage (download, sign, install) and a fraction.
#[allow(clippy::too_many_arguments)]
pub async fn install_update<C: TwoFactorCallback + Clone>(
    app_dir: &Path,
    source: &str,
    sha256: Option<&str>,
    pairing: &[u8],
    address: &str,
    email: &str,
    password: &str,
    two_factor: C,
    choose: Option<ChooseCertificates>,
    progress: impl Fn(&'static str, f32) + Send + Sync,
) -> Result<UpdateReport, SignInError> {
    let fail = |e: String| classify(&e);
    let installed = bundle_ids(app_dir).map_err(fail)?.into_iter().next().ok_or_else(|| fail("this app has no bundle id".into()))?;
    let work = work_dir();
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| fail(format!("create {}: {e}", work.display())))?;

    let ipa = if source.starts_with("https://") {
        progress("download", 0.0);
        let dest = work.join("update.ipa");
        download(source, &dest, sha256, |f| progress("download", f)).await.map_err(fail)?;
        dest
    } else {
        let path = PathBuf::from(source);
        if let Some(want) = sha256 {
            let got = sha256_file(&path).map_err(fail)?;
            if !got.eq_ignore_ascii_case(want.trim()) {
                return Err(fail(format!("{}: SHA-256 is {got}, expected {want}", path.display())));
            }
        }
        path
    };
    progress("sign", 0.0);
    let bundles = installed_bundles(app_dir).map_err(fail)?;
    let app = unpack_ipa(&ipa, &work.join("unpacked")).map_err(fail)?;
    let version = plist::Value::from_file(app.join("Info.plist")).ok()
        .and_then(|v| v.as_dictionary().and_then(|d| d.get("CFBundleShortVersionString")).and_then(|v| v.as_string()).map(str::to_string));

    let with_apple = async {
        let mut signer = account::sign_in(email, password, two_factor, choose).await?;
        let team = team_of_installed(&mut signer, &bundles[0]).await?;
        strip_team_suffix(&app, &team.team_id).map_err(fail)?;
        let incoming = format!("{}.{}", bundle_id_of(&app).map_err(fail)?, team.team_id);
        if incoming != installed {
            return Err(fail(format!("this IPA would install as {incoming}, not as this app ({installed})")));
        }
        let (signed, _) = signer.sign_app(app.clone(), Some(team.clone()), Some(|f: f32| {
            progress("sign", f);
            std::future::ready(())
        }), None, None).await.map_err(|e| classify(&format!("{e}")))?;
        Ok((signed, team.team_id))
    }.await;
    let (signed, team, offline) = match with_apple {
        Ok((signed, team)) => (signed, team, false),
        // The person closed the code or the certificate prompt: that was a no, not a failure.
        Err(e) if e.kind == SignInErrorKind::Cancelled => return Err(e),
        // Apple won't sign it, but this iPhone still can: the update may be the very one that fixes signing.
        Err(mut e) => {
            progress("sign", 0.5);
            let again = async {
                let app = unpack_ipa(&ipa, &work.join("offline"))?;
                let key = storage::private_key(email).ok_or("no signing key on this iPhone")?;
                let on_phone = phone_profiles(pairing, address).await.map(|(_, all)| all).unwrap_or_default();
                sign_with_installed(app_dir, app, &key, &on_phone, now()).await
            }.await;
            match again {
                Ok((signed, team)) => (signed, team, true),
                Err(why) => {
                    e.detail = format!("{}\nwithout Apple: {why}", e.detail);
                    return Err(e);
                }
            }
        }
    };

    // Installed last: iOS replaces (and ends) this app when it finishes.
    progress("install", 0.0);
    let lockdown = async {
        let provider = ondevice::lockdown_provider(pairing, address)?;
        install::install_app(&provider, &signed, |p| progress("install", p as f32 / 100.0)).await.map_err(|e| format!("{e}"))
    }.await;
    let route = match lockdown {
        Ok(()) => "lockdown",
        Err(first) => {
            let (mut adapter, mut handshake) = ondevice::tunnel(pairing, address).await
                .map_err(|e| fail(format!("installing failed. lockdown: {first}; remote pairing: {e}")))?;
            install::install_app_rsd(&mut adapter, &mut handshake, &signed, |p| progress("install", p as f32 / 100.0)).await
                .map_err(|e| fail(format!("installing failed. lockdown: {first}; remote pairing: {e}")))?;
            "remotePairing"
        }
    };
    let _ = std::fs::remove_dir_all(&work);
    Ok(UpdateReport { team, route, bundle_id: installed, version, offline })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_plist_out_of_a_signed_profile() {
        let mut bytes = b"\x30\x82junk-before".to_vec();
        bytes.extend_from_slice(br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>ExpirationDate</key><date>2026-10-24T12:00:00Z</date><key>Name</key><string>t</string></dict></plist>"#);
        bytes.extend_from_slice(b"\x00junk-after");
        let d = profile_plist(&bytes).expect("plist");
        assert_eq!(d.get("ExpirationDate").and_then(|v| v.as_date()).map(|d| d.to_xml_format()).as_deref(), Some("2026-10-24T12:00:00Z"));
    }

    fn profile(app_id: &str, expires: &str) -> Vec<u8> {
        format!(r#"junk<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Entitlements</key><dict><key>application-identifier</key><string>{app_id}</string></dict><key>ExpirationDate</key><date>{expires}</date></dict></plist>junk"#).into_bytes()
    }

    #[test]
    fn the_newest_installed_profile_wins_per_bundle_id() {
        let installed = vec![
            profile("TEAM123456.com.nuvio.app.z.debug.TEAM123456", "2026-10-24T12:00:00Z"),
            profile("TEAM123456.com.nuvio.app.z.debug.TEAM123456", "2026-10-31T12:00:00Z"),
            profile("TEAM123456.com.other.app", "2027-01-01T00:00:00Z"),
        ];
        let ids = vec!["com.nuvio.app.z.debug.TEAM123456".to_string(), "com.nuvio.app.z.debug.Widget.TEAM123456".to_string()];
        let found = latest_expiries(&installed, &ids);
        assert_eq!(found[0].expires.as_deref(), Some("2026-10-31T12:00:00Z"));
        assert_eq!(found[1].expires, None);
    }

    fn plist_of(xml: &str) -> plist::Dictionary {
        plist::Value::from_reader_xml(std::io::Cursor::new(format!("<plist version=\"1.0\"><dict>{xml}</dict></plist>"))).unwrap().into_dictionary().unwrap()
    }

    /// A profile with a team, certificates (base64) and App Groups.
    fn signed_by(team: &str, certs: &[&str], groups: &[&str]) -> plist::Dictionary {
        let certs: String = certs.iter().map(|c| format!("<data>{c}</data>")).collect();
        let groups: String = groups.iter().map(|g| format!("<string>{g}</string>")).collect();
        plist_of(&format!("<key>TeamIdentifier</key><array><string>{team}</string></array><key>DeveloperCertificates</key><array>{certs}</array>\
            <key>Entitlements</key><dict><key>com.apple.security.application-groups</key><array>{groups}</array></dict>"))
    }

    #[test]
    fn knows_the_team_that_signed_the_installed_copy() {
        let bundle = |id: &str, profile| InstalledBundle { id: id.into(), name: "Nuvio Z".into(), profile };
        assert_eq!(installed_team(&bundle("com.nuvio.app.z.AAAA123456", Some(signed_by("BBBB123456", &[], &[])))).as_deref(), Some("BBBB123456"));
        // No profile to read: the suffix the signer adds.
        assert_eq!(installed_team(&bundle("com.nuvio.app.z.AAAA123456", None)).as_deref(), Some("AAAA123456"));
        assert_eq!(installed_team(&bundle("com.nuvio.app.z.debug", None)), None);
    }

    #[test]
    fn a_new_profile_must_fit_the_installed_signature() {
        let installed = signed_by("T", &["AAAA", "BBBB"], &["group.one"]);
        assert_eq!(unusable(&installed, &signed_by("T", &["BBBB", "CCCC"], &["group.one", "group.two"])), None);
        assert!(unusable(&installed, &signed_by("T", &["CCCC"], &["group.one"])).unwrap().contains("certificate"));
        assert!(unusable(&installed, &signed_by("T", &["AAAA"], &[])).unwrap().contains("missing"));
    }

    #[test]
    fn lists_the_app_then_its_extensions() {
        let dir = std::env::temp_dir().join(format!("nuvioz-bundle-ids-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("PlugIns/Widget.appex")).unwrap();
        let write = |p: std::path::PathBuf, id: &str| {
            let mut d = plist::Dictionary::new();
            d.insert("CFBundleIdentifier".into(), id.into());
            plist::Value::Dictionary(d).to_file_xml(p).unwrap();
        };
        write(dir.join("Info.plist"), "com.nuvio.app.z.debug.TEAM123456");
        write(dir.join("PlugIns/Widget.appex/Info.plist"), "com.nuvio.app.z.debug.DownloadsWidgetExtension.TEAM123456");
        assert_eq!(bundle_ids(&dir).unwrap(), vec![
            "com.nuvio.app.z.debug.TEAM123456".to_string(),
            "com.nuvio.app.z.debug.DownloadsWidgetExtension.TEAM123456".to_string(),
        ]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_id(p: std::path::PathBuf, id: &str) {
        let mut d = plist::Dictionary::new();
        d.insert("CFBundleIdentifier".into(), id.into());
        plist::Value::Dictionary(d).to_file_xml(p).unwrap();
    }

    #[test]
    fn strips_a_team_suffix_isideload_added_before() {
        let dir = std::env::temp_dir().join(format!("nuvioz-strip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("PlugIns/W.appex")).unwrap();
        write_id(dir.join("Info.plist"), "com.nuvio.app.z.debug.TEAM123456");
        write_id(dir.join("PlugIns/W.appex/Info.plist"), "com.nuvio.app.z.debug.TEAM123456.DownloadsWidgetExtension");
        assert!(strip_team_suffix(&dir, "TEAM123456").unwrap());
        assert_eq!(bundle_id_of(&dir).unwrap(), "com.nuvio.app.z.debug");
        assert_eq!(bundle_id_of(&dir.join("PlugIns/W.appex")).unwrap(), "com.nuvio.app.z.debug.DownloadsWidgetExtension");
        // A clean IPA from CI is left alone.
        assert!(!strip_team_suffix(&dir, "TEAM123456").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_signing_key_plist_names_the_account_by_hash() {
        let docs = std::env::temp_dir().join(format!("nuvioz-key-docs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&docs);
        std::fs::create_dir_all(&docs).unwrap();
        assert!(!import_signing_key(&docs).unwrap());
        let bytes = signing_key_plist("You@Example.com", b"not-really-a-key").unwrap();
        let parsed = plist::Value::from_reader(std::io::Cursor::new(&bytes)).unwrap().into_dictionary().unwrap();
        assert_eq!(parsed.get("emailHash").and_then(|v| v.as_string()), Some(storage::email_hash("you@example.com").as_str()));
        assert_eq!(parsed.get("key").and_then(|v| v.as_data()), Some(&b"not-really-a-key"[..]));
        let _ = std::fs::remove_dir_all(&docs);
    }

    #[test]
    fn reads_the_bundle_id_out_of_an_ipa() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("nuvioz-ipa-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ipa = dir.join("t.ipa");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&ipa).unwrap());
        let mut info = Vec::new();
        let mut d = plist::Dictionary::new();
        d.insert("CFBundleIdentifier".into(), "com.nuvio.app.z.debug".into());
        plist::Value::Dictionary(d).to_writer_xml(&mut info).unwrap();
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file("Payload/Nuvio-Z.app/PlugIns/W.appex/Info.plist", opts).unwrap();
        zip.write_all(b"<plist/>").unwrap();
        zip.start_file("Payload/Nuvio-Z.app/Info.plist", opts).unwrap();
        zip.write_all(&info).unwrap();
        zip.finish().unwrap();
        assert_eq!(ipa_bundle_id(&ipa).unwrap(), "com.nuvio.app.z.debug");
        let app = unpack_ipa(&ipa, &dir.join("out")).unwrap();
        assert_eq!(bundle_id_of(&app).unwrap(), "com.nuvio.app.z.debug");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
