//! An update signed with only what the iPhone already holds, on a real Nuvio Z IPA with a throwaway certificate:
//!   NUVIOZ_TEST_IPA=/path/to/Nuvio-Z-unsigned.ipa cargo test -p nuvioz-installer-core --test offline_signing -- --ignored
//! It proves the signing itself (ids, profiles, entitlements, certificate). Only an iPhone can prove iOS takes it.
use nuvioz_installer_core::{account, selfsign};
use rsa::pkcs8::EncodePrivateKey;
use std::path::Path;

const TEAM: &str = "TEAM123456";

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n => {
            let bytes: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
    }
    out.extend_from_slice(content);
    out
}

/// A provisioning profile as Apple wraps them: a plist inside CMS SignedData (here with no signature).
fn profile(id: &str, certificate: &[u8], expires: &str) -> Vec<u8> {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Name</key><string>test</string><key>TeamIdentifier</key><array><string>{TEAM}</string></array><key>ExpirationDate</key><date>{expires}</date><key>DeveloperCertificates</key><array><data>{}</data></array><key>Entitlements</key><dict><key>application-identifier</key><string>{TEAM}.{id}</string><key>com.apple.developer.team-identifier</key><string>{TEAM}</string><key>com.apple.security.application-groups</key><array><string>group.test</string></array></dict></dict></plist>"#,
        base64(certificate)
    );
    let data_oid = [0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];
    let signed_oid = [0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
    let content = der(0x30, &[data_oid.to_vec(), der(0xa0, &der(0x04, xml.as_bytes()))].concat());
    let signed = der(0x30, &[der(0x02, &[1]), der(0x31, &[]), content, der(0x31, &[])].concat());
    der(0x30, &[signed_oid.to_vec(), der(0xa0, &signed)].concat())
}

fn base64(bytes: &[u8]) -> String {
    let mut out = Vec::new();
    plist::Value::Data(bytes.to_vec()).to_writer_xml(&mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let inner = text.split("<data>").nth(1).unwrap().split("</data>").next().unwrap();
    inner.chars().filter(|c| !c.is_whitespace()).collect()
}

fn info(bundle: &Path) -> plist::Dictionary {
    plist::Value::from_file(bundle.join("Info.plist")).unwrap().into_dictionary().unwrap()
}

fn id_of(bundle: &Path) -> String {
    info(bundle).get("CFBundleIdentifier").unwrap().as_string().unwrap().to_string()
}

#[tokio::test]
#[ignore = "needs NUVIOZ_TEST_IPA"]
async fn signs_an_update_without_apple() {
    let ipa = std::path::PathBuf::from(std::env::var("NUVIOZ_TEST_IPA").expect("NUVIOZ_TEST_IPA"));
    let work = std::env::temp_dir().join(format!("nuvioz-offline-{}", std::process::id()));

    let mut rng = rand::thread_rng();
    let key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let key_der = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key_der.as_slice().into(), &rcgen::PKCS_RSA_SHA256).unwrap();
    let certificate = rcgen::CertificateParams::new(vec![]).unwrap().self_signed(&pair).unwrap().der().to_vec();
    assert!(account::certificate_matches_key(&certificate, &key_der));

    // The "installed copy": the same bundles with the team suffix the installer adds, and week-old profiles.
    let unsigned = selfsign::unpack_ipa(&ipa, &work.join("new")).unwrap();
    let base = id_of(&unsigned);
    let main = format!("{base}.{TEAM}");
    let installed = work.join("installed.app");
    let mut ids = vec![];
    let mut write = |from: &Path, to: &Path| {
        let id = id_of(from).replacen(&base, &main, 1);
        std::fs::create_dir_all(to).unwrap();
        let mut dict = info(from);
        dict.insert("CFBundleIdentifier".into(), id.as_str().into());
        plist::Value::Dictionary(dict).to_file_xml(to.join("Info.plist")).unwrap();
        std::fs::write(to.join("embedded.mobileprovision"), profile(&id, &certificate, "2026-12-20T00:00:00Z")).unwrap();
        ids.push(id);
    };
    write(&unsigned, &installed);
    for ext in std::fs::read_dir(unsigned.join("PlugIns")).unwrap().map(|e| e.unwrap().path()) {
        write(&ext, &installed.join("PlugIns").join(ext.file_name().unwrap()));
    }
    let now = || "2026-12-24T00:00:00Z".to_string();

    // Its own profiles have run out and nothing newer is on the phone: refuse rather than sign something dead.
    let error = selfsign::sign_with_installed(&installed, unsigned.clone(), &key_der, &[], now()).await.unwrap_err();
    assert!(error.contains("no usable profile"), "{error}");

    // A renewal installed newer ones since: those are used.
    let renewed: Vec<Vec<u8>> = ids.iter().map(|id| profile(id, &certificate, "2026-12-30T00:00:00Z")).collect();
    let unsigned = selfsign::unpack_ipa(&ipa, &work.join("new")).unwrap();
    let (signed, team) = selfsign::sign_with_installed(&installed, unsigned, &key_der, &renewed, now()).await.unwrap();

    assert_eq!(team, TEAM);
    assert_eq!(selfsign::bundle_ids(&signed).unwrap(), ids);
    assert_eq!(selfsign::expiry(&signed).as_deref(), Some("2026-12-30T00:00:00Z"));
    for (bundle, id) in selfsign::installed_bundles(&signed).unwrap().iter().zip(&ids) {
        assert_eq!(selfsign::profile_bundle_id(bundle.profile.as_ref().unwrap()).as_ref(), Some(id));
    }
    let name = info(&signed).get("CFBundleExecutable").unwrap().as_string().unwrap().to_string();
    let binary = std::fs::read(signed.join(name)).unwrap();
    let has = |needle: &[u8]| binary.windows(needle.len()).any(|w| w == needle);
    assert!(has(&certificate), "the certificate is in the signature");
    assert!(has(format!("{TEAM}.{main}").as_bytes()), "the entitlements are in the signature");
    assert!(signed.join("_CodeSignature/CodeResources").is_file());
    let _ = std::fs::remove_dir_all(&work);
}
