//! `init_probe <account name> [server ...]`: only the first step of a sign-in, which names the account and carries no password,
//! for every server and client info, each with a brand-new identity in memory. A made-up name goes along to compare:
//! Apple gives -20970 for a name it does not know, so a real name that gets it too was turned away for something else.
use isideload::{anisette::AnisetteDataGenerator, auth::grandslam::GrandSlam, util::storage::InMemoryStorage};
use nuvioz_installer_core::identity::{self, Client};
use std::sync::Arc;

async fn first_step(name: &str, server: &str, client: Option<&Client>) -> Result<String, rootcause::Report> {
    let known = identity::Signing::built_in().client;
    let provider = identity::provider(Box::new(InMemoryStorage::new()), server, client.unwrap_or(&known))?;
    let provider = if client.is_none() { provider.set_client_info_override(None) } else { provider };
    let mut maker = AnisetteDataGenerator::new(Arc::new(tokio::sync::RwLock::new(provider)));
    let gs = Arc::new(GrandSlam::new(maker.get_client_info().await?, false, None).await?);
    let data = maker.get_anisette_data(gs.clone()).await?;
    let mut a = [0u8; 256];
    getrandom::fill(&mut a[1..]).expect("random");
    let mut request = plist::Dictionary::new();
    request.insert("A2k".into(), plist::Value::Data(a.to_vec()));
    let cpd = data.get_client_provided_data();
    request.insert("cpd".into(), cpd.into());
    request.insert("o".into(), "init".into());
    request.insert("ps".into(), plist::Value::Array(vec!["s2k".into(), "s2k_fo".into()]));
    request.insert("u".into(), name.into());
    let mut header = plist::Dictionary::new();
    header.insert("Version".into(), "1.0.1".into());
    let mut body = plist::Dictionary::new();
    body.insert("Header".into(), header.into());
    body.insert("Request".into(), request.into());
    let answer = gs.plist_request(&gs.get_url("gsService")?, &body, None, Some(1)).await?;
    let status = answer.get("Status").and_then(|s| s.as_dictionary());
    let code = status.and_then(|s| s.get("ec")).and_then(|c| c.as_signed_integer()).unwrap_or(0);
    let said = status.and_then(|s| s.get("em")).and_then(|m| m.as_string()).unwrap_or_default();
    Ok(format!("{code} {said}{}", if answer.contains_key("s") && answer.contains_key("B") { " KNOWN, asks for the password" } else { "" }))
}

#[tokio::main]
async fn main() {
    nuvioz_installer_core::init();
    let mut args = std::env::args().skip(1);
    let real = args.next().expect("an account name");
    let signing = identity::Signing::built_in();
    let servers: Vec<String> = args.collect();
    let servers = if servers.is_empty() { signing.servers.clone() } else { servers };
    for server in &servers {
        for (what, client) in [("ours", Some(&signing.client)), ("the server's own", None)] {
            for (who, name) in [("made-up", "nuvioz-probe-no-such-account@example.com"), ("real", real.as_str())] {
                let said = first_step(name, server, client).await.unwrap_or_else(|e| format!("{e}").lines().filter(|l| l.contains('●')).last().unwrap_or("?").trim().to_string());
                println!("{server} | {what} | {who}: {said}");
            }
        }
    }
}
