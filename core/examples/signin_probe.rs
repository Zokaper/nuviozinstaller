//! `cargo run -p nuvioz-installer-core --example signin_probe [server ...]`: one sign-in per server with a fake account
//! and a brand-new identity, and what Apple answers. Reaches the anisette servers and Apple, never a real Apple
//! Account, and never this computer's own saved identity (everything stays in memory).
//!
//! Apple refuses an unacceptable identity before it looks at the account, so "wrong password" (-20101, -20970, …) means
//! the server and client info work, and -80045, -29004 or a 503 means they don't.
use isideload::{auth::apple_account::AppleAccount, util::storage::InMemoryStorage};
use nuvioz_installer_core::{account, identity};

#[tokio::main]
async fn main() {
    nuvioz_installer_core::init();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `--server-info`: sign in as whatever Mac the server reports, like isideload 0.4.6 did, to compare.
    let server_info = args.iter().any(|a| a == "--server-info");
    args.retain(|a| a != "--server-info");
    let signing = identity::Signing::built_in();
    let servers = if args.is_empty() { signing.servers.clone() } else { args };
    let never = |_p: account::TwoFactorPrompt| async { Ok::<_, account::Report>(account::TwoFactorReply::Abort) };
    for server in servers {
        let provider = identity::provider(Box::new(InMemoryStorage::new()), &server, &signing.client).expect("provider");
        let provider = if server_info { provider.set_client_info_override(None) } else { provider };
        let result = match AppleAccount::builder("nuvioz-probe-no-such-account@example.com").anisette_provider(provider).build().await {
            Ok(mut account) => account.login("not-a-real-password", never).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => println!("{server}: signed in (unexpected)"),
            Err(e) => {
                let e = account::classify(&format!("{e}"));
                println!("{server}: {:?} {:?} {}", e.kind, e.code, e.summary);
            }
        }
    }
}
