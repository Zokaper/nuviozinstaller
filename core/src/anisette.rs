//! A harmless reachability check of the sign-in ("anisette") servers, for diagnostics. Which servers and why:
//! `identity`.
use isideload::anisette::{remote_v3::RemoteV3AnisetteProvider, AnisetteProvider};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnisetteCheck {
    pub server: String,
    pub reachable: bool,
    pub detail: String,
}

/// Asks the server for its client identity. Harmless: no Apple ID, nothing provisioned or stored.
pub async fn check(server: &str) -> AnisetteCheck {
    let result = async {
        let provider = RemoteV3AnisetteProvider::default_provider()
            .map_err(|e| e.to_string())?
            .set_url(server)
            // Ask the server itself, not isideload's built-in answer.
            .set_client_info_override(None);
        provider.get_client_info().await.map_err(|e| e.to_string())
    }
    .await;
    match result {
        Ok(info) => AnisetteCheck { server: server.into(), reachable: true, detail: info.client_info },
        Err(e) => AnisetteCheck { server: server.into(), reachable: false, detail: e },
    }
}
