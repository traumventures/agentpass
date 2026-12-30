//! Calls to the daemon's JSON API.

use agentpass_protocol::{
    ApiError, CreateItem, EditOp, EditRequest, EditResult, FlowCompletion, FlowInfo, FlowResult,
    KnownVault, OpenVault, OpenedVault, RevealRequest, RevealResult, TOKEN_HEADER,
};
use gloo_net::http::{Request, Response};

async fn error_of(resp: Response) -> String {
    match resp.json::<ApiError>().await {
        Ok(e) => e.error,
        Err(_) => format!("agentpass returned HTTP {}", resp.status()),
    }
}

fn network(e: gloo_net::Error) -> String {
    format!("Could not reach the agentpass daemon ({e}). Is it still running?")
}

pub async fn flow_info(token: &str) -> Result<FlowInfo, String> {
    let resp = Request::get("/api/flow")
        .header(TOKEN_HEADER, token)
        .send()
        .await
        .map_err(network)?;
    if !resp.ok() {
        return Err(error_of(resp).await);
    }
    resp.json()
        .await
        .map_err(|e| format!("Unexpected response: {e}"))
}

pub async fn complete(token: &str, body: &FlowCompletion) -> Result<String, String> {
    let resp = Request::post("/api/flow/complete")
        .header(TOKEN_HEADER, token)
        .json(body)
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(network)?;
    if !resp.ok() {
        return Err(error_of(resp).await);
    }
    let result: FlowResult = resp
        .json()
        .await
        .map_err(|e| format!("Unexpected response: {e}"))?;
    Ok(result.message)
}

pub async fn edit(token: &str, ops: Vec<EditOp>) -> Result<EditResult, String> {
    let resp = Request::post("/api/edit")
        .header(TOKEN_HEADER, token)
        .json(&EditRequest { ops })
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(network)?;
    if !resp.ok() {
        return Err(error_of(resp).await);
    }
    resp.json()
        .await
        .map_err(|e| format!("Unexpected response: {e}"))
}

pub async fn reveal(
    token: &str,
    key: &str,
    field: &str,
    auth: crate::webauthn::PrfResult,
    code: bool,
) -> Result<RevealResult, String> {
    let body = RevealRequest {
        key: key.to_owned(),
        field: field.to_owned(),
        credential_id: auth.credential_id,
        prf_output: auth.prf_output,
        code,
    };
    let resp = Request::post("/api/reveal")
        .header(TOKEN_HEADER, token)
        .json(&body)
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(network)?;
    if !resp.ok() {
        return Err(error_of(resp).await);
    }
    resp.json()
        .await
        .map_err(|e| format!("Unexpected response: {e}"))
}

pub async fn vaults() -> Result<Vec<KnownVault>, String> {
    let resp = Request::get("/api/vaults").send().await.map_err(network)?;
    if !resp.ok() {
        return Err(error_of(resp).await);
    }
    resp.json()
        .await
        .map_err(|e| format!("Unexpected response: {e}"))
}

/// Saves one new item into a vault, locked or not. No passkey: the daemon seals
/// the values to the vault's public key and refuses a name that is taken.
pub async fn create_item(path: &str, ops: Vec<EditOp>) -> Result<EditResult, String> {
    let resp = Request::post("/api/vaults/create")
        .json(&CreateItem {
            path: path.to_owned(),
            ops,
        })
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(network)?;
    if !resp.ok() {
        return Err(error_of(resp).await);
    }
    resp.json()
        .await
        .map_err(|e| format!("Unexpected response: {e}"))
}

pub async fn open_vault(path: &str) -> Result<String, String> {
    let resp = Request::post("/api/vaults/open")
        .json(&OpenVault {
            path: path.to_owned(),
        })
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(network)?;
    if !resp.ok() {
        return Err(error_of(resp).await);
    }
    let opened: OpenedVault = resp
        .json()
        .await
        .map_err(|e| format!("Unexpected response: {e}"))?;
    Ok(opened.token)
}
