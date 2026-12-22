//! Shared OSV `querybatch` HTTP transport used by both CLI and Desktop.
//!
//! Lives in `sec-kit-net-probes` so `sec-kit-repo-audit` remains 100% offline.

use std::time::Duration;

/// OSV batch advisory query endpoint.
pub const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";

/// Post one batched `querybatch` JSON payload to OSV and return the parsed body.
pub async fn query_batch(body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let client = reqwest::Client::builder()
        .user_agent(format!("sec-kit/{}", sec_kit_core::VERSION))
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|error| format!("cannot initialize TLS client for OSV: {error}"))?;
    let payload = serde_json::to_string(body)
        .map_err(|error| format!("cannot serialize OSV request: {error}"))?;
    let response = client
        .post(OSV_BATCH_URL)
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .await
        .map_err(|error| format!("cannot reach the OSV advisory API: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("OSV returned HTTP {}", response.status()));
    }
    let text = response
        .text()
        .await
        .map_err(|error| format!("failed to read OSV response body: {error}"))?;
    serde_json::from_str(&text)
        .map_err(|error| format!("OSV returned an unexpected response body: {error}"))
}
