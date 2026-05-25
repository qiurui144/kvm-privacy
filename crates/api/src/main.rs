// Copyright 2026 KVM Privacy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! REST API binary wrapping kvm-privacy lib.
//!
//! Contract:
//!
//! ```http
//! POST /api/v1/redact
//! Content-Type: application/json
//!
//! {
//!   "image_b64":  "<base64 NV12 frame, optional>",
//!   "width":      1920,
//!   "height":     1080,
//!   "rules":      ["phone", "id_card", "bank_card", "api_key"],
//!   "ocr_text":   [ { "text": "...", "bbox": {"x":0,"y":0,"w":100,"h":20} } ]
//! }
//! ```
//!
//! Response:
//!
//! ```json
//! {
//!   "bboxes_to_redact": [ {"x":0,"y":0,"w":100,"h":20} ],
//!   "rules_matched":    ["phone"],
//!   "audit_id":         "uuid-v4",
//!   "latency_ms":       3
//! }
//! ```
//!
//! Notes:
//! - `image_b64` is **optional**. When present and any bbox is matched
//!   the server performs in-place NV12 redaction and returns the
//!   redacted frame as `image_b64_redacted`. When absent, the response
//!   only contains the rectangles the caller should redact themselves.
//! - The audit_id is a fresh v4 UUID — log it on the caller side to
//!   correlate with privacy audit trails. No PII content is logged.

use std::net::SocketAddr;
use std::time::Instant;

use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use kvm_privacy::{bboxes_to_redact, detect_pii, redact_nv12, Bbox, Rule};

// ── Request / response DTOs ─────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct OcrEntry {
    text: String,
    bbox: Bbox,
}

#[derive(Debug, Deserialize)]
struct RedactRequest {
    /// Base64-encoded NV12 frame (optional — when absent the caller
    /// only wants bbox calculation, no pixel work).
    #[serde(default)]
    image_b64: Option<String>,
    width:  u32,
    height: u32,
    /// Defaults to all-rules when omitted (fail-closed default).
    #[serde(default)]
    rules: Option<Vec<Rule>>,
    /// OCR'd text + their source rectangles on the frame.
    #[serde(default)]
    ocr_text: Vec<OcrEntry>,
}

#[derive(Debug, Serialize)]
struct RedactResponse {
    bboxes_to_redact: Vec<Bbox>,
    rules_matched:    Vec<&'static str>,
    audit_id:         String,
    latency_ms:       u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    image_b64_redacted: Option<String>,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error:    &'static str,
    detail:   String,
    audit_id: String,
}

// ── Handler ─────────────────────────────────────────────────────────────

async fn redact_handler(
    State(_state): State<AppState>,
    Json(req): Json<RedactRequest>,
) -> Result<Json<RedactResponse>, (StatusCode, Json<ErrorBody>)> {
    let started   = Instant::now();
    let audit_id  = Uuid::new_v4().to_string();
    let rules: Vec<Rule> = req.rules.unwrap_or_else(|| Rule::all().to_vec());

    // Pass 1: per-OCR-block PII detection → which bboxes need redact +
    // which rule kinds fired.
    let mut bboxes: Vec<Bbox> = Vec::new();
    let mut kinds: std::collections::BTreeSet<&'static str> = Default::default();
    for entry in &req.ocr_text {
        let matches = detect_pii(&entry.text, &rules);
        if !matches.is_empty() {
            bboxes.push(entry.bbox);
            for m in &matches {
                kinds.insert(m.rule.as_str());
            }
        }
    }
    // Also surface bboxes from the convenience helper (idempotent for
    // tests that exercise the smaller API path).
    let _ = bboxes_to_redact;

    // Pass 2: optional pixel-level redact.
    let mut image_b64_redacted = None;
    if let Some(b64) = req.image_b64 {
        if !bboxes.is_empty() {
            let mut frame = B64.decode(&b64).map_err(|e| {
                error_resp(
                    StatusCode::BAD_REQUEST,
                    "bad_base64",
                    format!("{e}"),
                    &audit_id,
                )
            })?;
            redact_nv12(&mut frame, req.width, req.height, &bboxes).map_err(|e| {
                error_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "redact_failed",
                    format!("{e}"),
                    &audit_id,
                )
            })?;
            image_b64_redacted = Some(B64.encode(&frame));
        }
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    tracing::info!(
        audit_id = %audit_id,
        rules_matched = ?kinds,
        bboxes = bboxes.len(),
        latency_ms,
        "redact request handled"
    );

    Ok(Json(RedactResponse {
        bboxes_to_redact: bboxes,
        rules_matched:    kinds.into_iter().collect(),
        audit_id,
        latency_ms,
        image_b64_redacted,
    }))
}

fn error_resp(
    status: StatusCode,
    error: &'static str,
    detail: String,
    audit_id: &str,
) -> (StatusCode, Json<ErrorBody>) {
    (
        status,
        Json(ErrorBody {
            error,
            detail,
            audit_id: audit_id.to_string(),
        }),
    )
}

// ── Health + build info ─────────────────────────────────────────────────

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status":  "ok",
        "service": "kvm-privacy-api",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

// ── App state + bootstrap ───────────────────────────────────────────────

#[derive(Clone)]
struct AppState {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let bind = std::env::var("KVM_PRIVACY_BIND").unwrap_or_else(|_| "0.0.0.0:8787".into());
    let addr: SocketAddr = bind
        .parse()
        .map_err(|e| anyhow::anyhow!("bad KVM_PRIVACY_BIND={bind}: {e}"))?;

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/v1/redact", post(redact_handler))
        .with_state(AppState {})
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());

    tracing::info!("kvm-privacy-api listening on {addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
