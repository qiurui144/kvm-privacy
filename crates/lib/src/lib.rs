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

//! # kvm-privacy
//!
//! Standalone privacy redaction SDK. Provides regex-based PII detection
//! over text and pixel-level NV12 redaction. NPU-backed face / OCR
//! detection is **not** included here — see the parent KVM project
//! (`privacy/info-privacy-rs/src/detectors/face_det.rs` +
//! `parsers/ocr.rs`) for RKNN-based detectors that depend on
//! `librknnrt.so` and Rockchip RK3588 hardware.
//!
//! ## Layers
//!
//! - [`Rule`] — PII rule kinds (CN phone, mainland ID, bank card, API key)
//! - [`Bbox`] — pixel bounding box `[x, y, w, h]`
//! - [`Match`] — one detected PII occurrence in source text
//! - [`detect_pii`] — regex-only detection (no NPU, no NER)
//! - [`redact_nv12`] — in-place fill black on NV12 Y + UV planes
//!
//! ## Scope
//!
//! Detection here is **regex-only**: cheap, deterministic, no model
//! dependency. Validation (Luhn / GB11643 / phone-prefix whitelist)
//! reduces false positives but is intentionally simpler than the
//! parent KVM `info-privacy-rs` checksum suite. Callers that need
//! checksums or RKNN face detection should embed the full KVM crate.

use serde::{Deserialize, Serialize};

mod patterns;

#[cfg(test)]
mod tests;

// ── Public types ────────────────────────────────────────────────────────

/// Pixel-space bounding box on an image frame.
///
/// Layout is `(x, y, w, h)` in pixels, top-left origin. Used both for
/// OCR-text source rectangles and for redaction-target rectangles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Bbox {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Bbox {
    pub fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }
}

/// PII rule kinds the regex engine understands.
///
/// This is a **deliberately small** enum — the four rules below cover
/// the most common Chinese-context PII leaks that a remote-KVM /
/// terminal-recording flow needs to scrub before persistence. Callers
/// needing email / license-plate / face / NER name detection should
/// embed the parent KVM `info-privacy-rs` crate which supports the
/// fuller [`EntityType`] taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    /// Chinese mainland mobile phone (11-digit, prefix-whitelist validated).
    Phone,
    /// PRC resident ID card (18-digit, GB11643 check-digit validated).
    IdCard,
    /// Bank card number (13-19 digit, Luhn validated).
    BankCard,
    /// Generic API-key/token shape (common SaaS provider prefixes).
    ApiKey,
}

impl Rule {
    /// Stable string form for JSON contracts and audit logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Rule::Phone    => "phone",
            Rule::IdCard   => "id_card",
            Rule::BankCard => "bank_card",
            Rule::ApiKey   => "api_key",
        }
    }

    /// All known rules — useful as fail-closed default when caller
    /// omits a rule list ("redact everything we know how to").
    pub fn all() -> &'static [Rule] {
        &[Rule::Phone, Rule::IdCard, Rule::BankCard, Rule::ApiKey]
    }
}

/// One detected PII occurrence.
///
/// `start` / `end` are **byte offsets** into the source `&str`, not
/// character indices — they slice directly into UTF-8.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Match {
    pub rule:  Rule,
    /// Byte offset (UTF-8) where the match starts in source text.
    pub start: usize,
    /// Byte offset (UTF-8, exclusive) where the match ends.
    pub end:   usize,
    /// The literal matched substring.
    pub value: String,
    /// Detection confidence in `[0.0, 1.0]`. Regex+checksum → 0.85;
    /// regex-only → 0.70. Provided so downstream filters can threshold.
    pub confidence: f32,
}

/// Errors callers can hit from the public surface.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid NV12 frame: width*height*3/2 = {expected}, got {actual} bytes")]
    Nv12Size { expected: usize, actual: usize },

    #[error("bbox {bbox:?} out of frame bounds {width}x{height}")]
    BboxOutOfBounds { bbox: Bbox, width: u32, height: u32 },
}

// ── PII detection ───────────────────────────────────────────────────────

/// Detect PII matches in `text` using `rules` (regex-only).
///
/// Returns matches in order of appearance. Overlapping matches are
/// permitted — caller is responsible for picking a non-overlap policy
/// if needed. Empty `rules` returns an empty vec.
pub fn detect_pii(text: &str, rules: &[Rule]) -> Vec<Match> {
    let mut out: Vec<Match> = Vec::new();

    for rule in rules {
        let regex = patterns::regex_for(*rule);
        for m in regex.find_iter(text) {
            let value = m.as_str().to_string();
            if !patterns::validate(*rule, &value) {
                continue;
            }
            let confidence = patterns::confidence_for(*rule);
            out.push(Match {
                rule:  *rule,
                start: m.start(),
                end:   m.end(),
                value,
                confidence,
            });
        }
    }

    // De-dup: an 18-digit ID card matches the bank-card regex too —
    // drop the bank-card duplicate at the exact same byte range.
    out.sort_by_key(|m| (m.start, m.end));
    let id_ranges: std::collections::HashSet<(usize, usize)> = out
        .iter()
        .filter(|m| m.rule == Rule::IdCard)
        .map(|m| (m.start, m.end))
        .collect();
    out.retain(|m| !(m.rule == Rule::BankCard && id_ranges.contains(&(m.start, m.end))));

    out
}

// ── NV12 redaction ──────────────────────────────────────────────────────

/// Fill the given bboxes with black on an in-place NV12 buffer.
///
/// NV12 layout is `Y plane (w*h) || interleaved UV plane (w*h/2)`.
/// Fill = `Y := 0x00`, `UV := 0x80 0x80` (black, chroma neutral).
///
/// For each bbox, both Y and UV are written. Subsampling means UV is
/// 2× downsampled in each axis, so odd `x` / `y` / `w` / `h` are
/// rounded down to even on the UV plane (slight under-redact at
/// 1-pixel borders — acceptable for typical text-size redact targets).
///
/// **Fail-closed by design**: this function never silently skips
/// bboxes; out-of-bound bboxes return [`Error::BboxOutOfBounds`] and
/// the buffer is left **partially redacted** (earlier bboxes already
/// written). Callers should treat any error as "frame must be dropped"
/// per parent KVM fail-closed policy.
pub fn redact_nv12(
    image: &mut [u8],
    width: u32,
    height: u32,
    bboxes: &[Bbox],
) -> Result<(), Error> {
    let w = width as usize;
    let h = height as usize;
    let expected = w * h * 3 / 2;
    if image.len() != expected {
        return Err(Error::Nv12Size {
            expected,
            actual: image.len(),
        });
    }

    let y_plane_len = w * h;

    for bbox in bboxes {
        // bbox bounds check
        if bbox.x.saturating_add(bbox.w) > width
            || bbox.y.saturating_add(bbox.h) > height
            || bbox.w == 0
            || bbox.h == 0
        {
            return Err(Error::BboxOutOfBounds {
                bbox: *bbox,
                width,
                height,
            });
        }

        // ── Y plane: fill 0x00 ──────────────────────────────────────────
        let bx = bbox.x as usize;
        let by = bbox.y as usize;
        let bw = bbox.w as usize;
        let bh = bbox.h as usize;
        for row in by..by + bh {
            let start = row * w + bx;
            let end   = start + bw;
            image[start..end].fill(0x00);
        }

        // ── UV plane: subsampled by 2, fill 0x80 0x80 ───────────────────
        // Round x/y down to even (start of a 2x2 macroblock) and round
        // w/h up so the redact box fully covers fractional macroblocks.
        let uv_x  = bx & !1;
        let uv_y  = by & !1;
        let uv_x2 = (bx + bw + 1) & !1;
        let uv_y2 = (by + bh + 1) & !1;
        let uv_rows = (uv_y / 2)..(uv_y2 / 2);
        for uv_row in uv_rows {
            let row_start = y_plane_len + uv_row * w;
            for uv_col_pair in (uv_x / 2)..(uv_x2 / 2) {
                let off = row_start + uv_col_pair * 2;
                if off + 1 < image.len() {
                    image[off]     = 0x80;
                    image[off + 1] = 0x80;
                }
            }
        }
    }
    Ok(())
}

/// Convenience: produce an [`Bbox`] list from a slice of OCR text +
/// bbox tuples, keeping only those whose text contains at least one
/// PII match under the given rules. Useful for "OCR → redact"
/// pipelines where the caller doesn't want to surface individual
/// match offsets and just needs the redact-target rectangles.
pub fn bboxes_to_redact(
    ocr_text: &[(String, Bbox)],
    rules: &[Rule],
) -> Vec<Bbox> {
    ocr_text
        .iter()
        .filter(|(t, _)| !detect_pii(t, rules).is_empty())
        .map(|(_, b)| *b)
        .collect()
}
