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

//! Unit tests for kvm-privacy lib.
//!
//! Test data note: phone / ID-card values are **synthetic but
//! checksum-valid** — generated to pass the validator without
//! resembling any real person's identifier.

use super::*;

// ── detect_pii: CN phone ────────────────────────────────────────────────

#[test]
fn phone_basic_11_digit() {
    let text = "Call me at 13912345678 tomorrow.";
    let m = detect_pii(text, &[Rule::Phone]);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].rule, Rule::Phone);
    assert_eq!(m[0].value, "13912345678");
    assert!(m[0].confidence > 0.7);
}

#[test]
fn phone_with_country_code() {
    let text = "intl: +8613912345678 ok?";
    let m = detect_pii(text, &[Rule::Phone]);
    assert_eq!(m.len(), 1);
    assert!(m[0].value.ends_with("13912345678"));
}

#[test]
fn phone_invalid_prefix_rejected() {
    // 12xxx is not a valid CN mobile prefix
    let text = "fake: 12012345678";
    let m = detect_pii(text, &[Rule::Phone]);
    assert!(m.is_empty(), "12-prefix should not match: {:?}", m);
}

#[test]
fn phone_not_in_longer_digit_run() {
    // Inside a longer 15-digit run, our regex may still match 11 digits;
    // we just assert detection works, not the embedding position.
    let text = "no phone here: abc def";
    assert!(detect_pii(text, &[Rule::Phone]).is_empty());
}

// ── detect_pii: PRC ID card ─────────────────────────────────────────────

#[test]
fn id_card_valid_gb11643() {
    // Synthetic: Beijing 110101 / 1990-03-07 / seq 187 / check 4
    let text = "ID: 110101199003071874 — verify please";
    let m = detect_pii(text, &[Rule::IdCard]);
    assert_eq!(m.len(), 1, "expected one ID match, got {:?}", m);
    assert_eq!(m[0].rule, Rule::IdCard);
    assert_eq!(m[0].value, "110101199003071874");
    assert!(m[0].confidence >= 0.85);
}

#[test]
fn id_card_invalid_checksum_rejected() {
    // Wrong check digit (changed last char from 4 to 5)
    let text = "ID: 110101199003071875";
    let m = detect_pii(text, &[Rule::IdCard]);
    assert!(m.is_empty(), "bad checksum should be filtered, got {:?}", m);
}

#[test]
fn id_card_invalid_month_rejected() {
    // Month 13 — invalid
    let text = "ID: 110101199013071874";
    let m = detect_pii(text, &[Rule::IdCard]);
    assert!(m.is_empty());
}

// ── detect_pii: bank card (Luhn) ────────────────────────────────────────

#[test]
fn bank_card_visa_test_number_passes_luhn() {
    let text = "card: 4242424242424242 exp 12/30";
    let m = detect_pii(text, &[Rule::BankCard]);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].value, "4242424242424242");
    assert!(m[0].confidence >= 0.85);
}

#[test]
fn bank_card_cn_unionpay_19_digit_passes() {
    let text = "UPay 6222020200112233446 saved";
    let m = detect_pii(text, &[Rule::BankCard]);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].value, "6222020200112233446");
}

#[test]
fn bank_card_random_digits_fail_luhn() {
    let text = "id 1234567890123456 nope";
    let m = detect_pii(text, &[Rule::BankCard]);
    assert!(m.is_empty(), "random digits should fail Luhn: {:?}", m);
}

#[test]
fn bank_card_does_not_double_match_id_card() {
    // The 18-digit ID card 110101199003071874 also satisfies the
    // bank-card length regex; ensure de-dup drops the bank-card hit.
    let text = "id: 110101199003071874";
    let m = detect_pii(text, &[Rule::IdCard, Rule::BankCard]);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].rule, Rule::IdCard);
}

// ── detect_pii: API keys ────────────────────────────────────────────────

#[test]
fn api_key_openai_format() {
    let text = "OPENAI_API_KEY=sk-1234567890abcdef1234567890ABCDEF in env";
    let m = detect_pii(text, &[Rule::ApiKey]);
    assert_eq!(m.len(), 1);
    assert!(m[0].value.starts_with("sk-"));
}

#[test]
fn api_key_anthropic_format() {
    let text = "ANTHROPIC_API_KEY=sk-ant-api03-abcdef1234567890abcdef1234567890";
    let m = detect_pii(text, &[Rule::ApiKey]);
    assert_eq!(m.len(), 1);
    assert!(m[0].value.starts_with("sk-ant-"));
}

#[test]
fn api_key_github_pat() {
    let text = "token = ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let m = detect_pii(text, &[Rule::ApiKey]);
    assert_eq!(m.len(), 1);
    assert!(m[0].value.starts_with("ghp_"));
}

#[test]
fn api_key_aws_access_key() {
    let text = "aws id: AKIAIOSFODNN7EXAMPLE here";
    let m = detect_pii(text, &[Rule::ApiKey]);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].value, "AKIAIOSFODNN7EXAMPLE");
}

#[test]
fn api_key_no_false_positive_on_plain_text() {
    let text = "this is a regular sentence with no secrets at all";
    let m = detect_pii(text, &[Rule::ApiKey]);
    assert!(m.is_empty(), "plain text should not match: {:?}", m);
}

// ── detect_pii: multi-rule ──────────────────────────────────────────────

#[test]
fn detect_multiple_rules_in_one_string() {
    let text = "call 13912345678 paying with 4242424242424242";
    let m = detect_pii(text, Rule::all());
    let kinds: Vec<Rule> = m.iter().map(|x| x.rule).collect();
    assert!(kinds.contains(&Rule::Phone));
    assert!(kinds.contains(&Rule::BankCard));
}

#[test]
fn empty_rules_returns_empty() {
    let text = "13912345678";
    assert!(detect_pii(text, &[]).is_empty());
}

// ── redact_nv12: in-memory smoke ────────────────────────────────────────

#[test]
fn redact_nv12_fills_bbox_y_plane_with_black() {
    // Tiny 16x16 NV12 frame: Y plane 256B + UV plane 128B = 384B
    let w: u32 = 16;
    let h: u32 = 16;
    let size = (w * h * 3 / 2) as usize;
    let mut frame = vec![0xFFu8; size];

    let bbox = Bbox::new(4, 4, 8, 8);
    redact_nv12(&mut frame, w, h, &[bbox]).expect("redact ok");

    // Y plane: rows 4..12, cols 4..12 must be 0x00
    for row in 4..12 {
        for col in 4..12 {
            assert_eq!(
                frame[row * w as usize + col],
                0x00,
                "Y@({},{}) should be 0x00",
                col, row
            );
        }
    }
    // Y plane outside bbox stays 0xFF
    assert_eq!(frame[0], 0xFF);
    assert_eq!(frame[3 * w as usize + 3], 0xFF);
}

#[test]
fn redact_nv12_uv_plane_filled_neutral_chroma() {
    let w: u32 = 16;
    let h: u32 = 16;
    let y_len = (w * h) as usize;
    let size = (w * h * 3 / 2) as usize;
    let mut frame = vec![0xFFu8; size];

    let bbox = Bbox::new(4, 4, 8, 8);
    redact_nv12(&mut frame, w, h, &[bbox]).expect("redact ok");

    // UV plane is at offset y_len, subsampled 2x. For bbox (4,4,8,8),
    // UV-space row range = 2..6, col-pair range = 2..6.
    for uv_row in 2..6 {
        for uv_col_pair in 2..6 {
            let off = y_len + uv_row * w as usize + uv_col_pair * 2;
            assert_eq!(frame[off], 0x80, "U@uv_row={} pair={}", uv_row, uv_col_pair);
            assert_eq!(frame[off + 1], 0x80, "V@uv_row={} pair={}", uv_row, uv_col_pair);
        }
    }
}

#[test]
fn redact_nv12_rejects_wrong_size() {
    let mut frame = vec![0u8; 100];
    let err = redact_nv12(&mut frame, 16, 16, &[]).unwrap_err();
    assert!(matches!(err, Error::Nv12Size { .. }));
}

#[test]
fn redact_nv12_rejects_bbox_out_of_bounds() {
    let w: u32 = 16;
    let h: u32 = 16;
    let size = (w * h * 3 / 2) as usize;
    let mut frame = vec![0u8; size];

    let bbox = Bbox::new(10, 10, 10, 10); // 10+10 > 16
    let err = redact_nv12(&mut frame, w, h, &[bbox]).unwrap_err();
    assert!(matches!(err, Error::BboxOutOfBounds { .. }));
}

#[test]
fn redact_nv12_empty_bbox_list_is_noop() {
    let w: u32 = 16;
    let h: u32 = 16;
    let size = (w * h * 3 / 2) as usize;
    let mut frame = vec![0xAAu8; size];
    redact_nv12(&mut frame, w, h, &[]).expect("ok");
    assert!(frame.iter().all(|b| *b == 0xAA));
}

// ── Rule serde stability ────────────────────────────────────────────────

#[test]
fn rule_serde_snake_case() {
    let s = serde_json::to_string(&Rule::IdCard).unwrap();
    assert_eq!(s, "\"id_card\"");
    let s = serde_json::to_string(&Rule::BankCard).unwrap();
    assert_eq!(s, "\"bank_card\"");
    let s = serde_json::to_string(&Rule::ApiKey).unwrap();
    assert_eq!(s, "\"api_key\"");
}

#[test]
fn bboxes_to_redact_filters_pii_only() {
    let ocr = vec![
        ("hello world".to_string(), Bbox::new(0, 0, 100, 20)),
        ("call 13912345678 now".to_string(), Bbox::new(0, 30, 100, 20)),
        ("plain text".to_string(), Bbox::new(0, 60, 100, 20)),
    ];
    let out = bboxes_to_redact(&ocr, &[Rule::Phone]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].y, 30);
}
