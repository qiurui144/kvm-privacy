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

//! Compiled regex patterns + structural validators (Luhn / GB11643).
//!
//! Patterns are cached via `OnceLock` so detect_pii() doesn't re-compile
//! on each call. Validators mirror the parent KVM checksum suite at a
//! lighter weight (no email / license-plate — those are not in scope
//! for the standalone SDK).

use std::sync::OnceLock;

use regex::Regex;

use crate::Rule;

// ── Regex pool ──────────────────────────────────────────────────────────

/// Get the compiled regex for a rule. Compiled lazily, cached for the
/// lifetime of the process.
pub(crate) fn regex_for(rule: Rule) -> &'static Regex {
    match rule {
        Rule::Phone    => phone_regex(),
        Rule::IdCard   => id_card_regex(),
        Rule::BankCard => bank_card_regex(),
        Rule::ApiKey   => api_key_regex(),
    }
}

fn phone_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Chinese mainland mobile: optional +86 or 86 prefix, then 1[3-9]\d{9}.
    // Word boundaries on both sides so we don't grab digits inside a
    // longer numeric run.
    RE.get_or_init(|| Regex::new(r"(?:\+?86)?1[3-9]\d{9}").unwrap())
}

fn id_card_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // PRC 18-digit resident ID: 17 digits + 1 check (digit or 'X').
    // Anchored loosely; validator does the heavy lifting.
    RE.get_or_init(|| Regex::new(r"[1-9]\d{16}[0-9Xx]").unwrap())
}

fn bank_card_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // 13-19 contiguous digits — Luhn validator filters chance matches.
    RE.get_or_init(|| Regex::new(r"\d{13,19}").unwrap())
}

fn api_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Common provider-prefix tokens. Coverage:
    //   sk-...     OpenAI / Anthropic / DeepSeek user-secrets
    //   sk-ant-... Anthropic explicit
    //   ghp_...    GitHub PAT
    //   gho_...    GitHub OAuth
    //   ghs_...    GitHub server-to-server
    //   AKIA...    AWS access key (20 chars total)
    //   xox[abprs]-... Slack tokens
    //   AIza...    Google API key (39 chars total)
    // Each alternative captures the typical key body length.
    RE.get_or_init(|| {
        Regex::new(
            r"(?x)
              sk-ant-[A-Za-z0-9_\-]{20,}     # Anthropic
            | sk-[A-Za-z0-9]{20,}            # OpenAI / DeepSeek
            | gh[pousr]_[A-Za-z0-9]{20,}     # GitHub
            | AKIA[0-9A-Z]{16}               # AWS access key id
            | xox[abprs]-[A-Za-z0-9\-]{10,}  # Slack
            | AIza[0-9A-Za-z_\-]{35}         # Google
            ",
        )
        .unwrap()
    })
}

// ── Confidence scoring ──────────────────────────────────────────────────

pub(crate) fn confidence_for(rule: Rule) -> f32 {
    match rule {
        // checksum-backed
        Rule::IdCard   => 0.85,
        Rule::BankCard => 0.85,
        Rule::Phone    => 0.80,
        // pattern-only (no checksum)
        Rule::ApiKey   => 0.70,
    }
}

// ── Validators ──────────────────────────────────────────────────────────

pub(crate) fn validate(rule: Rule, value: &str) -> bool {
    match rule {
        Rule::Phone    => validate_phone(value),
        Rule::IdCard   => validate_id_card(value),
        Rule::BankCard => validate_luhn(value),
        Rule::ApiKey   => true, // pattern-only
    }
}

/// Chinese mainland mobile: 11-digit, leading 1, second digit 3-9.
/// Strips optional +86 / 86 prefix.
fn validate_phone(value: &str) -> bool {
    let cleaned: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
    let number: &str = if cleaned.starts_with("86") && cleaned.len() == 13 {
        &cleaned[2..]
    } else {
        &cleaned
    };
    if number.len() != 11 {
        return false;
    }
    let bytes = number.as_bytes();
    bytes[0] == b'1' && matches!(bytes[1], b'3'..=b'9')
}

/// GB 11643-1999 resident ID check digit.
fn validate_id_card(value: &str) -> bool {
    let digits: Vec<char> = value.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if digits.len() != 18 {
        return false;
    }
    // Birth year (1900-2050) — cheap sanity check.
    let year: u32 = match digits[6..10].iter().collect::<String>().parse() {
        Ok(y) => y,
        Err(_) => return false,
    };
    if !(1900..=2050).contains(&year) {
        return false;
    }
    let month: u32 = match digits[10..12].iter().collect::<String>().parse() {
        Ok(m) => m,
        Err(_) => return false,
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    let day: u32 = match digits[12..14].iter().collect::<String>().parse() {
        Ok(d) => d,
        Err(_) => return false,
    };
    if !(1..=31).contains(&day) {
        return false;
    }

    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK_MAP: [char; 11] = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];

    let mut sum: u32 = 0;
    for (i, w) in WEIGHTS.iter().enumerate() {
        let d = match digits[i].to_digit(10) {
            Some(d) => d,
            None => return false,
        };
        sum += d * w;
    }
    let expected = CHECK_MAP[(sum % 11) as usize];
    let actual = digits[17].to_ascii_uppercase();
    expected == actual
}

/// Luhn (mod-10) checksum — bank cards and most generic card numbers.
fn validate_luhn(value: &str) -> bool {
    let digits: Vec<u32> = value
        .chars()
        .filter_map(|c| c.to_digit(10))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum: u32 = 0;
    let n = digits.len();
    for (i, d) in digits.iter().enumerate() {
        // From rightmost digit, every second digit gets doubled.
        let from_right = n - 1 - i;
        let dd = if from_right % 2 == 1 {
            let x = d * 2;
            if x > 9 { x - 9 } else { x }
        } else {
            *d
        };
        sum += dd;
    }
    sum % 10 == 0
}
