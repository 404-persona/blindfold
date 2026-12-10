//! Second channel: `witness.json` is a list of `{kind, version, sha256}`. Append only.

use serde::{Deserialize, Serialize};

/// `kind` is `"snapshot"`, `"delta"` or `"pir-header"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessEntry {
    pub kind: String,
    pub version: u64,
    pub sha256: String,
}

/// True when the exact `(kind, version, sha256)` is listed (hex compared case-insensitively).
pub fn witness_contains(w: &[WitnessEntry], kind: &str, version: u64, sha256_hex: &str) -> bool {
    w.iter()
        .any(|e| e.kind == kind && e.version == version && e.sha256.eq_ignore_ascii_case(sha256_hex))
}
