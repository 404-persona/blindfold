use serde::{Deserialize, Serialize};

/// Database version header (`header.json`).
///
/// `pird --gen-header` writes only: rows, cols, db_version, public_params_b64,
/// request_len, response_len. The builder adds the remaining fields, so those
/// carry `#[serde(default)]` to let gen-header output deserialize. Unknown
/// fields are ignored (serde default behaviour; no `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Header format version (builder).
    #[serde(default)]
    pub format: u32,
    /// PIR method, "hintless-v1" (builder).
    #[serde(default)]
    pub method: String,
    /// Region, e.g. "eu" (builder).
    #[serde(default)]
    pub region: String,
    pub db_version: u64,
    /// Build time (builder).
    #[serde(default)]
    pub built_at: String,
    pub rows: u64,
    pub cols: u64,
    /// Bytes per slot, 64 (builder).
    #[serde(default)]
    pub slot_bytes: u32,
    /// 16-byte SipHash key as hex (builder).
    #[serde(default)]
    pub hash_key_hex: String,
    pub public_params_b64: String,
    /// SHA-256 of the database (builder).
    #[serde(default)]
    pub db_sha256: String,
    /// Exact request frame length in bytes (pird).
    pub request_len: u64,
    /// Exact response frame length in bytes (pird).
    pub response_len: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> Header {
        Header {
            format: 1,
            method: "hintless-v1".into(),
            region: "eu".into(),
            db_version: 42,
            built_at: "2026-11-27T10:00:00Z".into(),
            rows: 2048,
            cols: 40960,
            slot_bytes: 64,
            hash_key_hex: "00".repeat(16),
            public_params_b64: "AAAA".into(),
            db_sha256: "ab".repeat(32),
            request_len: 1000,
            response_len: 2000,
        }
    }

    #[test]
    fn header_json_roundtrip() {
        let h = full();
        let s = serde_json::to_string(&h).unwrap();
        assert_eq!(serde_json::from_str::<Header>(&s).unwrap(), h);
    }

    #[test]
    fn gen_header_output_deserializes_and_unknown_fields_ignored() {
        let s = r#"{"rows":128,"cols":64,"db_version":7,"public_params_b64":"QQ==",
                    "request_len":11,"response_len":22,"future_field":[1,2]}"#;
        let h: Header = serde_json::from_str(s).unwrap();
        assert_eq!((h.rows, h.cols, h.db_version), (128, 64, 7));
        assert_eq!((h.request_len, h.response_len), (11, 22));
        assert_eq!(h.format, 0);
        assert!(h.hash_key_hex.is_empty());
    }
}
