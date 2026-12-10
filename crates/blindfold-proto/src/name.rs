use crate::ProtoError;
use core::hash::Hasher;
use siphasher::sip::SipHasher13;

const MAX_NAME_BYTES: usize = 253;

/// The longest label DNS allows.
const MAX_LABEL_BYTES: usize = 63;

/// Lowercase, strip one trailing dot, require ASCII and at most 253 bytes,
/// no empty label, no label over 63 bytes and no `\` (so no escape such as
/// `\.` or `\156` can make one name look like another).
pub fn normalize(name: &str) -> Result<String, ProtoError> {
    if !name.is_ascii() || name.contains('\\') {
        return Err(ProtoError::InvalidName);
    }
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_BYTES {
        return Err(ProtoError::InvalidName);
    }
    if trimmed.split('.').any(|l| l.is_empty() || l.len() > MAX_LABEL_BYTES) {
        return Err(ProtoError::InvalidName);
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// SipHash-1-3 (key, domain ‖ name) as a u64.
fn sip(key: &[u8; 16], domain: &[u8], name: &str) -> u64 {
    let mut h = SipHasher13::new_with_key(key);
    h.write(domain);
    h.write(name.as_bytes());
    h.finish()
}

/// Column of an already normalized name: SipHash-1-3(key, "col" ‖ name) mod cols.
pub fn column_of(key: &[u8; 16], name: &str, cols: u64) -> u64 {
    sip(key, b"col", name) % cols
}

/// 8-byte tag of an already normalized name: first 8 bytes (little endian) of
/// SipHash-1-3(key, "tag" ‖ name). Never all-zero (0 marks an empty slot).
pub fn tag_of(key: &[u8; 16], name: &str) -> [u8; 8] {
    let mut t = sip(key, b"tag", name).to_le_bytes();
    if t == [0u8; 8] {
        t[0] = 1;
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_lowercases_and_strips_dot() {
        assert_eq!(normalize("WWW.Example.SE.").unwrap(), "www.example.se");
    }

    #[test]
    fn normalize_rejects_long_and_non_ascii() {
        let long = "a".repeat(254);
        assert_eq!(normalize(&long), Err(ProtoError::InvalidName));
        assert_eq!(normalize("räksmörgås.se"), Err(ProtoError::InvalidName));
        // 253 bytes in labels of 63: the longest name.
        let longest = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(normalize(&longest).is_ok());
        assert!(normalize(&format!("{longest}.")).is_ok());
        assert_eq!(normalize(&format!("{longest}a")), Err(ProtoError::InvalidName));
        assert_eq!(normalize(""), Err(ProtoError::InvalidName));
        assert_eq!(normalize("."), Err(ProtoError::InvalidName));
    }

    #[test]
    fn normalize_rejects_escapes_empty_and_long_labels() {
        for bad in ["x.loca\\l", "x.onio\\156", "a\\.b", "\\", "a..b", "..", "x..", ".x", "a.b.."] {
            assert_eq!(normalize(bad), Err(ProtoError::InvalidName), "{bad:?}");
        }
        assert_eq!(normalize(&format!("{}.se", "a".repeat(64))), Err(ProtoError::InvalidName));
        assert!(normalize(&format!("{}.se", "a".repeat(63))).is_ok());
    }

    #[test]
    fn column_and_tag_are_stable() {
        let key = [0u8; 16];
        // Vectors from an independent Python SipHash-1-3 (key = 16 zero bytes,
        // input "col" or "tag" followed by the name; tag = first 8 bytes LE).
        assert_eq!(column_of(&key, "example.se", 40960), 33995);
        assert_eq!(tag_of(&key, "example.se"), [121, 185, 178, 66, 87, 179, 206, 164]);
        assert_eq!(column_of(&key, "www.example.se", 40960), 24564);
        assert_eq!(tag_of(&key, "www.example.se"), [105, 254, 164, 127, 117, 200, 213, 1]);
        assert_eq!(column_of(&key, "a", 40960), 19642);
        assert_eq!(tag_of(&key, "a"), [131, 109, 245, 6, 49, 10, 240, 241]);
    }

    #[test]
    fn tag_never_zero() {
        let key = [7u8; 16];
        for i in 0..10_000 {
            assert_ne!(tag_of(&key, &format!("n{i}.example")), [0u8; 8]);
        }
    }
}
