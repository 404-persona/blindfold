//! Local (layer 1) entry and the shared wire format used by snapshots and deltas.

use crate::{normalize, FormatError};

/// Maximum uncompressed body size accepted when reading a snapshot or delta.
pub const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of entries in a snapshot (and in each list of a delta).
pub const MAX_ENTRIES: u32 = 2_000_000;
/// Smallest possible encoded entry: name length, 1 name byte, ttl, flags, nA, nAAAA.
const MIN_ENTRY_BYTES: usize = 1 + 1 + 4 + 1 + 1 + 1;

/// One name with its answer, as kept in the local copy. Same limits as the 64-byte record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEntry {
    pub name: String,
    pub ttl: u32,
    pub unsigned: bool,
    pub a: Vec<[u8; 4]>,
    pub aaaa: Vec<[u8; 16]>,
}

impl LocalEntry {
    /// Append the wire encoding. Panics on an invalid entry (use for builder input only).
    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        assert!(normalize(&self.name).as_deref() == Ok(self.name.as_str()), "name must be normalized");
        assert!(self.a.len() <= 2 && self.aaaa.len() <= 2, "at most two addresses per family");
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&self.ttl.to_le_bytes());
        out.push(u8::from(self.unsigned));
        out.push(self.a.len() as u8);
        out.push(self.aaaa.len() as u8);
        for a in &self.a {
            out.extend_from_slice(a);
        }
        for a in &self.aaaa {
            out.extend_from_slice(a);
        }
    }
}

/// Sequential reader over an untrusted body.
pub(crate) struct Cursor<'a>(pub &'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        if self.0.len() < n {
            return Err(FormatError::Truncated);
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }

    fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn name(&mut self) -> Result<String, FormatError> {
        let n = self.u8()? as usize;
        let raw = self.take(n)?;
        let s = core::str::from_utf8(raw).map_err(|_| FormatError::InvalidName)?;
        match normalize(s) {
            Ok(norm) if norm == s => Ok(norm),
            _ => Err(FormatError::InvalidName),
        }
    }

    pub(crate) fn entry(&mut self) -> Result<LocalEntry, FormatError> {
        let name = self.name()?;
        let ttl = u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| FormatError::Truncated)?);
        let flags = self.u8()?;
        if flags & !1 != 0 {
            return Err(FormatError::BadFlags);
        }
        let (na, n6) = (self.u8()? as usize, self.u8()? as usize);
        if na > 2 || n6 > 2 {
            return Err(FormatError::TooManyAddresses);
        }
        let mut a = Vec::with_capacity(na);
        for _ in 0..na {
            a.push(self.take(4)?.try_into().map_err(|_| FormatError::Truncated)?);
        }
        let mut aaaa = Vec::with_capacity(n6);
        for _ in 0..n6 {
            aaaa.push(self.take(16)?.try_into().map_err(|_| FormatError::Truncated)?);
        }
        Ok(LocalEntry { name, ttl, unsigned: flags & 1 == 1, a, aaaa })
    }

    /// `count` names, strictly ascending.
    pub(crate) fn names(&mut self, count: usize) -> Result<Vec<String>, FormatError> {
        self.check_count(count, 2)?;
        let mut v: Vec<String> = Vec::with_capacity(count.min(1 << 16));
        for _ in 0..count {
            let n = self.name()?;
            if v.last().is_some_and(|p| *p >= n) {
                return Err(FormatError::NotSorted);
            }
            v.push(n);
        }
        Ok(v)
    }

    /// `count` entries, strictly ascending by name.
    pub(crate) fn entries(&mut self, count: usize) -> Result<Vec<LocalEntry>, FormatError> {
        self.check_count(count, MIN_ENTRY_BYTES)?;
        let mut v: Vec<LocalEntry> = Vec::with_capacity(count.min(1 << 16));
        for _ in 0..count {
            let e = self.entry()?;
            if v.last().is_some_and(|p| p.name >= e.name) {
                return Err(FormatError::NotSorted);
            }
            v.push(e);
        }
        Ok(v)
    }

    fn check_count(&self, count: usize, min_each: usize) -> Result<(), FormatError> {
        if count > MAX_ENTRIES as usize {
            return Err(FormatError::TooManyEntries);
        }
        if count.saturating_mul(min_each) > self.0.len() {
            return Err(FormatError::Truncated);
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), FormatError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(FormatError::TrailingData)
        }
    }
}

/// Decompress a zstd frame, failing if the output would exceed `MAX_BODY_BYTES`.
pub(crate) fn decompress_capped(compressed: &[u8]) -> Result<Vec<u8>, FormatError> {
    use std::io::Read;
    let mut dec =
        ruzstd::decoding::StreamingDecoder::new(compressed).map_err(|_| FormatError::Decompress)?;
    let mut out = Vec::new();
    let n = (&mut dec).take(MAX_BODY_BYTES + 1).read_to_end(&mut out).map_err(|_| FormatError::Decompress)?;
    if n as u64 > MAX_BODY_BYTES {
        return Err(FormatError::TooLarge);
    }
    Ok(out)
}
