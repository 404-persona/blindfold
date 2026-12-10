use crate::ProtoError;

/// Bytes per slot (and per record).
pub const SLOT_BYTES: usize = 64;
const VERSION: u8 = 1;

/// One DNS answer record, packed into a 64-byte slot (little endian).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub tag: [u8; 8],
    pub ttl: u32,
    pub unsigned: bool,
    pub a: Vec<[u8; 4]>,
    pub aaaa: Vec<[u8; 16]>,
}

impl Record {
    /// Encode; fails if there are more than two A or two AAAA addresses.
    pub fn try_encode(&self) -> Result<[u8; 64], ProtoError> {
        if self.a.len() > 2 || self.aaaa.len() > 2 {
            return Err(ProtoError::TooManyAddresses);
        }
        let mut b = [0u8; SLOT_BYTES];
        b[0..8].copy_from_slice(&self.tag);
        b[8] = VERSION;
        b[9] = self.a.len() as u8;
        b[10] = self.aaaa.len() as u8;
        b[11] = u8::from(self.unsigned);
        b[12..16].copy_from_slice(&self.ttl.to_le_bytes());
        for (i, a) in self.a.iter().enumerate() {
            b[16 + 4 * i..20 + 4 * i].copy_from_slice(a);
        }
        for (i, a) in self.aaaa.iter().enumerate() {
            b[24 + 16 * i..40 + 16 * i].copy_from_slice(a);
        }
        Ok(b)
    }

    /// Encode; panics on more than two addresses per family (use `try_encode`
    /// for untrusted input).
    pub fn encode(&self) -> [u8; 64] {
        self.try_encode().expect("record has at most two addresses per family")
    }

    /// `None` for an empty slot (zero tag), unknown version or bad counts.
    pub fn decode(b: &[u8; 64]) -> Option<Record> {
        let tag: [u8; 8] = b[0..8].try_into().ok()?;
        if tag == [0u8; 8] || b[8] != VERSION {
            return None;
        }
        let (na, n6) = (b[9] as usize, b[10] as usize);
        if na > 2 || n6 > 2 {
            return None;
        }
        let ttl = u32::from_le_bytes(b[12..16].try_into().ok()?);
        let a = (0..na)
            .map(|i| b[16 + 4 * i..20 + 4 * i].try_into().ok())
            .collect::<Option<Vec<[u8; 4]>>>()?;
        let aaaa = (0..n6)
            .map(|i| b[24 + 16 * i..40 + 16 * i].try_into().ok())
            .collect::<Option<Vec<[u8; 16]>>>()?;
        Some(Record { tag, ttl, unsigned: b[11] & 1 == 1, a, aaaa })
    }
}

/// Split a column (`rows` bytes, one byte per row) into `rows / 64` slots.
/// A trailing partial slot is ignored.
pub fn slots_in_column(column_rows: &[u8]) -> Vec<[u8; 64]> {
    column_rows.as_chunks::<SLOT_BYTES>().0.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Record {
        Record {
            tag: [1, 2, 3, 4, 5, 6, 7, 8],
            ttl: 300,
            unsigned: true,
            a: vec![[192, 0, 2, 1], [192, 0, 2, 2]],
            aaaa: vec![[0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
        }
    }

    #[test]
    fn record_roundtrip() {
        let r = sample();
        let b = r.encode();
        assert_eq!(b[8], 1);
        assert_eq!(&b[12..16], &300u32.to_le_bytes());
        assert_eq!(&b[56..64], &[0u8; 8]);
        assert_eq!(Record::decode(&b), Some(r));
    }

    #[test]
    fn empty_slot_decodes_none() {
        assert_eq!(Record::decode(&[0u8; 64]), None);
        let mut b = sample().encode();
        b[8] = 2;
        assert_eq!(Record::decode(&b), None);
    }

    #[test]
    fn record_rejects_more_than_two_addresses() {
        let mut r = sample();
        r.a.push([1, 1, 1, 1]);
        assert_eq!(r.try_encode(), Err(ProtoError::TooManyAddresses));
        let mut r = sample();
        r.aaaa = vec![[0; 16]; 3];
        assert_eq!(r.try_encode(), Err(ProtoError::TooManyAddresses));
    }

    #[test]
    fn slots_in_column_splits_2048_rows_into_32() {
        let col: Vec<u8> = (0..2048u32).map(|i| (i / 64) as u8).collect();
        let slots = slots_in_column(&col);
        assert_eq!(slots.len(), 32);
        assert!(slots.iter().enumerate().all(|(i, s)| s.iter().all(|&x| x == i as u8)));
    }
}
