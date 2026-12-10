//! The transport seam between DNSSEC validation and whatever carries the
//! queries (Anonymized DNSCrypt, ODoH, or a test double).

use std::fmt;

/// Something that carries one DNS message in wire format and returns the
/// reply in wire format. The validator sends every query of a lookup,
/// including the DS and DNSKEY queries of the chain, through the same
/// `Upstream`, so a lookup only ever involves one relay/resolver pair.
pub trait Upstream {
    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, TransportError>;
}

/// A failure to carry a message. These never contain the queried name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    Io(String),
    BadResponse(&'static str),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Timeout => write!(f, "tidsgränsen överskreds"),
            TransportError::Io(e) => write!(f, "nätverksfel: {e}"),
            TransportError::BadResponse(why) => write!(f, "ogiltigt svar: {why}"),
        }
    }
}

impl std::error::Error for TransportError {}
