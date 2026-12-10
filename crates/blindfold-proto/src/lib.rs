//! Platform-independent Blindfold protocol types.
//!
//! No OS dependencies and no networking: this crate must build for
//! wasm32-unknown-emscripten and aarch64-linux-android.

mod delta;
mod header;
mod local;
mod manifest;
mod name;
mod record;
mod signing;
mod snapshot;
mod witness;

pub use delta::{apply_delta, delta_body, verify_delta, Delta};
pub use header::Header;
pub use local::{LocalEntry, MAX_BODY_BYTES, MAX_ENTRIES};
pub use manifest::{verify_manifest, Manifest, ManifestDelta};
pub use name::{column_of, normalize, tag_of};
pub use record::{slots_in_column, Record, SLOT_BYTES};
pub use signing::signing_digest;
pub use snapshot::{snapshot_body, verify_snapshot, Snapshot};
pub use witness::{witness_contains, WitnessEntry};

/// Errors from the protocol layer. Messages never contain the looked-up name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    /// The name is empty, longer than 253 bytes, or not ASCII.
    InvalidName,
    /// A record holds more than two addresses of one family.
    TooManyAddresses,
}

impl core::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ProtoError::InvalidName => f.write_str("invalid name"),
            ProtoError::TooManyAddresses => f.write_str("too many addresses in record"),
        }
    }
}

impl std::error::Error for ProtoError {}

/// Errors from reading signed snapshots, deltas and manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    Truncated,
    BadMagic,
    BadVersion,
    BadSignature,
    /// Uncompressed body would exceed 64 MiB.
    TooLarge,
    /// More than 2 000 000 entries.
    TooManyEntries,
    Decompress,
    NotSorted,
    InvalidName,
    BadFlags,
    TooManyAddresses,
    TrailingData,
    /// Delta does not start at the snapshot version, or versions do not increase.
    VersionMismatch,
    BadManifest,
}

impl core::fmt::Display for FormatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            FormatError::Truncated => "truncated data",
            FormatError::BadMagic => "wrong file type",
            FormatError::BadVersion => "unsupported format version",
            FormatError::BadSignature => "bad signature",
            FormatError::TooLarge => "uncompressed body too large",
            FormatError::TooManyEntries => "too many entries",
            FormatError::Decompress => "decompression failed",
            FormatError::NotSorted => "entries not strictly sorted",
            FormatError::InvalidName => "invalid name in data",
            FormatError::BadFlags => "unknown flags set",
            FormatError::TooManyAddresses => "too many addresses in entry",
            FormatError::TrailingData => "trailing data",
            FormatError::VersionMismatch => "version mismatch",
            FormatError::BadManifest => "malformed manifest",
        })
    }
}

impl std::error::Error for FormatError {}
