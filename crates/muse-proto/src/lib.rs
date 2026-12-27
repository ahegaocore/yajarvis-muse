//! Noise XX transport + protobuf framing: port of the original protocol
//! (docs/INVENTORY-BUNDLE-PROTOCOL.md §5).
//!
//! Layers, bottom up:
//! - [`handshake`]: `Noise_XX_25519_AESGCM_SHA256` state machine on snow,
//!   msg1/msg2/msg3 payload forms, transport encryption.
//! - [`transport`]: `NoiseTransportFrame` chunking (<= 65_489 x <= 256) and
//!   fatal-on-inconsistency reassembly.
//! - [`envelope`]: `ServiceRequest`/`ServiceFrame` multiplexing by
//!   `stream_id`, HTTP-like ApplicationRequest/Response, Reset codes.
//! - [`subscription`]: NDJSON records, ack, seq cursors, dedup, capabilities.
//! - [`policy`]: reconnect/wake/retry numbers and URL shape rules.
//! - [`zstd_codec`]: bundle zstd content-encoding (level 3, probe,
//!   eligibility, frame validator with 8 MiB window cap).
//! - [`ws`]: gateway WebSocket layer (NoiseUrl.Build, binary channel,
//!   keepalive ping, upgrade rejection, reconnect planner).
//! - [`attestation`]: SEV-SNP msg2 verification (bundle/report parse,
//!   VCEK chain + CRL, measurement, chip pinning/allowlist);
//!   transparency/revocation proofs are fail-closed UNVERIFIED.
//! - [`wire`]: the protobuf wire codec everything else is built on.
//!
//! Replay cases for every layer live in `cases/` at the workspace root and
//! are exercised by `tests/replay.rs`.

pub mod attestation;
pub mod envelope;
pub mod handshake;
pub mod policy;
pub mod subscription;
pub mod transport;
pub mod wire;
pub mod ws;
pub mod zstd_codec;

pub use envelope::{ResetCode, ServiceType};
pub use handshake::NOISE_PATTERN;
pub use transport::{chunk_sizes, MAX_CHUNKS, MAX_CHUNK_PAYLOAD};

/// VM service names in ServiceType order (daemon=0 .. yolk=5).
pub const SERVICES: [&str; 6] = ["daemon", "sentinel", "vault", "authd", "ssh_access", "yolk"];

/// Split payload into chunk slices under the original per-chunk limit.
/// Prefer [`transport::chunk_message`] for framed output; this stays as the
/// small helper the first skeleton exposed.
pub fn chunk_payload(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return vec![&[]];
    }
    data.chunks(MAX_CHUNK_PAYLOAD).collect()
}
