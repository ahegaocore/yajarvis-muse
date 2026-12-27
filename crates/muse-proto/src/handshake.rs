//! Noise XX handshake state machine: `Noise_XX_25519_AESGCM_SHA256` (rev34).
//!
//! VERIFIED 2026-12-25 against the 7.19.0.0 bundle handshake code and
//! decompiled Muse.Core 7.19 (`Muse.Core.Noise.NoiseGatewayConnection`,
//! `Meta.TigonNoise.TigonNoiseSession`, `Muse.Core.Auth.NativeDial*`):
//! DH X25519, AES-256-GCM, nonce 12 bytes (4 zero + 64-bit BE counter —
//! snow's AESGCM nonce layout), 128-bit tag, AD = handshake hash, empty
//! prologue, fresh client static key per connection. The Windows path
//! always uses the Classic profile (`TigonNoiseSession.Create` /
//! `CvmConnectOptions.Create` default; no `WithProfile` caller exists in
//! Muse.Core 7.19, so HybridPq1 is native-API surface only). Handshake
//! timeout: 20 s on Windows (`DefaultHandshakeTimeout`), 10 s in the web
//! bundle. Max msg2 / WebSocket payload 65_535 bytes
//! (`TigonNoiseLimits.MaxWebSocketPayloadSize`; the native handshake
//! buffer limit is 65_536).
//!
//! msg1 payload is NOT empty on any recorded path, and the choice is by
//! dial kind, not by standard-vs-confidential VM (that is only observed
//! from msg2):
//! - primary VM (web bundle, both standard and confidential) and CVM /
//!   private-auth (Windows `WriteCvmMessage1`, classic wire size 66 =
//!   32-byte ephemeral + 34-byte payload): protobuf field 1 with a fresh
//!   32-byte client nonce (freshness / attestation challenge);
//! - shared agent: protobuf field 2 varint = 1 (no nonce; the ticket
//!   arrives in msg3 instead);
//! - Windows legacy dial (`NativeDial.Legacy`, trust allows the legacy
//!   native handshake): managed code passes an EMPTY payload to
//!   `tn_session_write_message1`; whether the native library synthesizes
//!   the field-2 marker on the wire is not visible in the decompilation.
//!   This port sends the field-2 standard marker for legacy, matching
//!   the recorded standard form; an empty msg1 is never emitted.
//!
//! msg2 carries the attestation payload (SEV-SNP verification is NOT
//! done by this port yet — the payload is surfaced to the caller, never
//! swallowed). msg3 payload forms (bundle, exact tags): empty
//! (standard VM), field 1 notary_token (string) + field 2 fresh RV key
//! (32 bytes) or field 3 client proof (32 bytes) for confidential/RV,
//! field 4 shared-agent ticket (string; whole envelope <= 8 KiB).
//!
//! XX message flow:  -> e ; <- e, ee, s, es ; -> s, se.

use crate::wire;
use std::fmt;

pub const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
/// Windows `NoiseGatewayConnection.DefaultHandshakeTimeout`.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 20;
/// Web bundle handshake timeout (`timeoutMs ?? 1e4`).
pub const BUNDLE_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
pub const MAX_NOISE_MESSAGE: usize = 65_535;
pub const MAX_MSG2_BYTES: usize = 65_535;
pub const MSG1_NONCE_BYTES: usize = 32;
/// Whole msg3 ticket envelope limit (tag + length + ticket), bundle `ken`.
pub const MAX_TICKET_BYTES: usize = 8 * 1024;
/// Classic CVM msg1 wire size on Windows: 32-byte ephemeral + 34-byte
/// field-1 nonce payload (`WriteCvmMessage1` buffer for Classic).
pub const MSG1_CVM_CLASSIC_WIRE_BYTES: usize = 66;
/// AES-GCM tag length; max plaintext per transport message.
pub const AEAD_TAG_BYTES: usize = 16;
pub const MAX_TRANSPORT_PLAINTEXT: usize = MAX_NOISE_MESSAGE - AEAD_TAG_BYTES;

/// Native Noise profile (`Meta.TigonNoise.TnProfile`). Windows 7.19
/// always dials Classic; HybridPq1 exists in the native API (query
/// param `noise_profile=pq1` / `pq1-1024`) with no caller in Muse.Core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Classic = 0,
    HybridPq1 = 1,
    HybridPq1_1024 = 2,
}

impl Profile {
    pub const WINDOWS_DEFAULT: Profile = Profile::Classic;
    pub fn query_value(self) -> Option<&'static str> {
        match self {
            Profile::Classic => None,
            Profile::HybridPq1 => Some("pq1"),
            Profile::HybridPq1_1024 => Some("pq1-1024"),
        }
    }
}

/// Which dial a connection uses; decides the msg1/msg3 payload forms.
/// Mirrors `NativeDial` (Legacy / PrivateAuth / Refused) on Windows and
/// the bundle's primary-vs-shared-agent split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialKind {
    /// Windows legacy native handshake (trust allows it); notary token
    /// rides in the URL query.
    LegacyWindows,
    /// Windows private-auth / CVM (`CvmMode.Required`, attestation
    /// policy Staging in 7.19); notary token is dropped from the URL
    /// and proven in msg3 instead.
    PrivateAuthCvm,
    /// Web bundle primary VM; standard-vs-confidential is observed
    /// from msg2, msg1 is the nonce form either way.
    PrimaryWeb,
    /// Shared agent: field-2 marker in msg1, ticket in msg3.
    SharedAgent,
}

impl DialKind {
    /// The msg1 payload this dial sends. `nonce` must be freshly random
    /// per connection where the nonce form is used.
    pub fn msg1_payload(self, nonce: [u8; MSG1_NONCE_BYTES]) -> Msg1Payload {
        match self {
            DialKind::PrivateAuthCvm | DialKind::PrimaryWeb => {
                Msg1Payload::ClientNonce(nonce)
            }
            DialKind::LegacyWindows | DialKind::SharedAgent => {
                Msg1Payload::StandardMarker
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg1Payload {
    /// Protobuf field 1: fresh 32-byte client nonce (primary VM and
    /// CVM/private-auth freshness challenge).
    ClientNonce([u8; MSG1_NONCE_BYTES]),
    /// Protobuf field 2 varint = 1 (shared agent; also this port's
    /// legacy-Windows form — see module docs).
    StandardMarker,
}

impl Msg1Payload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Msg1Payload::ClientNonce(nonce) => wire::put_bytes_field(1, nonce, &mut out),
            Msg1Payload::StandardMarker => wire::put_varint_field(2, 1, &mut out),
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, HandshakeError> {
        if buf.is_empty() {
            // No recorded path sends an empty msg1 payload.
            return Err(HandshakeError::EmptyMsg1Payload);
        }
        let fields = wire::decode_fields(buf).map_err(HandshakeError::Wire)?;
        // Recorded forms are exclusive: nonce+marker together is
        // ambiguous, fail closed instead of picking one (14D).
        if wire::last(&fields, 1).is_some() && wire::last(&fields, 2).is_some() {
            return Err(HandshakeError::BadMsg1Payload);
        }
        if let Some(f) = wire::last(&fields, 1) {
            let bytes = f.as_bytes().ok_or(HandshakeError::BadMsg1Payload)?;
            let nonce: [u8; MSG1_NONCE_BYTES] =
                bytes.try_into().map_err(|_| HandshakeError::BadMsg1Payload)?;
            return Ok(Msg1Payload::ClientNonce(nonce));
        }
        if let Some(f) = wire::last(&fields, 2) {
            if f.as_varint() == Some(1) {
                return Ok(Msg1Payload::StandardMarker);
            }
        }
        Err(HandshakeError::BadMsg1Payload)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg3Payload {
    /// Standard VM: empty payload.
    Empty,
    /// Confidential/RV, unprovisioned: field 1 notary_token (string) +
    /// field 2 fresh RV key (32 bytes).
    RvFreshKey {
        notary_token: String,
        rv_key: [u8; 32],
    },
    /// Confidential/RV, provisioned: field 1 notary_token (string) +
    /// field 3 client proof (32 bytes, HMAC output in the bundle).
    RvClientProof {
        notary_token: String,
        proof: [u8; 32],
    },
    /// Shared agent: field 4 ticket (string, ASCII JWT); the whole
    /// protobuf envelope must fit 8 KiB, not just the ticket.
    SharedAgentTicket(Vec<u8>),
}

impl Msg3Payload {
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        let mut out = Vec::new();
        match self {
            Msg3Payload::Empty => {}
            Msg3Payload::RvFreshKey { notary_token, rv_key } => {
                wire::put_str_field(1, check_notary(notary_token)?, &mut out);
                wire::put_bytes_field(2, rv_key, &mut out);
            }
            Msg3Payload::RvClientProof { notary_token, proof } => {
                wire::put_str_field(1, check_notary(notary_token)?, &mut out);
                wire::put_bytes_field(3, proof, &mut out);
            }
            Msg3Payload::SharedAgentTicket(ticket) => {
                if ticket.is_empty() || !ticket.is_ascii() {
                    return Err(HandshakeError::BadTicket);
                }
                wire::put_bytes_field(4, ticket, &mut out);
                if out.len() > MAX_TICKET_BYTES {
                    return Err(HandshakeError::BadTicket);
                }
            }
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, HandshakeError> {
        if buf.is_empty() {
            return Ok(Msg3Payload::Empty);
        }
        let fields = wire::decode_fields(buf).map_err(HandshakeError::Wire)?;
        // Exclusive recorded arms (14D): ticket with any RV field,
        // or fresh-key + proof together, is ambiguous — refuse.
        let has = |n: u32| wire::last(&fields, n).is_some();
        if (has(4) && (has(1) || has(2) || has(3))) || (has(2) && has(3)) {
            return Err(HandshakeError::BadMsg3Payload);
        }
        if let Some(f) = wire::last(&fields, 4) {
            let ticket = f.as_bytes().ok_or(HandshakeError::BadMsg3Payload)?;
            let payload = Msg3Payload::SharedAgentTicket(ticket.to_vec());
            payload.encode()?; // re-checks ASCII / envelope limit
            return Ok(payload);
        }
        // Same gate as encode (14D): trimmed, non-empty notary.
        let notary = check_notary(
            wire::last(&fields, 1)
                .and_then(|f| f.as_str().ok().flatten())
                .ok_or(HandshakeError::BadMsg3Payload)?,
        )?
        .to_string();
        if let Some(f) = wire::last(&fields, 2) {
            let rv_key: [u8; 32] = f
                .as_bytes()
                .ok_or(HandshakeError::BadMsg3Payload)?
                .try_into()
                .map_err(|_| HandshakeError::BadMsg3Payload)?;
            return Ok(Msg3Payload::RvFreshKey { notary_token: notary, rv_key });
        }
        if let Some(f) = wire::last(&fields, 3) {
            let proof: [u8; 32] = f
                .as_bytes()
                .ok_or(HandshakeError::BadMsg3Payload)?
                .try_into()
                .map_err(|_| HandshakeError::BadMsg3Payload)?;
            return Ok(Msg3Payload::RvClientProof { notary_token: notary, proof });
        }
        Err(HandshakeError::BadMsg3Payload)
    }
}

fn check_notary(token: &str) -> Result<&str, HandshakeError> {
    // Bundle trims and refuses an empty notary token for RV msg3.
    let trimmed = token.trim();
    if trimmed.is_empty() {
        Err(HandshakeError::BadMsg3Payload)
    } else {
        Ok(trimmed)
    }
}

#[derive(Debug)]
pub enum HandshakeError {
    WrongPhase { expected: &'static str, actual: Phase },
    EmptyMsg1Payload,
    BadMsg1Payload,
    BadMsg3Payload,
    BadTicket,
    Msg2TooLarge { len: usize },
    MessageTooLarge { len: usize },
    Wire(wire::WireError),
    Noise(snow::Error),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::WrongPhase { expected, actual } => {
                write!(f, "handshake phase {actual:?}, expected {expected}")
            }
            HandshakeError::EmptyMsg1Payload => write!(f, "msg1 payload must not be empty"),
            HandshakeError::BadMsg1Payload => write!(f, "unrecognised msg1 payload"),
            HandshakeError::BadMsg3Payload => write!(f, "unrecognised msg3 payload"),
            HandshakeError::BadTicket => write!(f, "shared-agent ticket envelope must be non-empty ASCII JWT <= 8 KiB"),
            HandshakeError::Msg2TooLarge { len } => {
                write!(f, "msg2 of {len} bytes exceeds {MAX_MSG2_BYTES}")
            }
            HandshakeError::MessageTooLarge { len } => {
                write!(f, "noise message of {len} bytes exceeds {MAX_NOISE_MESSAGE}")
            }
            HandshakeError::Wire(e) => write!(f, "wire error: {e}"),
            HandshakeError::Noise(e) => write!(f, "noise error: {e}"),
        }
    }
}
impl std::error::Error for HandshakeError {}
impl From<snow::Error> for HandshakeError {
    fn from(e: snow::Error) -> Self {
        HandshakeError::Noise(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Initiator: nothing sent. Responder: nothing received.
    Start,
    /// Initiator sent msg1 / responder received msg1.
    Msg1Done,
    /// Initiator received msg2 / responder sent msg2.
    Msg2Done,
    /// msg3 exchanged; ready for transport mode.
    Finished,
}

fn params() -> snow::params::NoiseParams {
    NOISE_PATTERN.parse().expect("static noise pattern parses")
}

fn fresh_static_keypair() -> Result<snow::Keypair, HandshakeError> {
    // Fresh client static key per connection (inventory §5.1). The private
    // key never leaves this struct and is never logged.
    Ok(snow::Builder::new(params()).generate_keypair()?)
}

/// Client side of the XX handshake.
pub struct Initiator {
    state: Option<snow::HandshakeState>,
    phase: Phase,
    remote_static: Option<Vec<u8>>,
    handshake_hash: Option<Vec<u8>>,
}

impl Initiator {
    pub fn new() -> Result<Self, HandshakeError> {
        let keypair = fresh_static_keypair()?;
        let state = snow::Builder::new(params())
            .local_private_key(&keypair.private)?
            .prologue(&[])?
            .build_initiator()?;
        Ok(Initiator {
            state: Some(state),
            phase: Phase::Start,
            remote_static: None,
            handshake_hash: None,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn remote_static(&self) -> Option<&[u8]> {
        self.remote_static.as_deref()
    }
    pub fn handshake_hash(&self) -> Option<&[u8]> {
        self.handshake_hash.as_deref()
    }

    fn expect(&self, phase: Phase, expected: &'static str) -> Result<(), HandshakeError> {
        if self.phase != phase {
            return Err(HandshakeError::WrongPhase {
                expected,
                actual: self.phase,
            });
        }
        Ok(())
    }

    /// -> e, payload = msg1 form (never empty).
    pub fn write_msg1(&mut self, payload: &Msg1Payload) -> Result<Vec<u8>, HandshakeError> {
        self.expect(Phase::Start, "Start (write_msg1)")?;
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        let n = self
            .state
            .as_mut()
            .unwrap()
            .write_message(&payload.encode(), &mut buf)?;
        buf.truncate(n);
        self.phase = Phase::Msg1Done;
        Ok(buf)
    }

    /// <- e, ee, s, es. Returns the msg2 payload (attestation material) for
    /// the caller to verify or explicitly accept; it is not checked here.
    pub fn read_msg2(&mut self, msg2: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        self.expect(Phase::Msg1Done, "Msg1Done (read_msg2)")?;
        if msg2.len() > MAX_MSG2_BYTES {
            return Err(HandshakeError::Msg2TooLarge { len: msg2.len() });
        }
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        let n = self.state.as_mut().unwrap().read_message(msg2, &mut buf)?;
        buf.truncate(n);
        let state = self.state.as_ref().unwrap();
        self.remote_static = state.get_remote_static().map(|s| s.to_vec());
        self.phase = Phase::Msg2Done;
        Ok(buf)
    }

    /// -> s, se.
    pub fn write_msg3(&mut self, payload: &Msg3Payload) -> Result<Vec<u8>, HandshakeError> {
        self.expect(Phase::Msg2Done, "Msg2Done (write_msg3)")?;
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        let n = self
            .state
            .as_mut()
            .unwrap()
            .write_message(&payload.encode()?, &mut buf)?;
        buf.truncate(n);
        let state = self.state.as_ref().unwrap();
        debug_assert!(state.is_handshake_finished());
        self.handshake_hash = Some(state.get_handshake_hash().to_vec());
        self.phase = Phase::Finished;
        Ok(buf)
    }

    pub fn into_transport(mut self) -> Result<Transport, HandshakeError> {
        self.expect(Phase::Finished, "Finished (into_transport)")?;
        let state = self.state.take().unwrap().into_transport_mode()?;
        Ok(Transport {
            state,
            remote_static: self.remote_static,
            handshake_hash: self.handshake_hash,
        })
    }
}

/// Server side. Exists for replay/tests and for a future local gateway
/// double; the shipped client only initiates.
pub struct Responder {
    state: Option<snow::HandshakeState>,
    phase: Phase,
    remote_static: Option<Vec<u8>>,
    handshake_hash: Option<Vec<u8>>,
}

impl Responder {
    pub fn new() -> Result<Self, HandshakeError> {
        let keypair = fresh_static_keypair()?;
        Self::with_static_private_key(&keypair.private)
    }

    pub fn with_static_private_key(private: &[u8]) -> Result<Self, HandshakeError> {
        let state = snow::Builder::new(params())
            .local_private_key(private)?
            .prologue(&[])?
            .build_responder()?;
        Ok(Responder {
            state: Some(state),
            phase: Phase::Start,
            remote_static: None,
            handshake_hash: None,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    fn expect(&self, phase: Phase, expected: &'static str) -> Result<(), HandshakeError> {
        if self.phase != phase {
            return Err(HandshakeError::WrongPhase {
                expected,
                actual: self.phase,
            });
        }
        Ok(())
    }

    pub fn read_msg1(&mut self, msg1: &[u8]) -> Result<Msg1Payload, HandshakeError> {
        self.expect(Phase::Start, "Start (read_msg1)")?;
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        let n = self.state.as_mut().unwrap().read_message(msg1, &mut buf)?;
        buf.truncate(n);
        let payload = Msg1Payload::decode(&buf)?;
        self.phase = Phase::Msg1Done;
        Ok(payload)
    }

    pub fn write_msg2(&mut self, payload: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        self.expect(Phase::Msg1Done, "Msg1Done (write_msg2)")?;
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        let n = self.state.as_mut().unwrap().write_message(payload, &mut buf)?;
        buf.truncate(n);
        if buf.len() > MAX_MSG2_BYTES {
            return Err(HandshakeError::Msg2TooLarge { len: buf.len() });
        }
        self.phase = Phase::Msg2Done;
        Ok(buf)
    }

    pub fn read_msg3(&mut self, msg3: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        self.expect(Phase::Msg2Done, "Msg2Done (read_msg3)")?;
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        let n = self.state.as_mut().unwrap().read_message(msg3, &mut buf)?;
        buf.truncate(n);
        let state = self.state.as_ref().unwrap();
        debug_assert!(state.is_handshake_finished());
        self.remote_static = state.get_remote_static().map(|s| s.to_vec());
        self.handshake_hash = Some(state.get_handshake_hash().to_vec());
        self.phase = Phase::Finished;
        Ok(buf)
    }

    pub fn into_transport(mut self) -> Result<Transport, HandshakeError> {
        self.expect(Phase::Finished, "Finished (into_transport)")?;
        let state = self.state.take().unwrap().into_transport_mode()?;
        Ok(Transport {
            state,
            remote_static: self.remote_static,
            handshake_hash: self.handshake_hash,
        })
    }
}

/// Established Noise transport: one encrypted message per WebSocket binary
/// frame, each <= 65_535 bytes on the wire.
pub struct Transport {
    state: snow::TransportState,
    remote_static: Option<Vec<u8>>,
    handshake_hash: Option<Vec<u8>>,
}

impl Transport {
    pub fn remote_static(&self) -> Option<&[u8]> {
        self.remote_static.as_deref()
    }
    pub fn handshake_hash(&self) -> Option<&[u8]> {
        self.handshake_hash.as_deref()
    }
    pub fn is_initiator(&self) -> bool {
        self.state.is_initiator()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        if plaintext.len() > MAX_TRANSPORT_PLAINTEXT {
            return Err(HandshakeError::MessageTooLarge {
                len: plaintext.len() + AEAD_TAG_BYTES,
            });
        }
        let mut buf = vec![0u8; plaintext.len() + AEAD_TAG_BYTES];
        let n = self.state.write_message(plaintext, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        if ciphertext.len() > MAX_NOISE_MESSAGE {
            return Err(HandshakeError::MessageTooLarge {
                len: ciphertext.len(),
            });
        }
        let mut buf = vec![0u8; ciphertext.len()];
        let n = self.state.read_message(ciphertext, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}
