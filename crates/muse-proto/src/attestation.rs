//! SEV-SNP attestation verification for msg2 (confidential VM path).
//!
//! VERIFIED 2026-12-25 against the 7.19.0.0 bundle verifier chunk
//! (`pipeline-*.js`: AttestationBundle proto descriptor
//! `thatch.attestation.v1`, SNP report parser, VCEK/ASK/ARK chain +
//! CRL checks, hardware policy, measurement manifest, report_data
//! binding) and decompiled Muse.Core/Muse.Auth 7.19
//! (`Meta.TigonNoise.AttestationError` 30 codes, `AttestationPolicy`,
//! `AttestationVerdict`, `ChipPolicy`, `CvmPolicy`, managed
//! `CvmChipAllowlistVerifier`). Inventory §5.1.
//!
//! Wire shapes:
//! - msg2 payload: standard VM = raw AttestationBundle bytes;
//!   confidential = protobuf challenge {1: attestation bytes,
//!   2: state varint (1=unprovisioned, 2=provisioned), 3: vm_nonce
//!   32B, 4: vm_proof 32B (provisioned only), 5: chip_binding
//!   {1: claim_id string, 2: owner_nonce string}}. A payload that does
//!   not parse as a challenge is standard; a malformed chip_binding is
//!   fatal (ChipBindingRejected), never downgraded to standard.
//! - AttestationBundle {1: platform enum (0=NON_TEE, 1=AMD_SEV_SNP),
//!   2: report_data_input {1: x25519_public_key, 2: client_nonce},
//!   3: snp evidence {1: report 1184B, 2: certs {1: vcek_pem,
//!   2: ask_pem, 3: crl}}, 4: image_manifest JSON, 5: transparency
//!   proof, 6: revocation evidence}.
//! - SNP report 1184 bytes: version u32@0 (0/1 unsupported, 2=V2,
//!   3/4=V3, else V5), guest_policy u64@8 (smt bit16, migrate_ma bit18,
//!   debug bit19, page_swap_disabled bit25), vmpl u32@48, plat_info
//!   u64@64 (smt_enabled bit0, alias_check_complete bit5), report_data
//!   64B@80, measurement 48B@144, host_data 32B@192, reported_tcb
//!   8B@384 (Genoa: bootloader,tee,..,snp@+6,microcode@+7; Turin:
//!   fmc,bootloader,tee,snp,..,microcode@+7), cpuid fam/mod/step
//!   @392/393/394 (V3+; Genoa fam 25 mod 16..31|160..175, Turin fam 26
//!   mod <=17; V2 generation from chip_id masking), chip_id 64B@416,
//!   ECDSA P-384 signature r@672 s@720, each 48B little-endian, over
//!   report[0..672] with SHA-384.
//! - Binding: SHA-256(report_data_input bytes) == report_data[0..32],
//!   report_data[32..64] all zero, bundle pubkey == server static key,
//!   bundle client_nonce == msg1 nonce when freshness is required.
//! - Chain: pinned AMD ARK roots (Genoa, Turin — PEMs below, from the
//!   bundle), ARK self-signed, ARK->ASK, ASK->VCEK, all RSA-PSS
//!   (OID 1.2.840.113549.1.1.10); VCEK signs the report (P-384);
//!   issuer/subject DER equality; validity with +300 s not-before
//!   skew; ASK basicConstraints CA + keyUsage keyCertSign; VCEK not
//!   CA. CRL: RSA-PSS SHA-384 salt 48, issued by the matched ARK,
//!   this/next update window, ASK serial not revoked, delta/scoped/
//!   indirect and unknown critical extensions rejected. VCEK
//!   cross-check extensions (1.3.6.1.4.1.3704.1.4 chip_id 64B or
//!   Turin 8B+zero padding, .3.1/.3.2/.3.3/.3.8 TCB DER integers,
//!   .3.9 fmc) must match the report.
//! - Measurement: image_manifest JSON `snp_measurement.configs.*.
//!   launch_digest` hex must contain the report measurement.
//! - Chip allowlist (managed verifier): body lines of uppercase hex
//!   chip ids (16 or 128 chars), optional `#chip-allowlist/v2 <ts>`
//!   or `/v3 <ts> <count>` header, Merkle digest (SHA-256, leaf
//!   prefix 0, node prefix 1, header prefix 2), Ed25519 transparency
//!   proof over a protobuf signature message {1: ciphersuite=1,
//!   2: namespace, 3: timestamp_ms, 4: {1: epoch}, 5: digest},
//!   namespace `prod.muse.chip_allowlist`, age in [24h, 48h]
//!   production (72h internal), next proof epoch+1 younger than 24h,
//!   at least 8000 eligible chips in production.
//!
//! Cycle 4D: Cloudflare transparency + revocation-list verification
//! ported from the bundle `cloudflare-*`/`revocation-*` chunks
//! (`BundleExternalChecks`, pinned keys/namespaces/max-ages by tier;
//! Sigstore proofs refused by policy as in the bundle). Walls that
//! remain, by name: no live msg2 from a real VM has been replayed
//! (no owner-account connection), so chain/CRL/transparency are
//! proven only on synthetic fixtures in the recorded shapes; the
//! tier a given surface selects is host policy, not recorded here.

use crate::wire::{self, FieldValue};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

/// `Meta.TigonNoise.AttestationError`, exact order (30 codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AttestationError {
    Ok = 0,
    InvalidProto,
    PubkeyMismatch,
    BindingMismatch,
    ReportDataTrailNotZero,
    NonceMissing,
    NonceMismatch,
    SnpReportInvalid,
    SnpChainInvalid,
    SnpCrlInvalid,
    SnpCertificateRevoked,
    SnpCertificateOutsideValidity,
    RevocationEvidenceMissing,
    RevocationEvidenceMalformed,
    RevocationProofFromFuture,
    RevocationProofInvalid,
    ArtifactRevoked,
    VcekCrossCheckFailed,
    MeasurementMismatch,
    TransparencyProofInvalid,
    TransparencyBundleMalformed,
    TransparencyDigestMismatch,
    TransparencySignatureInvalid,
    TransparencyTrustUnavailable,
    PolicyViolation,
    PlatformMismatch,
    ChipRejected,
    ScratchTooSmall,
    CryptoFailure,
    HostDataMismatch,
}

impl AttestationError {
    pub const ALL: [AttestationError; 30] = [
        AttestationError::Ok,
        AttestationError::InvalidProto,
        AttestationError::PubkeyMismatch,
        AttestationError::BindingMismatch,
        AttestationError::ReportDataTrailNotZero,
        AttestationError::NonceMissing,
        AttestationError::NonceMismatch,
        AttestationError::SnpReportInvalid,
        AttestationError::SnpChainInvalid,
        AttestationError::SnpCrlInvalid,
        AttestationError::SnpCertificateRevoked,
        AttestationError::SnpCertificateOutsideValidity,
        AttestationError::RevocationEvidenceMissing,
        AttestationError::RevocationEvidenceMalformed,
        AttestationError::RevocationProofFromFuture,
        AttestationError::RevocationProofInvalid,
        AttestationError::ArtifactRevoked,
        AttestationError::VcekCrossCheckFailed,
        AttestationError::MeasurementMismatch,
        AttestationError::TransparencyProofInvalid,
        AttestationError::TransparencyBundleMalformed,
        AttestationError::TransparencyDigestMismatch,
        AttestationError::TransparencySignatureInvalid,
        AttestationError::TransparencyTrustUnavailable,
        AttestationError::PolicyViolation,
        AttestationError::PlatformMismatch,
        AttestationError::ChipRejected,
        AttestationError::ScratchTooSmall,
        AttestationError::CryptoFailure,
        AttestationError::HostDataMismatch,
    ];
    pub fn name(self) -> &'static str {
        use AttestationError::*;
        match self {
            Ok => "Ok",
            InvalidProto => "InvalidProto",
            PubkeyMismatch => "PubkeyMismatch",
            BindingMismatch => "BindingMismatch",
            ReportDataTrailNotZero => "ReportDataTrailNotZero",
            NonceMissing => "NonceMissing",
            NonceMismatch => "NonceMismatch",
            SnpReportInvalid => "SnpReportInvalid",
            SnpChainInvalid => "SnpChainInvalid",
            SnpCrlInvalid => "SnpCrlInvalid",
            SnpCertificateRevoked => "SnpCertificateRevoked",
            SnpCertificateOutsideValidity => "SnpCertificateOutsideValidity",
            RevocationEvidenceMissing => "RevocationEvidenceMissing",
            RevocationEvidenceMalformed => "RevocationEvidenceMalformed",
            RevocationProofFromFuture => "RevocationProofFromFuture",
            RevocationProofInvalid => "RevocationProofInvalid",
            ArtifactRevoked => "ArtifactRevoked",
            VcekCrossCheckFailed => "VcekCrossCheckFailed",
            MeasurementMismatch => "MeasurementMismatch",
            TransparencyProofInvalid => "TransparencyProofInvalid",
            TransparencyBundleMalformed => "TransparencyBundleMalformed",
            TransparencyDigestMismatch => "TransparencyDigestMismatch",
            TransparencySignatureInvalid => "TransparencySignatureInvalid",
            TransparencyTrustUnavailable => "TransparencyTrustUnavailable",
            PolicyViolation => "PolicyViolation",
            PlatformMismatch => "PlatformMismatch",
            ChipRejected => "ChipRejected",
            ScratchTooSmall => "ScratchTooSmall",
            CryptoFailure => "CryptoFailure",
            HostDataMismatch => "HostDataMismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationFailure {
    pub error: AttestationError,
    pub message: String,
}
impl AttestationFailure {
    fn new(error: AttestationError, message: impl Into<String>) -> Self {
        AttestationFailure { error, message: message.into() }
    }
}
impl fmt::Display for AttestationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error.name(), self.message)
    }
}
impl std::error::Error for AttestationFailure {}
pub type AttResult<T> = Result<T, AttestationFailure>;
fn fail<T>(error: AttestationError, message: impl Into<String>) -> AttResult<T> {
    Err(AttestationFailure::new(error, message))
}

/// `Meta.TigonNoise.AttestationPolicy` (no default; Production=1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AttestationPolicy {
    Production = 1,
    Staging = 2,
    Debug = 3,
}

/// Bundle verdict strings / Windows `AttestationVerdict` merged: the
/// bundle distinguishes host-data binding, Windows chip pinning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    NotRun,
    Accepted,
    AcceptedChipPinned,
    AcceptedHostDataBound,
    AcceptedChipAndHostDataBound,
    AttestationRejected,
    ChipBindingRejected,
    ChipBindingMissing,
    ChipPinRejected,
}
impl Verdict {
    pub fn bundle_name(self) -> Option<&'static str> {
        match self {
            Verdict::Accepted => Some("accepted"),
            Verdict::AcceptedChipPinned => Some("accepted_chip_pinned"),
            Verdict::AcceptedHostDataBound => Some("accepted_host_data_bound"),
            Verdict::AcceptedChipAndHostDataBound => {
                Some("accepted_chip_and_host_data_bound")
            }
            _ => None,
        }
    }
    /// Bundle `z5t`: fresh-key disclosure requires a chip-pinned verdict.
    pub fn is_chip_pinned(self) -> bool {
        matches!(self, Verdict::AcceptedChipPinned | Verdict::AcceptedChipAndHostDataBound)
    }
    /// Bundle `V5t`/`H5t`: credential disclosure requires host-data bound.
    pub fn is_host_data_bound(self) -> bool {
        matches!(
            self,
            Verdict::AcceptedHostDataBound | Verdict::AcceptedChipAndHostDataBound
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedType {
    Standard,
    Confidential,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RvState {
    Unprovisioned = 1,
    Provisioned = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipBinding {
    pub claim_id: String,
    pub owner_nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RvChallenge {
    pub state: RvState,
    pub attestation: Vec<u8>,
    pub vm_nonce: [u8; 32],
    pub vm_proof: Option<[u8; 32]>,
    pub chip_binding: Option<ChipBinding>,
}

/// Bundle `e7t`/`t7t`: parse the msg2 payload as an RV challenge.
/// Ok(None) = standard VM (payload is the attestation bundle itself).
/// A present-but-malformed chip_binding is a hard rejection.
pub fn parse_msg2_payload(payload: &[u8]) -> AttResult<Option<RvChallenge>> {
    match parse_challenge(payload) {
        Ok(v) => Ok(v),
        Err(e) if e.error == AttestationError::ChipRejected => Err(e),
        Err(_) => Ok(None),
    }
}

fn parse_challenge(payload: &[u8]) -> AttResult<Option<RvChallenge>> {
    let fields = wire::decode_fields(payload)
        .map_err(|_| AttestationFailure::new(AttestationError::InvalidProto, "msg2 payload"))?;
    let mut attestation: Option<Vec<u8>> = None;
    let mut state: Option<i64> = None;
    let mut vm_nonce: Option<Vec<u8>> = None;
    let mut vm_proof: Option<Vec<u8>> = None;
    let mut chip_binding: Option<ChipBinding> = None;
    for f in &fields {
        match (f.number, &f.value) {
            (1, FieldValue::Bytes(b)) if attestation.is_none() => attestation = Some(b.clone()),
            (2, FieldValue::Varint(v)) if state.is_none() => state = Some(*v as i64),
            (3, FieldValue::Bytes(b)) if vm_nonce.is_none() => vm_nonce = Some(b.clone()),
            (4, FieldValue::Bytes(b)) if vm_proof.is_none() => vm_proof = Some(b.clone()),
            (5, FieldValue::Bytes(b)) if chip_binding.is_none() => {
                chip_binding = Some(parse_chip_binding(b)?);
            }
            (5, _) => {
                return fail(
                    AttestationError::ChipRejected,
                    "Noise chip binding is malformed",
                )
            }
            (1..=4, _) => return Ok(None),
            (0, _) => return Ok(None),
            _ => {}
        }
    }
    let (Some(attestation), Some(vm_nonce)) = (attestation, vm_nonce) else {
        return Ok(None);
    };
    if vm_nonce.len() != 32 {
        return Ok(None);
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&vm_nonce);
    match state {
        Some(1) if vm_proof.is_none() => Ok(Some(RvChallenge {
            state: RvState::Unprovisioned,
            attestation,
            vm_nonce: nonce,
            vm_proof: None,
            chip_binding,
        })),
        Some(2) => match vm_proof {
            Some(p) if p.len() == 32 => {
                let mut proof = [0u8; 32];
                proof.copy_from_slice(&p);
                Ok(Some(RvChallenge {
                    state: RvState::Provisioned,
                    attestation,
                    vm_nonce: nonce,
                    vm_proof: Some(proof),
                    chip_binding,
                }))
            }
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

fn parse_chip_binding(buf: &[u8]) -> AttResult<ChipBinding> {
    let bad = || {
        AttestationFailure::new(AttestationError::ChipRejected, "Noise chip binding is malformed")
    };
    let fields = wire::decode_fields(buf).map_err(|_| bad())?;
    let mut claim: Option<String> = None;
    let mut owner: Option<String> = None;
    for f in &fields {
        match (f.number, &f.value) {
            (1, FieldValue::Bytes(b)) if claim.is_none() => {
                claim = Some(String::from_utf8(b.clone()).map_err(|_| bad())?);
            }
            (2, FieldValue::Bytes(b)) if owner.is_none() => {
                owner = Some(String::from_utf8(b.clone()).map_err(|_| bad())?);
            }
            (1 | 2, _) => return Err(bad()),
            (0, _) => return Err(bad()),
            _ => {}
        }
    }
    match (claim, owner) {
        (Some(c), Some(o)) if !c.is_empty() && !o.is_empty() => {
            Ok(ChipBinding { claim_id: c, owner_nonce: o })
        }
        _ => Err(bad()),
    }
}

/// `CvmPolicy.IsDowngrade` + bundle downgrade protection: a VM expected
/// confidential that answers standard is rejected.
pub fn is_downgrade(expected_confidential: bool, observed: ObservedType) -> bool {
    expected_confidential && observed == ObservedType::Standard
}

// ---- AttestationBundle / SNP report ------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationBundle {
    pub platform: i64,
    /// Raw report_data_input message bytes (the binding hash input).
    pub report_data_input: Vec<u8>,
    pub x25519_public_key: Vec<u8>,
    pub client_nonce: Vec<u8>,
    pub report: Vec<u8>,
    pub vcek_pem: Vec<u8>,
    pub ask_pem: Vec<u8>,
    pub crl: Vec<u8>,
    pub image_manifest: Vec<u8>,
    /// (case, bytes): "sigstore" field 1 / "cloudflare" field 2.
    pub transparency_proof: Option<(String, Vec<u8>)>,
    pub revocation_evidence: Option<Vec<u8>>,
}

fn bundle_fields(buf: &[u8]) -> AttResult<Vec<wire::Field>> {
    wire::decode_fields(buf).map_err(|e| {
        AttestationFailure::new(AttestationError::InvalidProto, format!("AttestationBundle: {e}"))
    })
}
fn last_bytes(fields: &[wire::Field], n: u32) -> Option<Vec<u8>> {
    fields.iter().rev().find(|f| f.number == n).and_then(|f| f.as_bytes().map(|b| b.to_vec()))
}

pub fn parse_bundle(buf: &[u8]) -> AttResult<AttestationBundle> {
    let fields = bundle_fields(buf)?;
    let platform = fields
        .iter()
        .rev()
        .find(|f| f.number == 1)
        .and_then(|f| f.as_varint())
        .unwrap_or(0) as i64;
    let rdi = last_bytes(&fields, 2).unwrap_or_default();
    let rdi_fields = bundle_fields(&rdi)?;
    let snp = last_bytes(&fields, 3);
    let (report, certs) = match snp {
        Some(ev) => {
            let ev_fields = bundle_fields(&ev)?;
            let certs = last_bytes(&ev_fields, 2);
            (last_bytes(&ev_fields, 1).unwrap_or_default(), certs)
        }
        None => (Vec::new(), None),
    };
    let cert_fields = match certs {
        Some(c) => bundle_fields(&c)?,
        None => {
            return fail(AttestationError::InvalidProto, "SnpEvidence.certs is missing");
        }
    };
    let transparency_proof = last_bytes(&fields, 5).and_then(|tp| {
        let f = bundle_fields(&tp).ok()?;
        if let Some(b) = last_bytes(&f, 1) {
            Some(("sigstore".to_string(), b))
        } else {
            last_bytes(&f, 2).map(|b| ("cloudflare".to_string(), b))
        }
    });
    Ok(AttestationBundle {
        platform,
        x25519_public_key: last_bytes(&rdi_fields, 1).unwrap_or_default(),
        client_nonce: last_bytes(&rdi_fields, 2).unwrap_or_default(),
        report_data_input: rdi,
        report,
        vcek_pem: last_bytes(&cert_fields, 1).unwrap_or_default(),
        ask_pem: last_bytes(&cert_fields, 2).unwrap_or_default(),
        crl: last_bytes(&cert_fields, 3).unwrap_or_default(),
        image_manifest: last_bytes(&fields, 4).unwrap_or_default(),
        transparency_proof,
        revocation_evidence: last_bytes(&fields, 6),
    })
}

pub const SNP_REPORT_BYTES: usize = 1184;
pub const PLATFORM_NON_TEE: i64 = 0;
pub const PLATFORM_AMD_SEV_SNP: i64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    Genoa,
    Turin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tcb {
    pub fmc: Option<u8>,
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpReport {
    pub version: u32,
    pub generation: Generation,
    pub smt_allowed: bool,
    pub migrate_ma_allowed: bool,
    pub debug_allowed: bool,
    pub page_swap_disabled: bool,
    pub plat_smt_enabled: bool,
    pub alias_check_complete: bool,
    pub vmpl: u32,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub reported_tcb: Tcb,
    pub cpuid_fam_id: Option<u8>,
    pub cpuid_mod_id: Option<u8>,
    pub cpuid_step: Option<u8>,
    pub chip_id: [u8; 64],
    pub signature_r: [u8; 48],
    pub signature_s: [u8; 48],
    pub raw: Vec<u8>,
}

impl SnpReport {
    pub fn chip_id_hex(&self) -> String {
        self.chip_id.iter().map(|b| format!("{b:02X}")).collect()
    }
}

/// Bundle `Ke` report parser, exact offsets.
pub fn parse_report(e: &[u8]) -> AttResult<SnpReport> {
    if e.len() != SNP_REPORT_BYTES {
        return fail(
            AttestationError::SnpReportInvalid,
            format!("failed to parse SNP report: expected {SNP_REPORT_BYTES} bytes, got {}", e.len()),
        );
    }
    let u32le = |off: usize| u32::from_le_bytes(e[off..off + 4].try_into().unwrap());
    let u64le = |off: usize| u64::from_le_bytes(e[off..off + 8].try_into().unwrap());
    let version = u32le(0);
    if version == 0 || version == 1 {
        return fail(
            AttestationError::SnpReportInvalid,
            format!("failed to parse SNP report: unsupported version {version}"),
        );
    }
    let chip_id: [u8; 64] = e[416..480].try_into().unwrap();
    let (fam, model, step, generation) = if version == 2 {
        // V2: generation from chip_id masking.
        if chip_id.iter().all(|&b| b == 0) {
            return fail(AttestationError::SnpReportInvalid, "chip id is masked");
        }
        let gen = if chip_id[8..].iter().all(|&b| b == 0) {
            Generation::Turin
        } else {
            Generation::Genoa
        };
        (None, None, None, gen)
    } else {
        let (fam, model, step) = (e[392], e[393], e[394]);
        let gen = if fam == 25 && ((16..=31).contains(&model) || (160..=175).contains(&model)) {
            Generation::Genoa
        } else if fam == 26 && model <= 17 {
            Generation::Turin
        } else {
            return fail(
                AttestationError::SnpReportInvalid,
                format!(
                    "unknown CPU generation (family=0x{fam:x}, model=0x{model:x})"
                ),
            );
        };
        (Some(fam), Some(model), Some(step), gen)
    };
    let t = &e[384..392];
    let reported_tcb = match generation {
        Generation::Turin => Tcb {
            fmc: Some(t[0]),
            bootloader: t[1],
            tee: t[2],
            snp: t[3],
            microcode: t[7],
        },
        Generation::Genoa => Tcb {
            fmc: None,
            bootloader: t[0],
            tee: t[1],
            snp: t[6],
            microcode: t[7],
        },
    };
    let policy = u64le(8);
    let plat = u64le(64);
    let bit = |v: u64, b: u32| (v >> b) & 1 == 1;
    Ok(SnpReport {
        version,
        generation,
        smt_allowed: bit(policy, 16),
        migrate_ma_allowed: bit(policy, 18),
        debug_allowed: bit(policy, 19),
        page_swap_disabled: bit(policy, 25),
        plat_smt_enabled: bit(plat, 0),
        alias_check_complete: bit(plat, 5),
        vmpl: u32le(48),
        report_data: e[80..144].try_into().unwrap(),
        measurement: e[144..192].try_into().unwrap(),
        host_data: e[192..224].try_into().unwrap(),
        reported_tcb,
        cpuid_fam_id: fam,
        cpuid_mod_id: model,
        cpuid_step: step,
        chip_id,
        signature_r: e[672..720].try_into().unwrap(),
        signature_s: e[720..768].try_into().unwrap(),
        raw: e.to_vec(),
    })
}

// ---- Hardware policy ----------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stepping {
    pub fam_id: u8,
    pub mod_id: u8,
    pub step: u8,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbFloor {
    pub stepping: Stepping,
    pub floor: Tcb,
}

/// Bundle hardware policy (`we`/`Te`). The concrete prod/staging/debug
/// values live in lazy chunks outside the recorded inventory, so the
/// caller supplies them; defaults here are the strictest reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwarePolicy {
    pub allow_debug: bool,
    pub required_vmpl: Option<u32>,
    pub tcb_floors: Vec<TcbFloor>,
    pub allow_migration: bool,
    pub deny_guest_smt: bool,
    pub deny_platform_smt: bool,
    pub require_page_swap_disable: bool,
    pub require_alias_check: bool,
}

impl Default for HardwarePolicy {
    fn default() -> Self {
        HardwarePolicy {
            allow_debug: false,
            required_vmpl: None,
            tcb_floors: Vec::new(),
            allow_migration: false,
            deny_guest_smt: false,
            deny_platform_smt: false,
            require_page_swap_disable: false,
            require_alias_check: false,
        }
    }
}

pub fn check_hardware_policy(report: &SnpReport, policy: &HardwarePolicy) -> AttResult<()> {
    let viol = |m: String| AttestationFailure::new(AttestationError::PolicyViolation, m);
    if report.debug_allowed && !policy.allow_debug {
        return Err(viol("debug flag is set in guest policy but allow_debug=false".into()));
    }
    if let Some(max) = policy.required_vmpl {
        if report.vmpl > max {
            return Err(viol(format!(
                "report VMPL is {} but policy allows at most {max}",
                report.vmpl
            )));
        }
    }
    if !policy.tcb_floors.is_empty() {
        check_tcb_floors(report, &policy.tcb_floors)?;
    }
    if !policy.allow_migration && report.migrate_ma_allowed {
        return Err(viol("guest policy has migrate_ma_allowed but policy disallows migration".into()));
    }
    if policy.deny_guest_smt && report.smt_allowed {
        return Err(viol("guest policy has smt_allowed but policy denies guest SMT".into()));
    }
    if policy.deny_platform_smt && report.plat_smt_enabled {
        return Err(viol("platform info has smt_enabled but policy denies platform SMT".into()));
    }
    if policy.require_page_swap_disable && !report.page_swap_disabled {
        return Err(viol(
            "guest policy does not disable page swap but policy requires it".into(),
        ));
    }
    if policy.require_alias_check && !report.alias_check_complete {
        return Err(viol(
            "platform info reports alias_check_complete=false but policy requires it".into(),
        ));
    }
    Ok(())
}

fn check_tcb_floors(report: &SnpReport, floors: &[TcbFloor]) -> AttResult<()> {
    let viol = |m: String| AttestationFailure::new(AttestationError::PolicyViolation, m);
    for (i, f) in floors.iter().enumerate() {
        if floors[i + 1..].iter().any(|o| o.stepping == f.stepping) {
            return Err(viol("duplicate TCB floor entry for chip stepping".into()));
        }
    }
    let stepping = Stepping {
        fam_id: report.cpuid_fam_id.ok_or_else(|| {
            viol("report missing cpuid_fam_id; cannot resolve chip stepping".into())
        })?,
        mod_id: report.cpuid_mod_id.ok_or_else(|| {
            viol("report missing cpuid_mod_id; cannot resolve chip stepping".into())
        })?,
        step: report.cpuid_step.ok_or_else(|| {
            viol("report missing cpuid_step; cannot resolve chip stepping".into())
        })?,
    };
    let entry = floors
        .iter()
        .find(|f| f.stepping == stepping)
        .ok_or_else(|| viol("no TCB floor configured for chip stepping".into()))?;
    let (o, i) = (report.reported_tcb, entry.floor);
    for (name, got, floor) in [
        ("bootloader", o.bootloader, i.bootloader),
        ("tee", o.tee, i.tee),
        ("snp", o.snp, i.snp),
        ("microcode", o.microcode, i.microcode),
    ] {
        if got < floor {
            return Err(viol(format!("TCB {name} is {got} but policy floor is {floor}")));
        }
    }
    if let Some(floor) = i.fmc {
        match o.fmc {
            None => return Err(viol("TCB floor requires fmc but report carries no fmc value".into())),
            Some(got) if got < floor => {
                return Err(viol(format!("TCB fmc is {got} but policy floor is {floor}")));
            }
            _ => {}
        }
    }
    Ok(())
}

// ---- Minimal DER / X.509 ------------------------------------------------

#[derive(Debug, Clone)]
struct Der<'a> {
    tag: u8,
    constructed: bool,
    content: &'a [u8],
    raw: &'a [u8],
}

fn der_read(buf: &[u8]) -> Option<(Der<'_>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let tag = buf[0];
    if tag & 0x1F == 0x1F {
        return None; // multi-byte tags never occur in these certs
    }
    let (len, hdr) = if buf[1] & 0x80 == 0 {
        (buf[1] as usize, 2)
    } else {
        let n = (buf[1] & 0x7F) as usize;
        if n == 0 || n > 4 || buf.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | buf[2 + i] as usize;
        }
        (len, 2 + n)
    };
    if buf.len() < hdr + len {
        return None;
    }
    Some((
        Der {
            tag: tag & 0x1F,
            constructed: tag & 0x20 != 0,
            content: &buf[hdr..hdr + len],
            raw: &buf[..hdr + len],
        },
        hdr + len,
    ))
}

fn der_children(content: &[u8]) -> Option<Vec<Der<'_>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (node, used) = der_read(rest)?;
        out.push(node);
        rest = &rest[used..];
    }
    Some(out)
}

fn oid_string(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let mut parts = vec![(content[0] / 40) as u64, (content[0] % 40) as u64];
    let mut acc: u64 = 0;
    for &b in &content[1..] {
        acc = (acc << 7) | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            parts.push(acc);
            acc = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

/// UTCTime / GeneralizedTime -> unix milliseconds.
fn der_time_ms(node: &Der<'_>) -> Option<i64> {
    let s = std::str::from_utf8(node.content).ok()?;
    let (digits, rest) = if node.tag == 23 {
        // UTCTime YYMMDDHHMMSS
        if s.len() < 12 {
            return None;
        }
        let yy: i64 = s[..2].parse().ok()?;
        let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
        (format!("{year}{}", &s[2..12]), &s[12..])
    } else if node.tag == 24 {
        if s.len() < 14 {
            return None;
        }
        (s[..14].to_string(), &s[14..])
    } else {
        return None;
    };
    let year: i64 = digits[0..4].parse().ok()?;
    let month: i64 = digits[4..6].parse().ok()?;
    let day: i64 = digits[6..8].parse().ok()?;
    let hour: i64 = digits[8..10].parse().ok()?;
    let min: i64 = digits[10..12].parse().ok()?;
    let sec: i64 = digits[12..14].parse().ok()?;
    let mut offset_secs: i64 = 0;
    if rest != "Z" && !rest.is_empty() {
        // +HHMM / -HHMM (fractional seconds ignored: certs don't use them)
        let rest = rest.trim_start_matches(['.', ',']);
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if rest.len() == 5 {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let oh: i64 = rest[1..3].parse().ok()?;
            let om: i64 = rest[3..5].parse().ok()?;
            offset_secs = sign * (oh * 3600 + om * 60);
        } else if rest != "Z" {
            return None;
        }
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(((days * 86400 + hour * 3600 + min * 60 + sec - offset_secs) * 1000) as i64)
}

struct Cert {
    tbs_raw: Vec<u8>,
    sig_alg_oid: String,
    signature: Vec<u8>,
    serial: Vec<u8>,
    issuer_raw: Vec<u8>,
    subject_raw: Vec<u8>,
    not_before_ms: i64,
    not_after_ms: i64,
    spki_raw: Vec<u8>,
    /// (oid, critical, extnValue contents)
    extensions: Vec<(String, bool, Vec<u8>)>,
}

fn pem_decode(data: &[u8], label: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(data).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = text[start..].find(&end)? + start;
    let b64: String = text[start..stop].chars().filter(|c| !c.is_whitespace()).collect();
    base64_decode(&b64)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut nbits = 0;
    for &c in bytes {
        if c == b'=' {
            break;
        }
        acc = (acc << 6) | val(c)?;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

fn parse_cert_der(der: &[u8]) -> Option<Cert> {
    let (top, used) = der_read(der)?;
    if used != der.len() || top.tag != 16 {
        return None;
    }
    let parts = der_children(top.content)?;
    if parts.len() != 3 {
        return None;
    }
    let (tbs, alg, sig) = (&parts[0], &parts[1], &parts[2]);
    let alg_parts = der_children(alg.content)?;
    let sig_alg_oid = oid_string(alg_parts.first()?.content);
    if sig.tag != 3 || sig.content.is_empty() || sig.content[0] != 0 {
        return None;
    }
    let tbs_parts = der_children(tbs.content)?;
    let mut i = 0;
    if tbs_parts.first().map(|p| p.tag) == Some(0) && tbs_parts[0].constructed {
        i = 1; // [0] version
    }
    let serial = tbs_parts.get(i)?.content.to_vec();
    let issuer_raw = tbs_parts.get(i + 2)?.raw.to_vec();
    let validity = der_children(tbs_parts.get(i + 3)?.content)?;
    let not_before_ms = der_time_ms(validity.first()?)?;
    let not_after_ms = der_time_ms(validity.get(1)?)?;
    let subject_raw = tbs_parts.get(i + 4)?.raw.to_vec();
    let spki_raw = tbs_parts.get(i + 5)?.raw.to_vec();
    let mut extensions = Vec::new();
    for part in &tbs_parts[i + 6..] {
        if part.tag == 3 && part.constructed {
            // [3] EXPLICIT Extensions SEQUENCE
            let inner = der_children(part.content)?;
            let seq = inner.first()?;
            for ext in der_children(seq.content)? {
                let fields = der_children(ext.content)?;
                if fields.len() < 2 {
                    continue;
                }
                let oid = oid_string(fields[0].content);
                let (critical, value) = if fields.len() == 3 {
                    (!fields[1].content.is_empty() && fields[1].content[0] != 0, &fields[2])
                } else {
                    (false, &fields[1])
                };
                extensions.push((oid, critical, value.content.to_vec()));
            }
        }
    }
    Some(Cert {
        tbs_raw: tbs.raw.to_vec(),
        sig_alg_oid,
        signature: sig.content[1..].to_vec(),
        serial,
        issuer_raw,
        subject_raw,
        not_before_ms,
        not_after_ms,
        spki_raw,
        extensions,
    })
}

fn parse_cert_pem(data: &[u8]) -> Option<Cert> {
    parse_cert_der(&pem_decode(data, "CERTIFICATE")?)
}

const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";

/// RSA-PSS SHA-384, salt 48, MGF1-SHA-384 — the AMD chain signature.
fn rsa_pss_verify(spki_der: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::pss::{Pss, VerifyingKey};
    use signature::Verifier;
    let Ok(key) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
        return false;
    };
    let vk = VerifyingKey::<sha2::Sha384>::new_with_salt_len(key, 48);
    let _ = Pss::new_with_salt::<sha2::Sha384>(48);
    match rsa::pss::Signature::try_from(signature) {
        Ok(sig) => vk.verify(message, &sig).is_ok(),
        Err(_) => false,
    }
}

fn cert_signed_by(cert: &Cert, issuer: &Cert) -> bool {
    cert.sig_alg_oid == OID_RSA_PSS
        && rsa_pss_verify(&issuer.spki_raw, &cert.tbs_raw, &cert.signature)
}

fn extension<'a>(cert: &'a Cert, oid: &str) -> Vec<&'a (String, bool, Vec<u8>)> {
    cert.extensions.iter().filter(|e| e.0 == oid).collect()
}

/// Bundle `A`: basicConstraints cA (None = extension absent).
fn basic_constraints_ca(cert: &Cert) -> AttResult<Option<bool>> {
    let exts = extension(cert, "2.5.29.19");
    if exts.len() > 1 {
        return fail(AttestationError::SnpChainInvalid, "duplicate basicConstraints extension");
    }
    let Some(ext) = exts.first() else { return Ok(None) };
    let (seq, _) = der_read(&ext.2).ok_or_else(|| {
        AttestationFailure::new(AttestationError::SnpChainInvalid, "malformed basicConstraints")
    })?;
    let fields = der_children(seq.content).unwrap_or_default();
    Ok(Some(
        fields.first().map(|f| f.tag == 1 && !f.content.is_empty() && f.content[0] != 0)
            .unwrap_or(false),
    ))
}

/// Bundle `j`: keyUsage keyCertSign (bit 0x04 of first byte).
fn key_usage_cert_sign(cert: &Cert) -> AttResult<Option<bool>> {
    let exts = extension(cert, "2.5.29.15");
    if exts.len() > 1 {
        return fail(AttestationError::SnpChainInvalid, "duplicate keyUsage extension");
    }
    let Some(ext) = exts.first() else { return Ok(None) };
    let (bits, _) = der_read(&ext.2).ok_or_else(|| {
        AttestationFailure::new(AttestationError::SnpChainInvalid, "malformed keyUsage")
    })?;
    if bits.tag != 3 {
        return fail(AttestationError::SnpChainInvalid, "keyUsage is not a BIT STRING");
    }
    Ok(Some(bits.content.get(1).map(|b| b & 4 != 0).unwrap_or(false)))
}

fn check_validity(name: &str, cert: &Cert, now_ms: i64) -> AttResult<()> {
    if now_ms + 300_000 < cert.not_before_ms {
        return fail(
            AttestationError::SnpCertificateOutsideValidity,
            format!("{name} is not yet valid"),
        );
    }
    if now_ms > cert.not_after_ms {
        return fail(
            AttestationError::SnpCertificateOutsideValidity,
            format!("{name} is expired"),
        );
    }
    Ok(())
}

/// VCEK P-384 signature over report[0..672] (bundle `pe`).
fn vcek_signs_report(vcek: &Cert, report: &SnpReport) -> bool {
    use p384::ecdsa::{Signature, VerifyingKey};
    use signature::Verifier;
    // SPKI: SEQUENCE { alg, BIT STRING point }
    let Some((spki, _)) = der_read(&vcek.spki_raw) else { return false };
    let Some(parts) = der_children(spki.content) else { return false };
    let Some(bits) = parts.get(1) else { return false };
    if bits.content.is_empty() || bits.content[0] != 0 {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&bits.content[1..]) else {
        return false;
    };
    let mut r_be = report.signature_r;
    let mut s_be = report.signature_s;
    r_be.reverse();
    s_be.reverse();
    let Ok(sig) = Signature::from_scalars(r_be, s_be) else { return false };
    vk.verify(&report.raw[..672], &sig).is_ok()
}

/// Pinned AMD ARK roots from the 7.19 bundle (Genoa, Turin).
pub const AMD_ARK_GENOA_PEM: &str = include_str!("ark_genoa.pem");
pub const AMD_ARK_TURIN_PEM: &str = include_str!("ark_turin.pem");

/// Bundle `me`+`he`: chain VCEK<-ASK<-ARK(pinned), report signature,
/// validity, CA constraints. Returns the matched root name.
pub fn verify_chain(
    report: &SnpReport,
    vcek_pem: &[u8],
    ask_pem: &[u8],
    roots: &[(&str, &[u8])],
    now_ms: i64,
) -> AttResult<String> {
    let chain_err = |m: String| AttestationFailure::new(AttestationError::SnpChainInvalid, m);
    let vcek = parse_cert_pem(vcek_pem)
        .ok_or_else(|| chain_err("invalid VCEK PEM".into()))?;
    let ask = parse_cert_pem(ask_pem).ok_or_else(|| chain_err("invalid ASK PEM".into()))?;
    let mut last = "no AMD roots available".to_string();
    for (name, pem) in roots {
        let Some(ark) = parse_cert_pem(pem) else {
            last = format!("{name}: invalid ARK");
            continue;
        };
        if !cert_signed_by(&ark, &ark) {
            last = format!("{name}: ARK is not self-signed");
            continue;
        }
        if !cert_signed_by(&ask, &ark) {
            last = format!("{name}: ARK does not sign ASK");
            continue;
        }
        if !cert_signed_by(&vcek, &ask) {
            last = format!("{name}: ASK does not sign VCEK");
            continue;
        }
        if !vcek_signs_report(&vcek, report) {
            last = format!("{name}: VCEK does not sign the attestation report");
            continue;
        }
        // Structural checks (bundle `he`) run once a chain verifies.
        if vcek.issuer_raw != ask.subject_raw {
            return Err(chain_err("VCEK issuer does not match ASK subject".into()));
        }
        if ask.issuer_raw != ark.subject_raw {
            return Err(chain_err("ASK issuer does not match ARK subject".into()));
        }
        check_validity("VCEK", &vcek, now_ms)?;
        check_validity("ASK", &ask, now_ms)?;
        check_validity("ARK", &ark, now_ms)?;
        if basic_constraints_ca(&ask)? != Some(true) {
            return Err(chain_err("ASK basicConstraints does not assert cA".into()));
        }
        if key_usage_cert_sign(&ask)? == Some(false) {
            return Err(chain_err("ASK keyUsage does not permit keyCertSign".into()));
        }
        if basic_constraints_ca(&vcek)? == Some(true) {
            return Err(chain_err("VCEK must not be a CA certificate".into()));
        }
        return Ok(name.to_string());
    }
    Err(chain_err(format!(
        "SNP chain verification failed for all chip families: {last}"
    )))
}

// ---- CRL ----------------------------------------------------------------

struct Crl {
    tbs_raw: Vec<u8>,
    sig_alg_oid: String,
    signature: Vec<u8>,
    issuer_raw: Vec<u8>,
    this_update_ms: i64,
    next_update_ms: Option<i64>,
    revoked_serials: Vec<Vec<u8>>,
    extensions: Vec<(String, bool)>,
    entry_extensions: Vec<(String, bool)>,
}

fn parse_crl(data: &[u8]) -> Option<Crl> {
    let der = if data.windows(11).any(|w| w == b"-----BEGIN ") {
        pem_decode(data, "X509 CRL")?
    } else {
        data.to_vec()
    };
    let (top, used) = der_read(&der)?;
    if used != der.len() || top.tag != 16 {
        return None;
    }
    let parts = der_children(top.content)?;
    if parts.len() != 3 {
        return None;
    }
    let (tbs, alg, sig) = (&parts[0], &parts[1], &parts[2]);
    let alg_parts = der_children(alg.content)?;
    let sig_alg_oid = oid_string(alg_parts.first()?.content);
    if sig.tag != 3 || sig.content.is_empty() || sig.content[0] != 0 {
        return None;
    }
    let tbs_parts = der_children(tbs.content)?;
    let mut i = 0;
    if tbs_parts.first().map(|p| p.tag) == Some(2) {
        i = 1; // version INTEGER
    }
    // signature alg, issuer, thisUpdate, [nextUpdate], [revoked], [0] ext
    let issuer_raw = tbs_parts.get(i + 1)?.raw.to_vec();
    let this_update_ms = der_time_ms(tbs_parts.get(i + 2)?)?;
    let mut next_update_ms = None;
    let mut revoked_serials = Vec::new();
    let mut extensions = Vec::new();
    let mut entry_extensions = Vec::new();
    for part in &tbs_parts[i + 3..] {
        match part.tag {
            23 | 24 => next_update_ms = der_time_ms(part),
            16 => {
                // revokedCertificates SEQUENCE OF SEQUENCE
                for entry in der_children(part.content)? {
                    let fields = der_children(entry.content)?;
                    if let Some(serial) = fields.first() {
                        revoked_serials.push(serial.content.to_vec());
                    }
                    if let Some(exts) = fields.get(2) {
                        for ext in der_children(exts.content).unwrap_or_default() {
                            let f = der_children(ext.content).unwrap_or_default();
                            if f.len() >= 2 {
                                let critical = f.len() == 3
                                    && !f[1].content.is_empty()
                                    && f[1].content[0] != 0;
                                entry_extensions.push((oid_string(f[0].content), critical));
                            }
                        }
                    }
                }
            }
            0 if part.constructed => {
                let inner = der_children(part.content)?;
                if let Some(seq) = inner.first() {
                    for ext in der_children(seq.content).unwrap_or_default() {
                        let f = der_children(ext.content).unwrap_or_default();
                        if f.len() >= 2 {
                            let critical =
                                f.len() == 3 && !f[1].content.is_empty() && f[1].content[0] != 0;
                            extensions.push((oid_string(f[0].content), critical));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(Crl {
        tbs_raw: tbs.raw.to_vec(),
        sig_alg_oid,
        signature: sig.content[1..].to_vec(),
        issuer_raw,
        this_update_ms,
        next_update_ms,
        revoked_serials,
        extensions,
        entry_extensions,
    })
}

/// Bundle `ve`: CRL issued by the matched ARK, window, ASK not revoked.
pub fn verify_crl(
    ask_pem: &[u8],
    crl_data: &[u8],
    roots: &[(&str, &[u8])],
    now_ms: i64,
) -> AttResult<()> {
    let crl_err = |m: String| AttestationFailure::new(AttestationError::SnpCrlInvalid, m);
    if crl_data.is_empty() {
        return fail(AttestationError::SnpCrlInvalid, "CRL is missing");
    }
    let ask = parse_cert_pem(ask_pem)
        .ok_or_else(|| crl_err("failed to parse ASK PEM".into()))?;
    let crl = parse_crl(crl_data)
        .ok_or_else(|| crl_err("failed to parse CRL PEM or DER".into()))?;
    if crl.sig_alg_oid != OID_RSA_PSS {
        return Err(crl_err("CRL signature is not RSA-PSS SHA-384 with a 48-byte salt".into()));
    }
    for (oid, critical) in &crl.extensions {
        match oid.as_str() {
            "2.5.29.27" => return Err(crl_err("delta CRLs are not supported".into())),
            "2.5.29.28" => return Err(crl_err("scoped or indirect CRLs are not supported".into())),
            _ if *critical => {
                return Err(crl_err(format!("unsupported critical CRL extension {oid}")));
            }
            _ => {}
        }
    }
    for (oid, critical) in &crl.entry_extensions {
        if oid == "2.5.29.29" {
            return Err(crl_err("indirect CRL entries are not supported".into()));
        }
        if *critical {
            return Err(crl_err(format!("unsupported critical CRL entry extension {oid}")));
        }
    }
    let mut matched: Option<Cert> = None;
    for (_, pem) in roots {
        if let Some(ark) = parse_cert_pem(pem) {
            if ask.issuer_raw == ark.subject_raw && crl.issuer_raw == ark.subject_raw {
                matched = Some(ark);
                break;
            }
        }
    }
    let ark = matched.ok_or_else(|| {
        crl_err("CRL and ASK issuers do not match a trusted AMD ARK".into())
    })?;
    if !rsa_pss_verify(&ark.spki_raw, &crl.tbs_raw, &crl.signature) {
        return Err(crl_err("CRL signature does not verify".into()));
    }
    if now_ms < crl.this_update_ms {
        return Err(crl_err("CRL is not yet valid".into()));
    }
    let next = crl
        .next_update_ms
        .ok_or_else(|| crl_err("CRL is missing its nextUpdate time".into()))?;
    if now_ms >= next {
        return Err(crl_err("CRL is expired".into()));
    }
    if crl.revoked_serials.iter().any(|s| *s == ask.serial) {
        return fail(AttestationError::SnpCertificateRevoked, "AMD ASK certificate is revoked");
    }
    Ok(())
}

/// Bundle `J`: VCEK extension cross-check against the report.
pub fn verify_vcek_cross_check(vcek_pem: &[u8], report: &SnpReport) -> AttResult<()> {
    let xerr = |m: String| AttestationFailure::new(AttestationError::VcekCrossCheckFailed, m);
    let vcek = parse_cert_pem(vcek_pem)
        .ok_or_else(|| xerr("failed to parse VCEK PEM".into()))?;
    let required = |oid: &str, name: &str| -> AttResult<Vec<u8>> {
        let exts = extension(&vcek, oid);
        if exts.is_empty() {
            return Err(xerr(format!("VCEK missing required extension {name} ({oid})")));
        }
        if exts.len() > 1 {
            return Err(xerr(format!("VCEK contains duplicate extension {name} ({oid})")));
        }
        Ok(exts[0].2.clone())
    };
    let chip = required("1.3.6.1.4.1.3704.1.4", "chip_id")?;
    if chip.len() == 64 {
        if chip != report.chip_id {
            return Err(xerr("chip_id mismatch".into()));
        }
    } else if chip.len() == 8 {
        if chip != report.chip_id[..8] {
            return Err(xerr("chip_id mismatch (Turin 8-byte form)".into()));
        }
        if report.chip_id[8..].iter().any(|&b| b != 0) {
            return Err(xerr("Turin chip_id padding bytes [8..64] are not all zero".into()));
        }
    } else {
        return Err(xerr(format!(
            "VCEK chip_id has unexpected length: {} bytes (expected 8 or 64)",
            chip.len()
        )));
    }
    let tcb_int = |bytes: &[u8], name: &str| -> AttResult<u8> {
        // Canonical DER INTEGER holding one u8 (bundle `X`).
        if bytes.len() < 2 || bytes[0] != 2 || bytes[1] & 0x80 != 0 {
            return Err(xerr(format!("failed to parse TCB {name} as DER INTEGER")));
        }
        let len = bytes[1] as usize;
        if len == 0 || bytes.len() != 2 + len {
            return Err(xerr(format!("failed to parse TCB {name} as DER INTEGER")));
        }
        let content = &bytes[2..];
        if content[0] & 0x80 != 0 {
            return Err(xerr(format!("TCB {name} value is negative")));
        }
        if content.len() >= 2 && content[0] == 0 && content[1] & 0x80 == 0 {
            return Err(xerr(format!("TCB {name} non-minimal leading zero")));
        }
        let stripped: Vec<u8> = content.iter().skip_while(|&&b| b == 0).cloned().collect();
        if stripped.len() > 1 {
            return Err(xerr(format!("TCB {name} value out of range for u8")));
        }
        Ok(stripped.first().cloned().unwrap_or(0))
    };
    for (oid, name, want) in [
        ("1.3.6.1.4.1.3704.1.3.1", "bootloader", report.reported_tcb.bootloader),
        ("1.3.6.1.4.1.3704.1.3.2", "tee", report.reported_tcb.tee),
        ("1.3.6.1.4.1.3704.1.3.3", "snp", report.reported_tcb.snp),
        ("1.3.6.1.4.1.3704.1.3.8", "microcode", report.reported_tcb.microcode),
    ] {
        let got = tcb_int(&required(oid, name)?, name)?;
        if got != want {
            return Err(xerr(format!("TCB {name} mismatch: cert={got}, report={want}")));
        }
    }
    let fmc_exts = extension(&vcek, "1.3.6.1.4.1.3704.1.3.9");
    if fmc_exts.len() > 1 {
        return Err(xerr("VCEK contains duplicate extension fmc".into()));
    }
    match (fmc_exts.first(), report.reported_tcb.fmc) {
        (Some(ext), Some(want)) => {
            let got = tcb_int(&ext.2, "fmc")?;
            if got != want {
                return Err(xerr(format!("TCB fmc mismatch: cert={got}, report={want}")));
            }
        }
        (None, Some(_)) => {
            return Err(xerr(
                "report's reported_tcb carries an fmc value but VCEK has no FMC extension".into(),
            ));
        }
        (Some(_), None) => {
            return Err(xerr(
                "VCEK has FMC extension but report's reported_tcb has no fmc value".into(),
            ));
        }
        (None, None) => {}
    }
    Ok(())
}

/// Bundle `at`: measurement must be a launch_digest in the manifest.
pub fn verify_measurement(manifest: &[u8], report: &SnpReport) -> AttResult<Vec<String>> {
    if manifest.is_empty() {
        return fail(AttestationError::InvalidProto, "image_manifest is empty");
    }
    let value: serde_json::Value = serde_json::from_slice(manifest).map_err(|_| {
        AttestationFailure::new(AttestationError::InvalidProto, "invalid manifest JSON")
    })?;
    let configs = value
        .get("snp_measurement")
        .and_then(|s| s.get("configs"))
        .and_then(|c| c.as_object())
        .ok_or_else(|| {
            AttestationFailure::new(
                AttestationError::InvalidProto,
                "invalid manifest JSON: snp_measurement.configs missing",
            )
        })?;
    let digests: Vec<String> = configs
        .values()
        .filter_map(|c| c.get("launch_digest").and_then(|d| d.as_str()).map(str::to_string))
        .collect();
    if digests.is_empty() {
        return fail(
            AttestationError::MeasurementMismatch,
            "manifest has no launch digests",
        );
    }
    for d in &digests {
        let bytes = decode_hex(d).ok_or_else(|| {
            AttestationFailure::new(AttestationError::InvalidProto, "launch_digest hex invalid")
        })?;
        if bytes == report.measurement {
            return Ok(digests);
        }
    }
    fail(AttestationError::MeasurementMismatch, "report measurement not in manifest")
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

// ---- Verifier orchestration ---------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub bound_pubkey: Vec<u8>,
    pub bound_nonce: Vec<u8>,
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub chip_id: [u8; 64],
    pub root_name: String,
    pub launch_digests: Vec<String>,
}

/// External transparency/revocation verification. The bundle requires
/// both in production; [`BundleExternalChecks`] is the recorded
/// Cloudflare/revocation implementation, [`NoExternalChecks`] the
/// fail-closed default.
pub trait ExternalChecks {
    fn verify_transparency(
        &self,
        bundle: &AttestationBundle,
        now_ms: i64,
    ) -> AttResult<()>;
    fn verify_revocation(&self, bundle: &AttestationBundle, now_ms: i64) -> AttResult<()>;
}

/// Fail-closed default: transparency trust unavailable, revocation
/// evidence required-but-unverifiable.
pub struct NoExternalChecks;
impl ExternalChecks for NoExternalChecks {
    fn verify_transparency(&self, bundle: &AttestationBundle, _now_ms: i64) -> AttResult<()> {
        match &bundle.transparency_proof {
            None => fail(
                AttestationError::TransparencyProofInvalid,
                "policy requires a transparency proof",
            ),
            Some((case, _)) if case == "sigstore" => fail(
                AttestationError::TransparencyProofInvalid,
                "policy does not accept Sigstore transparency proofs",
            ),
            Some(_) => fail(
                AttestationError::TransparencyTrustUnavailable,
                "transparency proof verification is UNVERIFIED in this port",
            ),
        }
    }
    fn verify_revocation(&self, bundle: &AttestationBundle, _now_ms: i64) -> AttResult<()> {
        if bundle.revocation_evidence.is_none() {
            return fail(
                AttestationError::RevocationEvidenceMissing,
                "revocation evidence is required but missing",
            );
        }
        fail(
            AttestationError::RevocationProofInvalid,
            "revocation evidence verification is UNVERIFIED in this port",
        )
    }
}

pub struct Verifier {
    pub hardware: HardwarePolicy,
    /// Expected host_data (launch commitment); None = not bound.
    pub expected_host_data: Option<[u8; 32]>,
    /// Transparency policy disabled (bundle `case:"disabled"`).
    pub transparency_disabled: bool,
}

impl Default for Verifier {
    fn default() -> Self {
        Verifier {
            hardware: HardwarePolicy::default(),
            expected_host_data: None,
            transparency_disabled: false,
        }
    }
}

impl Verifier {
    pub fn with_expected_host_data(mut self, host_data: [u8; 32]) -> Self {
        self.expected_host_data = Some(host_data);
        self
    }

    /// Bundle `Verifier.#t` order: platform, pubkey, report parse,
    /// binding, trail, chain, CRL, VCEK cross-check, nonce, hardware
    /// policy, measurement, transparency, revocation, pubkey length.
    /// `roots` are the pinned ARKs; `client_nonce` Some = freshness
    /// required (verifyWithNonce), None = verifyWithoutFreshness.
    pub fn verify(
        &self,
        bundle_bytes: &[u8],
        server_static_pubkey: &[u8],
        client_nonce: Option<&[u8; 32]>,
        roots: &[(&str, &[u8])],
        external: &dyn ExternalChecks,
        now_ms: i64,
    ) -> AttResult<VerifiedAttestation> {
        let bundle = parse_bundle(bundle_bytes)?;
        if bundle.platform != PLATFORM_AMD_SEV_SNP {
            return fail(
                AttestationError::PlatformMismatch,
                format!("expected AMD_SEV_SNP, actual platform={}", bundle.platform),
            );
        }
        if bundle.x25519_public_key != server_static_pubkey {
            return fail(
                AttestationError::PubkeyMismatch,
                "expected public key does not match bundle",
            );
        }
        if bundle.report.is_empty() {
            return fail(AttestationError::InvalidProto, "no evidence in bundle");
        }
        let report = parse_report(&bundle.report)?;
        let binding = Sha256::digest(&bundle.report_data_input);
        if &binding[..] != &report.report_data[..32] {
            return fail(
                AttestationError::BindingMismatch,
                "binding hash does not match report_data",
            );
        }
        if report.report_data[32..].iter().any(|&b| b != 0) {
            return fail(
                AttestationError::ReportDataTrailNotZero,
                "report_data trailing 32 bytes are not zero",
            );
        }
        let root_name =
            verify_chain(&report, &bundle.vcek_pem, &bundle.ask_pem, roots, now_ms)?;
        verify_crl(&bundle.ask_pem, &bundle.crl, roots, now_ms)?;
        verify_vcek_cross_check(&bundle.vcek_pem, &report)?;
        if let Some(nonce) = client_nonce {
            if bundle.client_nonce.is_empty() {
                return fail(
                    AttestationError::NonceMissing,
                    "bundle carries no challenge nonce but the policy requires one",
                );
            }
            if bundle.client_nonce != nonce {
                return fail(
                    AttestationError::NonceMismatch,
                    "challenge nonce does not match the one sent in the handshake",
                );
            }
        }
        check_hardware_policy(&report, &self.hardware)?;
        let launch_digests = verify_measurement(&bundle.image_manifest, &report)?;
        if !self.transparency_disabled {
            external.verify_transparency(&bundle, now_ms)?;
        }
        external.verify_revocation(&bundle, now_ms)?;
        if bundle.x25519_public_key.len() != 32 {
            return fail(
                AttestationError::InvalidProto,
                format!(
                    "x25519_public_key is {} bytes, expected 32",
                    bundle.x25519_public_key.len()
                ),
            );
        }
        if let Some(expected) = self.expected_host_data {
            if report.host_data != expected {
                return fail(AttestationError::HostDataMismatch, "host_data mismatch");
            }
        }
        Ok(VerifiedAttestation {
            bound_pubkey: bundle.x25519_public_key.clone(),
            bound_nonce: bundle.client_nonce.clone(),
            measurement: report.measurement,
            host_data: report.host_data,
            chip_id: report.chip_id,
            root_name,
            launch_digests,
        })
    }
}

// ---- Cloudflare transparency + revocation list (cycle 4D) -----------
//
// Bundle chunks `cloudflare-*.js` / `revocation-*.js` (static reading):
// the proof is JSON {version|ciphersuite=1, namespace, timestamp,
// epoch, digest hex32, signature hex64, key_id? uint8,
// serialized_message? hex}; the signed message is the Plexi
// SignatureMessage protobuf {1: ciphersuite, 2: namespace,
// 3: timestamp_ms, 4: {1: epoch}, 5: digest} (same shape the chip
// allowlist uses); Ed25519 with the S < L check; digest binds
// SHA-256(artifact); expiry = timestamp + maxAge (720 h image,
// 24 h revocation list, revocation future skew 300 s). Revocation
// evidence is protobuf {1: serialized_rl, 2: transparency_proof
// {1: sigstore | 2: cloudflare}} capped at 32 KiB encoded; the list
// is {1: map<string, {1: repeated {1: namespace_name, 2: digest,
// 3: context, 4: revoked_timestamp, 5: min_epoch}}>} and an artifact
// is revoked when its digest matches in its namespace or the proof
// epoch is below an entry's min_epoch. Sigstore proofs are refused
// by policy exactly as the bundle refuses them.

pub const CLOUDFLARE_CIPHERSUITE: u64 = 1;
pub const IMAGE_NAMESPACE_PROD: &str = "prod.muse.os_image";
pub const IMAGE_NAMESPACE_STAGING: &str = "staging.hatch_image";
pub const REVOCATION_NAMESPACE_PROD: &str = "prod.muse.revocation_list";
pub const REVOCATION_NAMESPACE_STAGING: &str = "pc.revocation_list";
pub const CLOUDFLARE_IMAGE_MAX_AGE_MS: i64 = 720 * 60 * 60 * 1000;
pub const REVOCATION_MAX_AGE_MS: i64 = 1440 * 60 * 1000;
pub const REVOCATION_MAX_FUTURE_SKEW_MS: i64 = 300 * 1000;
pub const REVOCATION_EVIDENCE_MAX_BYTES: usize = 32_768;

const CLOUDFLARE_PROD_KEYS_HEX: [&str; 2] = [
    "2bbfbb39997fdb95feee40ef9f8827de0256732be06f64ed6408cc7e97c7f4d4",
    "0c7c1f082320fb44c7e042b439f3388dbdef34655fea73bab249aca54e8b31bb",
];
const CLOUDFLARE_STAGING_KEYS_HEX: [&str; 2] = [
    "1b08e1456cee360c0ef7aa15f58f7e4b92754c6758255386dc3a0646f85dccb1",
    "d2de1763b91e40260abd0ab90d2ed30cb8e274f4668665ddc75ee0cb488d1ece",
];
const CLOUDFLARE_INTERNAL_KEY_HEX: &str =
    "e5e76bcf43baf915430e9d5f430af0065b0a44aec5e5de42f8a9dbca871524ff";

/// Trust tier (`P`/`F`/`I` key sets in the cloudflare chunk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparencyTier {
    Production,
    Staging,
    Internal,
}

impl TransparencyTier {
    fn keys_hex(self) -> Vec<&'static str> {
        match self {
            TransparencyTier::Production => CLOUDFLARE_PROD_KEYS_HEX.to_vec(),
            TransparencyTier::Staging => CLOUDFLARE_STAGING_KEYS_HEX
                .iter()
                .chain(CLOUDFLARE_PROD_KEYS_HEX.iter())
                .copied()
                .collect(),
            TransparencyTier::Internal => std::iter::once(CLOUDFLARE_INTERNAL_KEY_HEX)
                .chain(CLOUDFLARE_STAGING_KEYS_HEX.iter().copied())
                .chain(CLOUDFLARE_PROD_KEYS_HEX.iter().copied())
                .collect(),
        }
    }
    pub fn key_count(self) -> usize {
        self.keys_hex().len()
    }
    fn image_namespaces(self) -> &'static [&'static str] {
        match self {
            TransparencyTier::Production => &[IMAGE_NAMESPACE_PROD],
            _ => &[IMAGE_NAMESPACE_PROD, IMAGE_NAMESPACE_STAGING],
        }
    }
    fn revocation_namespaces(self) -> &'static [&'static str] {
        match self {
            TransparencyTier::Production => &[REVOCATION_NAMESPACE_PROD],
            _ => &[REVOCATION_NAMESPACE_PROD, REVOCATION_NAMESPACE_STAGING],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareProof {
    pub ciphersuite: u64,
    pub namespace: String,
    pub timestamp_unix_ms: i64,
    pub epoch: i64,
    pub digest: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransparency {
    pub namespace: String,
    pub digest: [u8; 32],
    pub epoch: i64,
    pub timestamp_unix_ms: i64,
}

fn malformed<T>(message: impl Into<String>) -> AttResult<T> {
    fail(AttestationError::TransparencyBundleMalformed, message)
}

/// Duplicate object keys at any depth (bundle `W` scan): serde_json
/// would silently keep the last, the bundle rejects repeats.
fn json_has_duplicate_keys(text: &str) -> bool {
    fn scan_string(bytes: &[u8], mut i: usize) -> Option<usize> {
        i += 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => return Some(i + 1),
                _ => i += 1,
            }
        }
        None
    }
    let bytes = text.as_bytes();
    let mut stack: Vec<(bool, HashSet<String>)> = Vec::new();
    let mut expecting_key = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let Some(end) = scan_string(bytes, i) else {
                    return true;
                };
                if expecting_key {
                    if let Some((true, keys)) = stack.last_mut() {
                        let key: String =
                            serde_json::from_str(&text[i..end]).unwrap_or_default();
                        if !keys.insert(key) {
                            return true;
                        }
                    }
                    expecting_key = false;
                }
                i = end;
            }
            b'{' => {
                stack.push((true, HashSet::new()));
                expecting_key = true;
                i += 1;
            }
            b'[' => {
                stack.push((false, HashSet::new()));
                expecting_key = false;
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                expecting_key = false;
                i += 1;
            }
            b',' => {
                expecting_key = stack.last().map(|(o, _)| *o).unwrap_or(false);
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

fn proof_u32(obj: &serde_json::Map<String, serde_json::Value>, name: &str) -> AttResult<Option<u64>> {
    match obj.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n <= u32::MAX as u64 => Ok(Some(n)),
            _ => malformed(format!("Cloudflare {name} must be a uint32")),
        },
    }
}

fn proof_string<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> AttResult<&'a str> {
    obj.get(name)
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AttestationFailure::new(
                AttestationError::TransparencyBundleMalformed,
                format!("Cloudflare {name} must be a string"),
            )
        })
}

fn proof_safe_int(obj: &serde_json::Map<String, serde_json::Value>, name: &str) -> AttResult<i64> {
    match obj.get(name).and_then(|v| v.as_i64()) {
        Some(n) if n >= 0 => Ok(n),
        _ => malformed(format!(
            "Cloudflare {name} must be a non-negative safe integer"
        )),
    }
}

fn proof_hex(name: &str, text: &str) -> AttResult<Vec<u8>> {
    decode_hex(text).ok_or_else(|| {
        AttestationFailure::new(
            AttestationError::TransparencyBundleMalformed,
            format!("Cloudflare {name} is not valid hex"),
        )
    })
}

/// Bundle `V` proof JSON parse (strict, duplicate keys rejected).
pub fn parse_cloudflare_proof(bytes: &[u8]) -> AttResult<CloudflareProof> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| AttestationFailure::new(
            AttestationError::TransparencyBundleMalformed,
            "invalid Cloudflare proof JSON: not utf-8",
        ))?;
    if json_has_duplicate_keys(text) {
        return malformed("Cloudflare proof JSON repeats a field");
    }
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        AttestationFailure::new(
            AttestationError::TransparencyBundleMalformed,
            format!("invalid Cloudflare proof JSON: {e}"),
        )
    })?;
    let obj = value.as_object().ok_or_else(|| {
        AttestationFailure::new(
            AttestationError::TransparencyBundleMalformed,
            "invalid Cloudflare proof JSON: expected an object",
        )
    })?;
    let suite = match proof_u32(obj, "version")? {
        Some(v) => Some(v),
        None => proof_u32(obj, "ciphersuite")?,
    };
    let Some(suite) = suite else {
        return malformed("Either version or ciphersuite must be provided");
    };
    if suite != CLOUDFLARE_CIPHERSUITE {
        return malformed(format!("unsupported Cloudflare ciphersuite {suite}"));
    }
    let namespace = proof_string(obj, "namespace")?.to_string();
    if namespace.is_empty() {
        return malformed("Cloudflare proof namespace is empty");
    }
    let timestamp = proof_safe_int(obj, "timestamp")?;
    if timestamp == 0 {
        return malformed("Cloudflare proof timestamp is zero");
    }
    let epoch = proof_safe_int(obj, "epoch")?;
    if epoch == 0 {
        return malformed("Cloudflare proof epoch is zero");
    }
    let digest = proof_hex("digest", proof_string(obj, "digest")?)?;
    if digest.len() != 32 {
        return malformed(format!(
            "Cloudflare digest is {} bytes, expected 32",
            digest.len()
        ));
    }
    let signature = proof_hex("signature", proof_string(obj, "signature")?)?;
    if signature.len() != 64 {
        return malformed(format!(
            "Cloudflare signature is {} bytes, expected 64",
            signature.len()
        ));
    }
    if let Some(key_id) = proof_u32(obj, "key_id")? {
        if key_id > 255 {
            return malformed("Cloudflare key_id must be a uint8");
        }
    }
    if let Some(serialized) = obj.get("serialized_message") {
        if !serialized.is_null() {
            let text = serialized.as_str().ok_or_else(|| {
                AttestationFailure::new(
                    AttestationError::TransparencyBundleMalformed,
                    "Cloudflare serialized_message must be a string",
                )
            })?;
            proof_hex("serialized_message", text)?;
        }
    }
    Ok(CloudflareProof {
        ciphersuite: suite,
        namespace,
        timestamp_unix_ms: timestamp,
        epoch,
        digest: digest.try_into().unwrap(),
        signature: signature.try_into().unwrap(),
    })
}

/// Plexi SignatureMessage encoding (bundle `H`).
pub fn cloudflare_signed_message(proof: &CloudflareProof) -> Vec<u8> {
    let mut epoch_inner = Vec::new();
    wire::put_varint_field(1, proof.epoch as u64, &mut epoch_inner);
    let mut out = Vec::new();
    wire::put_varint_field(1, proof.ciphersuite, &mut out);
    wire::put_str_field(2, &proof.namespace, &mut out);
    wire::put_varint_field(3, proof.timestamp_unix_ms as u64, &mut out);
    wire::put_bytes_field(4, &epoch_inner, &mut out);
    wire::put_bytes_field(5, &proof.digest, &mut out);
    out
}

const ED25519_L: [u8; 32] = [
    237, 211, 245, 92, 26, 99, 18, 88, 214, 156, 247, 162, 222, 249, 222, 20, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 16,
];

fn ed25519_s_below_l(signature: &[u8; 64]) -> bool {
    let s = &signature[32..];
    for i in (0..32).rev() {
        if s[i] != ED25519_L[i] {
            return s[i] < ED25519_L[i];
        }
    }
    false
}

/// Bundle `B`: namespace trust, digest binding, pinned-key Ed25519,
/// expiry. `keys_hex` overrides the tier keys (mock tests).
pub fn verify_cloudflare_proof(
    artifact: &[u8],
    proof_bytes: &[u8],
    trusted_namespaces: &[&str],
    keys_hex: &[&str],
    max_age_ms: i64,
    now_ms: i64,
) -> AttResult<VerifiedTransparency> {
    let proof = parse_cloudflare_proof(proof_bytes)?;
    if !trusted_namespaces.contains(&proof.namespace.as_str()) {
        return fail(
            AttestationError::PolicyViolation,
            format!(
                "Cloudflare namespace {} is not trusted for the image manifest",
                proof.namespace
            ),
        );
    }
    let digest: [u8; 32] = Sha256::digest(artifact).into();
    if digest != proof.digest {
        return fail(
            AttestationError::TransparencyDigestMismatch,
            "artifact digest does not match signed digest",
        );
    }
    if keys_hex.is_empty() {
        return fail(
            AttestationError::TransparencyTrustUnavailable,
            "no pinned Cloudflare keys",
        );
    }
    let message = cloudflare_signed_message(&proof);
    let keys: Vec<[u8; 32]> = keys_hex
        .iter()
        .filter_map(|h| decode_hex(h).and_then(|b| b.try_into().ok()))
        .collect();
    if !ed25519_s_below_l(&proof.signature) || !ed25519_signed(&proof.signature, &message, &keys) {
        return fail(
            AttestationError::TransparencySignatureInvalid,
            "Cloudflare Plexi signature does not verify with any pinned key",
        );
    }
    if now_ms < 0 {
        return fail(
            AttestationError::TransparencyTrustUnavailable,
            "verification time must be a non-negative safe-integer Unix millisecond value",
        );
    }
    if max_age_ms <= 0 {
        return fail(
            AttestationError::TransparencyTrustUnavailable,
            "Cloudflare maxAgeMs must be a positive safe integer",
        );
    }
    let expires = proof.timestamp_unix_ms.saturating_add(max_age_ms);
    if now_ms > expires {
        return fail(
            AttestationError::PolicyViolation,
            format!(
                "Cloudflare proof expired at {expires}, verification time is {now_ms}"
            ),
        );
    }
    Ok(VerifiedTransparency {
        namespace: proof.namespace,
        digest,
        epoch: proof.epoch,
        timestamp_unix_ms: proof.timestamp_unix_ms,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedArtifact {
    pub namespace_name: String,
    pub digest: Vec<u8>,
    pub min_epoch: u64,
}

fn revocation_malformed<T>(message: impl Into<String>) -> AttResult<T> {
    fail(AttestationError::RevocationEvidenceMalformed, message)
}

/// Parse `RevocationList` protobuf into (namespace, entries) pairs.
pub fn parse_revocation_list(bytes: &[u8]) -> AttResult<Vec<(String, Vec<RevokedArtifact>)>> {
    let fields = wire::decode_fields(bytes)
        .map_err(|_| AttestationFailure::new(
            AttestationError::RevocationEvidenceMalformed,
            "invalid revocation list protobuf",
        ))?;
    let mut out: Vec<(String, Vec<RevokedArtifact>)> = Vec::new();
    for field in &fields {
        if field.number != 1 {
            continue;
        }
        let Some(entry) = field.as_bytes() else {
            return revocation_malformed("invalid revocation list protobuf");
        };
        let entry_fields = wire::decode_fields(entry).map_err(|_| {
            AttestationFailure::new(
                AttestationError::RevocationEvidenceMalformed,
                "invalid revocation list protobuf",
            )
        })?;
        let key = last_bytes(&entry_fields, 1)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        if key.is_empty() || key.len() > 255 {
            return revocation_malformed("invalid revocation namespace");
        }
        let mut artifacts = Vec::new();
        if let Some(list_bytes) = last_bytes(&entry_fields, 2) {
            let list_fields = wire::decode_fields(&list_bytes).map_err(|_| {
                AttestationFailure::new(
                    AttestationError::RevocationEvidenceMalformed,
                    "invalid revocation list protobuf",
                )
            })?;
            for item in &list_fields {
                if item.number != 1 {
                    continue;
                }
                let Some(raw) = item.as_bytes() else {
                    return revocation_malformed("invalid revocation list protobuf");
                };
                let item_fields = wire::decode_fields(raw).map_err(|_| {
                    AttestationFailure::new(
                        AttestationError::RevocationEvidenceMalformed,
                        "invalid revocation list protobuf",
                    )
                })?;
                let namespace_name = last_bytes(&item_fields, 1)
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                let digest = last_bytes(&item_fields, 2).unwrap_or_default();
                if namespace_name != key || digest.len() != 32 {
                    return revocation_malformed(
                        "revoked artifact namespace or digest is invalid",
                    );
                }
                let min_epoch = item_fields
                    .iter()
                    .rev()
                    .find(|f| f.number == 5)
                    .and_then(|f| f.as_varint())
                    .unwrap_or(0);
                artifacts.push(RevokedArtifact {
                    namespace_name,
                    digest,
                    min_epoch,
                });
            }
        }
        out.push((key, artifacts));
    }
    Ok(out)
}

/// Bundle revocation `T`+`E`: evidence cap, cloudflare proof over the
/// serialized list, future-skew, list validation, revoked check
/// against the verified image transparency result.
pub fn verify_revocation_evidence(
    evidence: &[u8],
    image: &VerifiedTransparency,
    tier: TransparencyTier,
    keys_hex_override: Option<&[&str]>,
    now_ms: i64,
) -> AttResult<VerifiedTransparency> {
    if evidence.len() > REVOCATION_EVIDENCE_MAX_BYTES {
        return revocation_malformed("revocation evidence exceeds 32768 bytes");
    }
    let fields = wire::decode_fields(evidence).map_err(|_| {
        AttestationFailure::new(
            AttestationError::RevocationEvidenceMalformed,
            "invalid revocation evidence protobuf",
        )
    })?;
    let serialized_rl = last_bytes(&fields, 1).unwrap_or_default();
    let proof_case = last_bytes(&fields, 2).and_then(|tp| {
        let inner = wire::decode_fields(&tp).ok()?;
        if let Some(b) = last_bytes(&inner, 2) {
            Some(("cloudflare", b))
        } else {
            last_bytes(&inner, 1).map(|b| ("sigstore", b))
        }
    });
    let Some(("cloudflare", proof_bytes)) = proof_case else {
        return revocation_malformed("missing Cloudflare revocation proof");
    };
    let keys = keys_hex_override
        .map(|k| k.to_vec())
        .unwrap_or_else(|| tier.keys_hex());
    let verified = verify_cloudflare_proof(
        &serialized_rl,
        &proof_bytes,
        tier.revocation_namespaces(),
        &keys,
        REVOCATION_MAX_AGE_MS,
        now_ms,
    )?;
    if verified.timestamp_unix_ms - now_ms > REVOCATION_MAX_FUTURE_SKEW_MS {
        return fail(
            AttestationError::RevocationProofFromFuture,
            "revocation proof timestamp is too far in the future",
        );
    }
    let list = parse_revocation_list(&serialized_rl)?;
    for (namespace, artifacts) in &list {
        if namespace != &image.namespace {
            continue;
        }
        for artifact in artifacts {
            if artifact.digest == image.digest
                || (image.epoch as u64) < artifact.min_epoch
            {
                return fail(
                    AttestationError::ArtifactRevoked,
                    format!(
                        "namespace={}, epoch={}",
                        image.namespace, image.epoch
                    ),
                );
            }
        }
    }
    Ok(verified)
}

/// Real bundle external checks (cycle 4D): Cloudflare transparency
/// over the image manifest + revocation list, at a trust tier.
/// Replaces the fail-closed [`NoExternalChecks`] where the caller
/// accepts the recorded bundle trust roots.
pub struct BundleExternalChecks {
    pub tier: TransparencyTier,
    /// Mock key override for offline tests; None = pinned tier keys.
    pub keys_hex_override: Option<Vec<String>>,
    verified_image: std::cell::RefCell<Option<VerifiedTransparency>>,
}

impl BundleExternalChecks {
    pub fn new(tier: TransparencyTier) -> Self {
        BundleExternalChecks {
            tier,
            keys_hex_override: None,
            verified_image: std::cell::RefCell::new(None),
        }
    }
    fn keys(&self) -> Vec<String> {
        self.keys_hex_override
            .clone()
            .unwrap_or_else(|| self.tier.keys_hex().iter().map(|s| s.to_string()).collect())
    }
}

impl ExternalChecks for BundleExternalChecks {
    fn verify_transparency(&self, bundle: &AttestationBundle, now_ms: i64) -> AttResult<()> {
        let Some((case, proof)) = &bundle.transparency_proof else {
            return fail(
                AttestationError::TransparencyProofInvalid,
                "policy requires a transparency proof",
            );
        };
        if case == "sigstore" {
            return fail(
                AttestationError::TransparencyProofInvalid,
                "policy does not accept Sigstore transparency proofs",
            );
        }
        let keys = self.keys();
        let key_refs: Vec<&str> = keys.iter().map(|s| s.as_str()).collect();
        let verified = verify_cloudflare_proof(
            &bundle.image_manifest,
            proof,
            self.tier.image_namespaces(),
            &key_refs,
            CLOUDFLARE_IMAGE_MAX_AGE_MS,
            now_ms,
        )?;
        *self.verified_image.borrow_mut() = Some(verified);
        Ok(())
    }
    fn verify_revocation(&self, bundle: &AttestationBundle, now_ms: i64) -> AttResult<()> {
        let Some(evidence) = &bundle.revocation_evidence else {
            return fail(
                AttestationError::RevocationEvidenceMissing,
                "revocation evidence is required but missing",
            );
        };
        // Bundle order: revocation requires the authenticated image
        // result (`RevocationPolicyInvalid`, mapped to
        // RevocationProofInvalid in the 30-code table).
        let image = self.verified_image.borrow().clone().ok_or_else(|| {
            AttestationFailure::new(
                AttestationError::RevocationProofInvalid,
                "RevocationPolicyInvalid: revocation requires an authenticated image manifest",
            )
        })?;
        let keys = self.keys();
        let key_refs: Vec<&str> = keys.iter().map(|s| s.as_str()).collect();
        verify_revocation_evidence(evidence, &image, self.tier, Some(&key_refs), now_ms)?;
        Ok(())
    }
}


// ---- Chip policy / pinning ----------------------------------------------

/// `Meta.TigonNoise.ChipPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChipPolicy {
    pub claim_id: Option<String>,
    pub owner_nonce: Option<String>,
    pub authorization_chip_ids: Option<Vec<String>>,
    pub fallback_chip_ids: Option<Vec<String>>,
    pub requires_chip_binding: bool,
}

impl ChipPolicy {
    pub fn none() -> Self {
        ChipPolicy::default()
    }
    pub fn pin_to(chip_ids: Vec<String>) -> Self {
        ChipPolicy { fallback_chip_ids: Some(chip_ids), ..Default::default() }
    }
    pub fn authorized(
        claim_id: String,
        owner_nonce: String,
        chip_ids: Vec<String>,
        fallback: Option<Vec<String>>,
    ) -> Self {
        ChipPolicy {
            claim_id: Some(claim_id),
            owner_nonce: Some(owner_nonce),
            authorization_chip_ids: Some(chip_ids),
            fallback_chip_ids: fallback,
            requires_chip_binding: false,
        }
    }
    pub fn requiring_chip_binding(mut self) -> Self {
        self.requires_chip_binding = true;
        self
    }
}

/// Chip identity: uppercase, right-padded with '0' to 128 hex chars
/// (Turin 8-byte ids pad to the 64-byte form).
pub fn chip_identity(chip_id: &str) -> String {
    let upper = chip_id.to_ascii_uppercase();
    if upper.len() >= 128 {
        upper
    } else {
        format!("{upper:0<128}")
    }
}

/// Bundle `R5t`: resolve which chip set a binding authorizes.
pub fn resolve_binding_chips<'a>(
    binding: Option<&ChipBinding>,
    policy: &'a ChipPolicy,
) -> AttResult<Option<&'a [String]>> {
    match binding {
        None => Ok(policy.fallback_chip_ids.as_deref()),
        Some(b) => {
            let matches = policy.claim_id.as_deref() == Some(b.claim_id.as_str())
                && policy.owner_nonce.as_deref() == Some(b.owner_nonce.as_str())
                && !b.claim_id.is_empty()
                && !b.owner_nonce.is_empty();
            if !matches {
                return fail(
                    AttestationError::ChipRejected,
                    "Noise chip binding does not match an active claim",
                );
            }
            Ok(policy.authorization_chip_ids.as_deref())
        }
    }
}

/// Verdict after attestation + chip pinning + host-data binding.
pub fn verdict_for(
    attested_chip_id_hex: &str,
    binding: Option<&ChipBinding>,
    policy: &ChipPolicy,
    host_data_bound: bool,
) -> AttResult<Verdict> {
    if policy.requires_chip_binding && binding.is_none() {
        return Ok(Verdict::ChipBindingMissing);
    }
    let chips = resolve_binding_chips(binding, policy)?;
    let pinned = match chips {
        None => false,
        Some(set) => {
            let identity = chip_identity(attested_chip_id_hex);
            if set.iter().any(|c| chip_identity(c) == identity) {
                true
            } else {
                return Ok(Verdict::ChipPinRejected);
            }
        }
    };
    Ok(match (pinned, host_data_bound) {
        (true, true) => Verdict::AcceptedChipAndHostDataBound,
        (true, false) => Verdict::AcceptedChipPinned,
        (false, true) => Verdict::AcceptedHostDataBound,
        (false, false) => Verdict::Accepted,
    })
}

// ---- Chip allowlist (managed verifier port) -----------------------------

/// `Muse.Auth.CvmChipAllowlistReason`, exact order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipAllowlistReason {
    Malformed,
    NamespaceMismatch,
    SignatureInvalid,
    DigestMismatch,
    Expired,
    TooRecent,
    Future,
    NextProofMissing,
    NextProofNotConsecutive,
    NextProofAged,
    TooSmall,
}
impl ChipAllowlistReason {
    pub fn name(self) -> &'static str {
        use ChipAllowlistReason::*;
        match self {
            Malformed => "Malformed",
            NamespaceMismatch => "NamespaceMismatch",
            SignatureInvalid => "SignatureInvalid",
            DigestMismatch => "DigestMismatch",
            Expired => "Expired",
            TooRecent => "TooRecent",
            Future => "Future",
            NextProofMissing => "NextProofMissing",
            NextProofNotConsecutive => "NextProofNotConsecutive",
            NextProofAged => "NextProofAged",
            TooSmall => "TooSmall",
        }
    }
}

pub const ALLOWLIST_NAMESPACE: &str = "prod.muse.chip_allowlist";
pub const ALLOWLIST_MIN_AGE_MS: u64 = 86_400_000;
pub const ALLOWLIST_PROD_MAX_AGE_MS: u64 = 172_800_000;
pub const ALLOWLIST_INTERNAL_MAX_AGE_MS: u64 = 259_200_000;
pub const ALLOWLIST_PROD_MIN_CHIPS: usize = 8000;
pub const ALLOWLIST_MAX_BODY_BYTES: usize = 4_194_304;
/// Production transparency keys (managed verifier constants).
pub const ALLOWLIST_PROD_KEYS_HEX: [&str; 2] = [
    "2bbfbb39997fdb95feee40ef9f8827de0256732be06f64ed6408cc7e97c7f4d4",
    "0c7c1f082320fb44c7e042b439f3388dbdef34655fea73bab249aca54e8b31bb",
];
pub const ALLOWLIST_STAGING_KEYS_HEX: [&str; 2] = [
    "1b08e1456cee360c0ef7aa15f58f7e4b92754c6758255386dc3a0646f85dccb1",
    "d2de1763b91e40260abd0ab90d2ed30cb8e274f4668665ddc75ee0cb488d1ece",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipAllowlist {
    pub chip_ids: Vec<String>,
    pub version: String,
}

pub fn is_chip_id(value: &str) -> bool {
    (value.len() == 16 || value.len() == 128)
        && value.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Eligible chips: dedup by identity, minus exclusions.
pub fn eligible_chips<'a>(
    chip_ids: &'a [String],
    excluding: &[String],
) -> Vec<&'a String> {
    let mut seen: HashSet<String> = excluding.iter().map(|c| chip_identity(c)).collect();
    chip_ids.iter().filter(|c| seen.insert(chip_identity(c))).collect()
}

fn merkle_hash(prefix: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([prefix]);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Allowlist Merkle digest (leaf 0 / node 1 / header 2 prefixes).
pub fn allowlist_digest(chip_ids: &[String], header: Option<&str>) -> Vec<u8> {
    let mut level: Vec<[u8; 32]> = chip_ids
        .iter()
        .map(|c| merkle_hash(0, &[&decode_hex(c).unwrap_or_default()]))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(merkle_hash(1, &[&level[i], &level[i + 1]]));
            i += 2;
        }
        if level.len() % 2 != 0 {
            next.push(*level.last().unwrap());
        }
        level = next;
    }
    let root = level.first().map(|r| r.to_vec()).unwrap_or_default();
    match header {
        Some(h) => merkle_hash(2, &[&root, h.as_bytes()]).to_vec(),
        None => root,
    }
}

struct SignatureMessage {
    ciphersuite: u64,
    namespace: String,
    timestamp: u64,
    epoch: u64,
    digest: Vec<u8>,
}

fn decode_signature_message(data: &[u8]) -> Option<SignatureMessage> {
    let fields = wire::decode_fields(data).ok()?;
    let mut seen = HashSet::new();
    let (mut suite, mut ns, mut ts, mut epoch, mut digest) = (None, None, None, None, None);
    for f in &fields {
        if (1..=5).contains(&f.number) && !seen.insert(f.number) {
            return None;
        }
        match (f.number, &f.value) {
            (1, FieldValue::Varint(v)) => suite = Some(*v),
            (2, FieldValue::Bytes(b)) => ns = Some(String::from_utf8(b.clone()).ok()?),
            (3, FieldValue::Varint(v)) => ts = Some(*v),
            (4, FieldValue::Bytes(b)) => {
                let inner = wire::decode_fields(b).ok()?;
                let mut value = None;
                for g in &inner {
                    match (g.number, &g.value) {
                        (1, FieldValue::Varint(v)) if value.is_none() => value = Some(*v),
                        (1, _) => return None,
                        _ => {}
                    }
                }
                epoch = value;
            }
            (5, FieldValue::Bytes(b)) => digest = Some(b.clone()),
            (1..=5, _) => return None,
            _ => {}
        }
    }
    Some(SignatureMessage {
        ciphersuite: suite?,
        namespace: ns?,
        timestamp: ts?,
        epoch: epoch?,
        digest: digest?,
    })
}

fn decode_proof(
    signature_hex: &str,
    message_hex: &str,
) -> Option<(Vec<u8>, Vec<u8>, SignatureMessage)> {
    let signature = decode_hex(signature_hex)?;
    if signature.len() != 64 || signature_hex.len() > 128 {
        return None;
    }
    if message_hex.len() > 8192 {
        return None;
    }
    let message = decode_hex(message_hex)?;
    if message.len() > 4096 {
        return None;
    }
    let parsed = decode_signature_message(&message)?;
    if parsed.ciphersuite != 1
        || parsed.digest.len() != 32
        || parsed.timestamp == 0
        || parsed.timestamp > i64::MAX as u64
        || parsed.epoch == 0
        || parsed.epoch > i64::MAX as u64
    {
        return None;
    }
    Some((signature, message, parsed))
}

fn ed25519_signed(signature: &[u8], message: &[u8], keys: &[[u8; 32]]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(sig) = Signature::from_slice(signature) else { return false };
    keys.iter().any(|k| {
        VerifyingKey::from_bytes(k)
            .map(|vk| vk.verify(message, &sig).is_ok())
            .unwrap_or(false)
    })
}

fn validate_allowlist_time(
    timestamp: u64,
    now_ms: u64,
    max_age_ms: u64,
) -> Result<(), ChipAllowlistReason> {
    if timestamp > now_ms {
        return Err(ChipAllowlistReason::Future);
    }
    if now_ms - timestamp < ALLOWLIST_MIN_AGE_MS {
        return Err(ChipAllowlistReason::TooRecent);
    }
    if now_ms - timestamp > max_age_ms {
        return Err(ChipAllowlistReason::Expired);
    }
    Ok(())
}

fn parse_allowlist_body(
    body: &str,
) -> Result<(Vec<String>, Option<String>, Option<u64>), ChipAllowlistReason> {
    let mut lines: Vec<&str> = body.split('\n').collect();
    if lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    let mut header = None;
    let mut published_ms = None;
    if lines.first().map(|l| l.starts_with('#')).unwrap_or(false) {
        let text = lines.remove(0);
        let parts: Vec<&str> = text.split(' ').collect();
        let version = match parts[0] {
            "#chip-allowlist/v2" => 2,
            "#chip-allowlist/v3" => 3,
            _ => 0,
        };
        let shape_ok = (2..=3).contains(&parts.len())
            && version != 0
            && (version == 3) == (parts.len() == 3)
            && parts[1..]
                .iter()
                .all(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
        if !shape_ok {
            return Err(ChipAllowlistReason::Malformed);
        }
        let ts: u64 = parts[1].parse().map_err(|_| ChipAllowlistReason::Malformed)?;
        if ts > 9_223_372_036_854_775 {
            return Err(ChipAllowlistReason::Malformed);
        }
        if parts.len() == 3 {
            let count: usize =
                parts[2].parse().map_err(|_| ChipAllowlistReason::Malformed)?;
            if count != lines.len() {
                return Err(ChipAllowlistReason::Malformed);
            }
        }
        header = Some(text.to_string());
        published_ms = Some(ts * 1000);
    }
    let chip_ids: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    if chip_ids.is_empty()
        || !chip_ids.iter().all(|c| is_chip_id(c))
        || chip_ids.iter().collect::<HashSet<_>>().len() != chip_ids.len()
    {
        return Err(ChipAllowlistReason::Malformed);
    }
    Ok((chip_ids, header, published_ms))
}

pub struct AllowlistResponse<'a> {
    pub chip_allowlist: &'a str,
    pub version: &'a str,
    pub proof_signature: &'a str,
    pub proof_serialized_message: &'a str,
    pub next_proof_signature: Option<&'a str>,
    pub next_proof_serialized_message: Option<&'a str>,
}

/// Managed `CvmChipAllowlistVerifier.Verify`, exact check order.
pub fn verify_chip_allowlist(
    response: &AllowlistResponse<'_>,
    now_ms: u64,
    namespaces: &[&str],
    trusted_keys: &[[u8; 32]],
    minimum_chip_count: usize,
    maximum_age_ms: u64,
) -> Result<ChipAllowlist, ChipAllowlistReason> {
    use ChipAllowlistReason::*;
    if response.chip_allowlist.is_empty()
        || response.chip_allowlist.len() > ALLOWLIST_MAX_BODY_BYTES
        || response.version.is_empty()
    {
        return Err(Malformed);
    }
    let (signature, message, proof) =
        decode_proof(response.proof_signature, response.proof_serialized_message)
            .ok_or(Malformed)?;
    if !namespaces.contains(&proof.namespace.as_str()) {
        return Err(NamespaceMismatch);
    }
    if !ed25519_signed(&signature, &message, trusted_keys) {
        return Err(SignatureInvalid);
    }
    let (chip_ids, header, published_ms) = parse_allowlist_body(response.chip_allowlist)?;
    validate_allowlist_time(proof.timestamp, now_ms, maximum_age_ms)?;
    if let Some(published) = published_ms {
        validate_allowlist_time(published, now_ms, maximum_age_ms)?;
    }
    if allowlist_digest(&chip_ids, header.as_deref()) != proof.digest {
        return Err(DigestMismatch);
    }
    // Next proof: epoch+1, same namespace, signed, < 24h old.
    let next_sig = response.next_proof_signature.unwrap_or("");
    let next_msg = response.next_proof_serialized_message.unwrap_or("");
    if next_sig.is_empty() && next_msg.is_empty() {
        return Err(NextProofMissing);
    }
    let (nsig, nmessage, nproof) = decode_proof(next_sig, next_msg).ok_or(Malformed)?;
    if nproof.namespace != proof.namespace || nproof.epoch != proof.epoch + 1 {
        return Err(NextProofNotConsecutive);
    }
    if !ed25519_signed(&nsig, &nmessage, trusted_keys) {
        return Err(SignatureInvalid);
    }
    if nproof.timestamp > now_ms {
        return Err(Future);
    }
    if now_ms - nproof.timestamp >= ALLOWLIST_MIN_AGE_MS {
        return Err(NextProofAged);
    }
    if eligible_chips(&chip_ids, &[]).len() < minimum_chip_count {
        return Err(TooSmall);
    }
    Ok(ChipAllowlist { chip_ids, version: response.version.to_string() })
}

/// Uniform draw without replacement (bundle/native `Draw`); randomness
/// is injected as u32 words so replay cases are deterministic. The
/// original uses rejection sampling to avoid modulo bias.
pub fn draw_chips(
    chip_ids: &[String],
    count: usize,
    next_u32: &mut dyn FnMut() -> u32,
) -> Option<Vec<String>> {
    if count > chip_ids.len() {
        return None;
    }
    let mut pool = chip_ids.to_vec();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let bound = (pool.len() - i) as u32;
        let threshold = bound.wrapping_neg() % bound;
        let mut v = next_u32();
        while v < threshold {
            v = next_u32();
        }
        let j = i + (v % bound) as usize;
        pool.swap(i, j);
        out.push(pool[i].clone());
    }
    Some(out)
}
