//! Platform seams behind traits (cycle 16, blockers 2+4): secret
//! sealing (DPAPI) and OS randomness (CNG).
//!
//! The original stores auth secrets with WinRT
//! `DataProtectionProvider("LOCAL=user")` — no entropy, no app
//! binding, any process of the same user can decrypt (inventory §9).
//! That is a floor, not a model: [`DpapiSealer`] matches the same
//! CurrentUser scope via classic `CryptProtectData` (the WinRT
//! descriptor and classic DPAPI protect to the same user key), and
//! strengthening (entropy / app binding) stays an owner decision
//! before any real secret is sealed. Off Windows the platform
//! sealer refuses outright — there is no plaintext fallback, ever.
//!
//! Randomness: msg1 nonce and request_id come from the OS CSPRNG
//! behind [`RandomSource`] — `BCryptGenRandom` (CNG, system-preferred
//! RNG) on Windows, `/dev/urandom` on unix. The old time+pid
//! xorshift fallback is deleted: failure is an error, not a weaker
//! nonce.
//!
//! Windows implementations compile under `cfg(windows)`; from the
//! VM this file is type-checked standalone for
//! `x86_64-pc-windows-gnu` (`rustc --target ... --emit=metadata`,
//! no external deps here; a full workspace Windows build needs
//! mingw/MSVC for ring's C code and happens on the owner's PC).
//! They have NOT run on Windows yet — that stays UNVERIFIED until
//! the owner's PC dry-run.

use std::fmt;

// ---- Secret sealing -------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// No sealer on this platform/build; refusing beats plaintext.
    Unavailable(&'static str),
    /// OS call failed; carries the OS status code only, never data.
    Os { op: &'static str, code: i64 },
    /// Sealed blob is not in this sealer's format.
    Malformed(&'static str),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Unavailable(why) => write!(f, "secret sealing unavailable: {why}"),
            SealError::Os { op, code } => write!(f, "secret sealing {op} failed (os code {code})"),
            SealError::Malformed(why) => write!(f, "sealed blob malformed: {why}"),
        }
    }
}
impl std::error::Error for SealError {}

/// Seal/unseal one secret value (the imported session cookie).
/// Implementations must never log or retain the plaintext.
pub trait SecretSealer {
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, SealError>;
    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError>;
    /// Human name of the protection scope, for plan/report lines.
    fn descriptor(&self) -> &'static str;
}

/// Fail-closed sealer for platforms without DPAPI (the VM, tests of
/// the refusal path). Sealing a real secret here is impossible by
/// construction.
pub struct UnavailableSealer {
    pub reason: &'static str,
}

impl SecretSealer for UnavailableSealer {
    fn seal(&self, _plain: &[u8]) -> Result<Vec<u8>, SealError> {
        Err(SealError::Unavailable(self.reason))
    }
    fn unseal(&self, _sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        Err(SealError::Unavailable(self.reason))
    }
    fn descriptor(&self) -> &'static str {
        "unavailable (fail-closed, no plaintext fallback)"
    }
}

/// Test double ONLY: prefix-tagged plaintext so state-machine tests
/// can exercise seal/unseal/wipe without DPAPI. The descriptor says
/// what it is; it must never seal a real secret.
pub struct MemorySealer;

const MEMORY_SEAL_PREFIX: &[u8] = b"memory-sealer-test-double-v1:";

impl SecretSealer for MemorySealer {
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, SealError> {
        let mut out = MEMORY_SEAL_PREFIX.to_vec();
        out.extend_from_slice(plain);
        Ok(out)
    }
    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        sealed
            .strip_prefix(MEMORY_SEAL_PREFIX)
            .map(|rest| rest.to_vec())
            .ok_or(SealError::Malformed("not a memory-sealer blob"))
    }
    fn descriptor(&self) -> &'static str {
        "memory test double (NOT DPAPI, never for real secrets)"
    }
}

/// The platform sealer: DPAPI on Windows, refusal elsewhere.
pub fn platform_sealer() -> Box<dyn SecretSealer> {
    #[cfg(windows)]
    {
        Box::new(DpapiSealer::default())
    }
    #[cfg(not(windows))]
    {
        Box::new(UnavailableSealer {
            reason: "DPAPI exists only on Windows; import/seal happens on the owner's PC",
        })
    }
}

// ---- OS randomness --------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RandomError {
    Unavailable(&'static str),
    Os { op: &'static str, code: i64 },
    Io(String),
}

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RandomError::Unavailable(why) => write!(f, "os randomness unavailable: {why}"),
            RandomError::Os { op, code } => write!(f, "os randomness {op} failed (os code {code})"),
            RandomError::Io(m) => write!(f, "os randomness io: {m}"),
        }
    }
}
impl std::error::Error for RandomError {}

/// OS CSPRNG seam. No deterministic or time-seeded implementation
/// exists in production code; tests inject their own.
pub trait RandomSource {
    fn fill(&self, out: &mut [u8]) -> Result<(), RandomError>;
    fn name(&self) -> &'static str;
}

/// `/dev/urandom` (unix; the VM and CI). Short reads are looped,
/// EOF is an error — never a partial nonce.
#[cfg(unix)]
pub struct DevUrandom;

#[cfg(unix)]
impl RandomSource for DevUrandom {
    fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom")
            .map_err(|e| RandomError::Io(format!("open /dev/urandom: {e}")))?;
        file.read_exact(out)
            .map_err(|e| RandomError::Io(format!("read /dev/urandom: {e}")))
    }
    fn name(&self) -> &'static str {
        "/dev/urandom"
    }
}

/// The platform CSPRNG: CNG on Windows, `/dev/urandom` on unix,
/// refusal elsewhere.
pub fn platform_random() -> Box<dyn RandomSource> {
    #[cfg(windows)]
    {
        Box::new(CngRandom)
    }
    #[cfg(unix)]
    {
        Box::new(DevUrandom)
    }
    #[cfg(not(any(windows, unix)))]
    {
        struct NoRandom;
        impl RandomSource for NoRandom {
            fn fill(&self, _out: &mut [u8]) -> Result<(), RandomError> {
                Err(RandomError::Unavailable("no CSPRNG binding for this platform"))
            }
            fn name(&self) -> &'static str {
                "unavailable"
            }
        }
        Box::new(NoRandom)
    }
}

/// Fresh 32-byte msg1 nonce from the given source. Failure
/// propagates; there is no weaker fallback.
pub fn nonce_from(source: &dyn RandomSource) -> Result<[u8; 32], RandomError> {
    let mut out = [0u8; 32];
    source.fill(&mut out)?;
    Ok(out)
}

/// UUID-v4-shaped request_id from the given source (version/variant
/// bits forced, as the bundle's `crypto.randomUUID` shape).
pub fn request_id_from(source: &dyn RandomSource) -> Result<String, RandomError> {
    let b = nonce_from(source)?;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-8{:01x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6] & 0x0f, b[7], b[8] & 0x0f, b[9], b[10], b[11],
        b[12], b[13], b[14], b[15]
    ))
}

// ---- Windows: DPAPI + CNG -------------------------------------------------

/// DPAPI CurrentUser sealer (`CryptProtectData`, UI forbidden, no
/// entropy — the original's `LOCAL=user` floor; see module docs).
#[cfg(windows)]
#[derive(Default)]
pub struct DpapiSealer {
    /// Optional entropy; empty matches the original floor.
    /// Non-empty is an owner-decision strengthening, not a default.
    pub entropy: Vec<u8>,
}

/// CNG randomness (`BCryptGenRandom`, system-preferred RNG).
#[cfg(windows)]
pub struct CngRandom;

#[cfg(windows)]
mod win {
    use super::{RandomError, SealError};
    use std::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x2;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    fn blob(bytes: &[u8]) -> DataBlob {
        DataBlob { cb_data: bytes.len() as u32, pb_data: bytes.as_ptr() as *mut u8 }
    }

    fn take_blob(out: &DataBlob) -> Vec<u8> {
        // SAFETY: out was filled by CryptProtect/UnprotectData;
        // pb_data points to cb_data bytes owned by LocalAlloc.
        let bytes =
            unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize) }.to_vec();
        unsafe { LocalFree(out.pb_data as *mut c_void) };
        bytes
    }

    pub fn protect(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, SealError> {
        let input = blob(plain);
        let entropy_blob = blob(entropy);
        let entropy_ptr = if entropy.is_empty() {
            std::ptr::null()
        } else {
            &entropy_blob as *const DataBlob
        };
        let mut out = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };
        // SAFETY: all pointers valid for the call; description and
        // prompt are null, UI is forbidden by flag.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                entropy_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(SealError::Os {
                op: "CryptProtectData",
                code: unsafe { GetLastError() } as i64,
            });
        }
        Ok(take_blob(&out))
    }

    pub fn unprotect(sealed: &[u8], entropy: &[u8]) -> Result<Vec<u8>, SealError> {
        let input = blob(sealed);
        let entropy_blob = blob(entropy);
        let entropy_ptr = if entropy.is_empty() {
            std::ptr::null()
        } else {
            &entropy_blob as *const DataBlob
        };
        let mut out = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };
        // SAFETY: as protect; description out-param is null (we do
        // not store one), UI forbidden.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                entropy_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(SealError::Os {
                op: "CryptUnprotectData",
                code: unsafe { GetLastError() } as i64,
            });
        }
        Ok(take_blob(&out))
    }

    pub fn gen_random(out: &mut [u8]) -> Result<(), RandomError> {
        // SAFETY: null algorithm handle + system-preferred flag is
        // the documented CNG CSPRNG entry point; buffer is ours.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                out.as_mut_ptr(),
                out.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(RandomError::Os { op: "BCryptGenRandom", code: status as i64 });
        }
        Ok(())
    }
}

#[cfg(windows)]
impl SecretSealer for DpapiSealer {
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, SealError> {
        win::protect(plain, &self.entropy)
    }
    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        win::unprotect(sealed, &self.entropy)
    }
    fn descriptor(&self) -> &'static str {
        "DPAPI CurrentUser (LOCAL=user floor, no entropy)"
    }
}

#[cfg(windows)]
impl RandomSource for CngRandom {
    fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
        win::gen_random(out)
    }
    fn name(&self) -> &'static str {
        "BCryptGenRandom (CNG)"
    }
}
