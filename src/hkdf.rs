// VIPER-PATCH(hkdf): this module is the patch: HKDF (RFC 5869) over
// BoringSSL's `HKDF`, in the style of `prf::tls1_prf`.
//! HMAC-based key derivation (HKDF, RFC 5869).
//!
//! # Example
//!
//! ```
//! use btls::hash::MessageDigest;
//!
//! let mut out = [0u8; 42];
//! btls::hkdf::hkdf(
//!     MessageDigest::sha256(),
//!     &mut out,
//!     b"secret",
//!     b"salt",
//!     b"info",
//! )
//! .unwrap();
//! ```

use openssl_macros::corresponds;

use crate::cvt;
use crate::error::ErrorStack;
use crate::ffi;
use crate::hash::MessageDigest;

/// The most output blocks HKDF-Expand produces (RFC 5869, section 2.3).
const MAX_BLOCKS: usize = 255;

/// Fills `out` with HKDF (extract, then expand) of `secret` with `salt` and
/// `info`, using `digest`.
///
/// An empty `salt` is HKDF's default salt. `out` may be at most 255 times
/// the digest's output length; a longer one is an error, and `out` is left
/// unchanged. After any other error, `out` may be partly written.
#[corresponds(HKDF)]
pub fn hkdf(
    digest: MessageDigest,
    out: &mut [u8],
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<(), ErrorStack> {
    if out.len() > MAX_BLOCKS * digest.size() {
        return Err(ErrorStack::internal_error_str("HKDF output too long"));
    }
    // SAFETY: `digest` is a static `EVP_MD`; `HKDF` writes exactly
    // `out.len()` bytes to `out` and reads each input within its length.
    unsafe {
        ffi::init();

        cvt(ffi::HKDF(
            out.as_mut_ptr(),
            out.len(),
            digest.as_ptr(),
            secret.as_ptr(),
            secret.len(),
            salt.as_ptr(),
            salt.len(),
            info.as_ptr(),
            info.len(),
        ))
    }
}

#[cfg(test)]
mod tests;
