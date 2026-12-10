// VIPER-PATCH(rsa-oaep-params): this module is the patch: public key
// encryption through EVP_PKEY_CTX, so RSA-OAEP may take its hash, its MGF1
// hash and its label (the names and signatures of rust-openssl's
// `openssl::encrypt`).
//! Message encryption.
//!
//! The [`Encrypter`] encrypts data with a public key, and the [`Decrypter`]
//! decrypts it with the matching private key. With RSA keys, OAEP padding
//! takes its hash, its MGF1 hash and its label (RFC 8017, section 7.1).
//!
//! # Examples
//!
//! Encrypt and decrypt with RSA-OAEP, SHA-256 and a label:
//!
//! ```rust
//! use btls::encrypt::{Decrypter, Encrypter};
//! use btls::hash::MessageDigest;
//! use btls::pkey::PKey;
//! use btls::rsa::{Padding, Rsa};
//!
//! let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
//! let data = b"hello, world!";
//!
//! let mut encrypter = Encrypter::new(&key).unwrap();
//! encrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
//! encrypter.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
//! encrypter.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
//! encrypter.set_rsa_oaep_label(b"label").unwrap();
//! let mut encrypted = vec![0; encrypter.encrypt_len(data).unwrap()];
//! let len = encrypter.encrypt(data, &mut encrypted).unwrap();
//! encrypted.truncate(len);
//!
//! let mut decrypter = Decrypter::new(&key).unwrap();
//! decrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
//! decrypter.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
//! decrypter.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
//! decrypter.set_rsa_oaep_label(b"label").unwrap();
//! let mut decrypted = vec![0; decrypter.decrypt_len(&encrypted).unwrap()];
//! let len = decrypter.decrypt(&encrypted, &mut decrypted).unwrap();
//! assert_eq!(&decrypted[..len], data);
//! ```

use std::marker::PhantomData;
use std::ptr;

use foreign_types::ForeignTypeRef;
use libc::c_int;
use openssl_macros::corresponds;

use crate::error::ErrorStack;
use crate::ffi;
use crate::hash::MessageDigest;
use crate::pkey::{HasPrivate, HasPublic, PKeyRef};
use crate::rsa::Padding;
use crate::{cvt, cvt_p};

type InitFn = unsafe extern "C" fn(*mut ffi::EVP_PKEY_CTX) -> c_int;
type CryptFn =
    unsafe extern "C" fn(*mut ffi::EVP_PKEY_CTX, *mut u8, *mut usize, *const u8, usize) -> c_int;

/// An `EVP_PKEY_CTX` set up for one operation, borrowing its key.
struct PkeyCtx<'a> {
    pctx: *mut ffi::EVP_PKEY_CTX,
    _p: PhantomData<&'a ()>,
}

// SAFETY: only this value frees the context (which holds its own reference
// to the key). Its initialization admits RSA keys alone, the only kind with
// encrypt and decrypt methods; BoringSSL's `pkey_rsa_encrypt` and
// `pkey_rsa_decrypt` (crypto/evp/p_rsa.cc) only read the context, with
// local scratch buffers, and an RSA key is safe to use from several threads
// at once; the setters take `&mut self` (as for `Signer` and `Deriver`).
unsafe impl Sync for PkeyCtx<'_> {}
// SAFETY: as above; nothing ties the context to the thread that made it.
unsafe impl Send for PkeyCtx<'_> {}

impl Drop for PkeyCtx<'_> {
    fn drop(&mut self) {
        // SAFETY: `pctx` came from `EVP_PKEY_CTX_new` and is freed only here.
        unsafe { ffi::EVP_PKEY_CTX_free(self.pctx) }
    }
}

impl<'a> PkeyCtx<'a> {
    fn new<T>(pkey: &'a PKeyRef<T>, init: InitFn) -> Result<Self, ErrorStack> {
        // SAFETY: `pkey` is a live key, of which the context takes its own
        // reference (the lifetime `'a` keeps the API of rust-openssl's
        // `Encrypter`); the context is freed if its initialization fails,
        // and owned by the value returned otherwise.
        unsafe {
            ffi::init();
            let pctx = cvt_p(ffi::EVP_PKEY_CTX_new(pkey.as_ptr(), ptr::null_mut()))?;
            if init(pctx) != 1 {
                ffi::EVP_PKEY_CTX_free(pctx);
                return Err(ErrorStack::get());
            }
            Ok(PkeyCtx {
                pctx,
                _p: PhantomData,
            })
        }
    }

    fn set_rsa_padding(&mut self, padding: Padding) -> Result<(), ErrorStack> {
        // SAFETY: `pctx` is a live context.
        unsafe {
            cvt(ffi::EVP_PKEY_CTX_set_rsa_padding(
                self.pctx,
                padding.as_raw(),
            ))
        }
    }

    fn set_rsa_mgf1_md(&mut self, md: MessageDigest) -> Result<(), ErrorStack> {
        // SAFETY: `pctx` is a live context and `md` a static `EVP_MD`.
        unsafe { cvt(ffi::EVP_PKEY_CTX_set_rsa_mgf1_md(self.pctx, md.as_ptr())) }
    }

    fn set_rsa_oaep_md(&mut self, md: MessageDigest) -> Result<(), ErrorStack> {
        // SAFETY: `pctx` is a live context and `md` a static `EVP_MD`.
        unsafe { cvt(ffi::EVP_PKEY_CTX_set_rsa_oaep_md(self.pctx, md.as_ptr())) }
    }

    fn set_rsa_oaep_label(&mut self, label: &[u8]) -> Result<(), ErrorStack> {
        if label.is_empty() {
            // SAFETY: `pctx` is a live context; a null label of length zero
            // owns nothing, and sets the empty label.
            return unsafe {
                cvt(ffi::EVP_PKEY_CTX_set0_rsa_oaep_label(
                    self.pctx,
                    ptr::null_mut(),
                    0,
                ))
            };
        }
        // SAFETY: `EVP_PKEY_CTX_set0_rsa_oaep_label` takes ownership of its
        // buffer on success and frees it with `OPENSSL_free`, so the label is
        // copied into `OPENSSL_malloc` memory of exactly `label.len()` bytes;
        // on failure the context took nothing, and the copy is freed here.
        unsafe {
            let copy = cvt_p(ffi::OPENSSL_malloc(label.len()))?.cast::<u8>();
            ptr::copy_nonoverlapping(label.as_ptr(), copy, label.len());
            let result = cvt(ffi::EVP_PKEY_CTX_set0_rsa_oaep_label(
                self.pctx,
                copy,
                label.len(),
            ));
            if result.is_err() {
                ffi::OPENSSL_free(copy.cast());
            }
            result
        }
    }

    /// The output length `op` needs for `from`.
    fn out_len(&self, op: CryptFn, from: &[u8]) -> Result<usize, ErrorStack> {
        let mut len = 0;
        // SAFETY: `pctx` is a live context; with a null output, `op` only
        // writes the length it needs to `len`, and reads `from` within its
        // length.
        unsafe {
            cvt(op(
                self.pctx,
                ptr::null_mut(),
                &mut len,
                from.as_ptr(),
                from.len(),
            ))?;
        }
        Ok(len)
    }

    /// Runs `op` from `from` into `to`, after checking that `to` holds the
    /// length `op` asks for; returns the number of bytes written.
    fn run(&self, op: CryptFn, from: &[u8], to: &mut [u8]) -> Result<usize, ErrorStack> {
        if to.len() < self.out_len(op, from)? {
            return Err(ErrorStack::internal_error_str("output buffer too small"));
        }
        let mut written = to.len();
        // SAFETY: `pctx` is a live context; `op` reads `from` within its
        // length, and writes to `to` at most `written` bytes (encrypt) or the
        // key's length (decrypt), and `to.len()` is at least the length
        // `out_len` gave, the key's, as BoringSSL checks again itself.
        unsafe {
            cvt(op(
                self.pctx,
                to.as_mut_ptr(),
                &mut written,
                from.as_ptr(),
                from.len(),
            ))?;
        }
        Ok(written)
    }
}

/// A type which encrypts data with a public key.
pub struct Encrypter<'a>(PkeyCtx<'a>);

impl<'a> Encrypter<'a> {
    /// Creates a new `Encrypter` for `pkey`.
    #[corresponds(EVP_PKEY_encrypt_init)]
    pub fn new<T>(pkey: &'a PKeyRef<T>) -> Result<Encrypter<'a>, ErrorStack>
    where
        T: HasPublic,
    {
        PkeyCtx::new(pkey, ffi::EVP_PKEY_encrypt_init).map(Encrypter)
    }

    /// Sets the RSA padding mode.
    ///
    /// This is only useful for RSA keys.
    #[corresponds(EVP_PKEY_CTX_set_rsa_padding)]
    pub fn set_rsa_padding(&mut self, padding: Padding) -> Result<(), ErrorStack> {
        self.0.set_rsa_padding(padding)
    }

    /// Sets the RSA MGF1 algorithm.
    ///
    /// This is only useful for RSA keys with OAEP padding.
    #[corresponds(EVP_PKEY_CTX_set_rsa_mgf1_md)]
    pub fn set_rsa_mgf1_md(&mut self, md: MessageDigest) -> Result<(), ErrorStack> {
        self.0.set_rsa_mgf1_md(md)
    }

    /// Sets the RSA OAEP algorithm (SHA-1 when unset).
    ///
    /// This is only useful for RSA keys with OAEP padding.
    #[corresponds(EVP_PKEY_CTX_set_rsa_oaep_md)]
    pub fn set_rsa_oaep_md(&mut self, md: MessageDigest) -> Result<(), ErrorStack> {
        self.0.set_rsa_oaep_md(md)
    }

    /// Sets the RSA OAEP label (empty when unset).
    ///
    /// This is only useful for RSA keys with OAEP padding.
    #[corresponds(EVP_PKEY_CTX_set0_rsa_oaep_label)]
    pub fn set_rsa_oaep_label(&mut self, label: &[u8]) -> Result<(), ErrorStack> {
        self.0.set_rsa_oaep_label(label)
    }

    /// Encrypts `from` into `to`, returning the number of bytes written.
    ///
    /// `to` must hold at least [`Encrypter::encrypt_len`] bytes, or this
    /// returns an error.
    #[corresponds(EVP_PKEY_encrypt)]
    pub fn encrypt(&self, from: &[u8], to: &mut [u8]) -> Result<usize, ErrorStack> {
        self.0.run(ffi::EVP_PKEY_encrypt, from, to)
    }

    /// Returns the length of the buffer [`Encrypter::encrypt`] needs for
    /// `from`.
    #[corresponds(EVP_PKEY_encrypt)]
    pub fn encrypt_len(&self, from: &[u8]) -> Result<usize, ErrorStack> {
        self.0.out_len(ffi::EVP_PKEY_encrypt, from)
    }
}

/// A type which decrypts data with a private key.
pub struct Decrypter<'a>(PkeyCtx<'a>);

impl<'a> Decrypter<'a> {
    /// Creates a new `Decrypter` for `pkey`.
    #[corresponds(EVP_PKEY_decrypt_init)]
    pub fn new<T>(pkey: &'a PKeyRef<T>) -> Result<Decrypter<'a>, ErrorStack>
    where
        T: HasPrivate,
    {
        PkeyCtx::new(pkey, ffi::EVP_PKEY_decrypt_init).map(Decrypter)
    }

    /// Sets the RSA padding mode.
    ///
    /// This is only useful for RSA keys.
    #[corresponds(EVP_PKEY_CTX_set_rsa_padding)]
    pub fn set_rsa_padding(&mut self, padding: Padding) -> Result<(), ErrorStack> {
        self.0.set_rsa_padding(padding)
    }

    /// Sets the RSA MGF1 algorithm.
    ///
    /// This is only useful for RSA keys with OAEP padding.
    #[corresponds(EVP_PKEY_CTX_set_rsa_mgf1_md)]
    pub fn set_rsa_mgf1_md(&mut self, md: MessageDigest) -> Result<(), ErrorStack> {
        self.0.set_rsa_mgf1_md(md)
    }

    /// Sets the RSA OAEP algorithm (SHA-1 when unset).
    ///
    /// This is only useful for RSA keys with OAEP padding.
    #[corresponds(EVP_PKEY_CTX_set_rsa_oaep_md)]
    pub fn set_rsa_oaep_md(&mut self, md: MessageDigest) -> Result<(), ErrorStack> {
        self.0.set_rsa_oaep_md(md)
    }

    /// Sets the RSA OAEP label (empty when unset).
    ///
    /// This is only useful for RSA keys with OAEP padding.
    #[corresponds(EVP_PKEY_CTX_set0_rsa_oaep_label)]
    pub fn set_rsa_oaep_label(&mut self, label: &[u8]) -> Result<(), ErrorStack> {
        self.0.set_rsa_oaep_label(label)
    }

    /// Decrypts `from` into `to`, returning the number of bytes written.
    ///
    /// `to` must hold at least [`Decrypter::decrypt_len`] bytes, or this
    /// returns an error.
    #[corresponds(EVP_PKEY_decrypt)]
    pub fn decrypt(&self, from: &[u8], to: &mut [u8]) -> Result<usize, ErrorStack> {
        self.0.run(ffi::EVP_PKEY_decrypt, from, to)
    }

    /// Returns the length of the buffer [`Decrypter::decrypt`] needs for
    /// `from`.
    #[corresponds(EVP_PKEY_decrypt)]
    pub fn decrypt_len(&self, from: &[u8]) -> Result<usize, ErrorStack> {
        self.0.out_len(ffi::EVP_PKEY_decrypt, from)
    }
}

#[cfg(test)]
mod tests;
