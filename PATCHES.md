# Viper's btls fork: patch ledger of btls

This branch, `viper/btls-0.5.6` of the Viper project's wreq fork
repository, carries [btls](https://github.com/0x676e67/btls) 0.5.6, the
safe Rust API over the BoringSSL that btls-sys builds (Viper's
`viper/btls-sys-0.5.6` branch). It holds the published crate's exact sources
and a small set of generic patches on top. Viper builds it from one exact
commit of this branch, through a Cargo `[patch.crates-io]` entry.

This file is the canonical ledger of this branch's patches: the verified
base, one row and one section per patch, the rebase procedure and the rebase
and pin logs. Viper's own record of the fork is its ADR 0034, "The wreq
fork".

Base: 88430997d4d78be75bde09b11dfc7127e3943903
Branch: viper/btls-0.5.6

## Rules

The rules of the `viper/wreq-0.16.1` branch's `PATCHES.md` apply: one
long-lived branch, never force-pushed or deleted while a Viper revision pins
it; a `VIPER-PATCH(<id>)` marker on every changed hunk and in every changed
file but this one (`//` in Rust), naming a ledger row; small, generic
patches with tests and a proof in Viper's gate; nothing offered upstream
without the Viper owner's go-ahead; commits under the Viper owner's GitHub
noreply identity.

The unsafe code of a patch stays in this crate, beside btls's own FFI calls:
every `unsafe` block carries a `// SAFETY:` comment, lengths are checked
before the call, and a failed call returns `ErrorStack`. No public signature
of btls changes.

## Base

The base, this branch's root commit, holds the published crate's exact
tree: the files of crates.io's `btls-0.5.6.crate`, whose SHA-256,
`2c5e60b8c8d282c86360cab651ded04ab0335a7b5390c8d34145cbeab8cacf5f`, equals
the crates.io index `cksum` and Viper's former `Cargo.lock` checksum. Its
`.cargo_vcs_info.json` names btls commit
`4edbf5d716ba014384569ac5c631cea83827abfc` (tag v0.5.6), path `btls`. The
root commit's 108 files are the `.crate`'s 108 files, byte for byte; the
crate is one member of btls's workspace, so the branch has no upstream
history.

## Ledger

| Id | Reason | Register entry | Tests | Licence and upstream attribution | Upstream status |
| --- | --- | --- | --- | --- | --- |
| `rsa-oaep-params` | RSA-OAEP with a chosen hash, MGF1 hash and label (Web Cryptography's RSA-OAEP); btls 0.5.6 encrypts OAEP with SHA-1 and an empty label only | none | fork: `encrypt::tests` (they fail at the base, where the module does not exist and the crate's tests do not build); Viper: `viper-bindings-web::integration btls_fork::a_sha256_oaep_ciphertext_with_a_label_decrypts_through_the_pinned_btls` | Apache-2.0, btls's licence; the names and signatures of rust-openssl's `openssl::encrypt` (Apache-2.0) | not offered (needs the owner's go-ahead) |
| `hkdf` | HKDF (RFC 5869) for Web Cryptography's HKDF; btls 0.5.6 has none | none | fork: `hkdf::tests` (they fail at the base, as above); Viper: `viper-bindings-web::integration btls_fork::rfc5869_a1_derives_through_the_pinned_btls` | Apache-2.0, btls's licence; the shape of btls's own `prf::tls1_prf` | not offered (needs the owner's go-ahead) |

## rsa-oaep-params

`src/encrypt.rs` (with `src/encrypt/tests.rs`) adds the module
`btls::encrypt`: `Encrypter` and `Decrypter` over `EVP_PKEY_encrypt` and
`EVP_PKEY_decrypt`, with the names and signatures of rust-openssl's
`openssl::encrypt`: `new`, `set_rsa_padding`, `set_rsa_oaep_md`,
`set_rsa_mgf1_md`, `set_rsa_oaep_label`, `encrypt_len`, `encrypt`,
`decrypt_len` and `decrypt`. `src/lib.rs` gains its `pub mod` line.

- **The label.** BoringSSL's `EVP_PKEY_CTX_set0_rsa_oaep_label` takes
  ownership of its buffer on success and frees it with `OPENSSL_free`. So
  the wrapper copies the label into `OPENSSL_malloc` memory and frees the
  copy itself when the call fails; an empty label is passed as a null
  pointer of length zero, which owns nothing.
- **Lengths.** `encrypt` and `decrypt` ask BoringSSL for the output length
  first and return an error, before the call, when `to` is shorter.
- **The defaults** stay BoringSSL's: SHA-1 for OAEP and MGF1, and the empty
  label, so a ciphertext of `Rsa::public_encrypt` with `PKCS1_OAEP`
  decrypts with them, and the other way round.

Fork tests: round trips with SHA-1, -256, -384 and -512, each with no
label, the empty label and a non-empty one; a known-answer decrypt of
Wycheproof's `testvectors_v1/rsa_oaep_2048_sha256_mgf1sha256_test.json`,
tcId 9 (SHA-256, MGF1 SHA-256, a 20-byte label); a wrong label and a missing
one, which fail to decrypt; the old SHA-1 path's ciphertexts both ways; a
short output buffer; OAEP settings without OAEP padding; a message longer
than OAEP allows.

## hkdf

`src/hkdf.rs` (with `src/hkdf/tests.rs`) adds
`btls::hkdf::hkdf(digest, out, secret, salt, info)` over BoringSSL's `HKDF`
(extract, then expand), in the style of `btls::prf::tls1_prf`, but not
behind a feature. An output longer than 255 times the digest's length is an
error before the call, and `out` is left unchanged. `src/lib.rs` gains its
`pub mod` line.

Fork tests: RFC 5869 test cases A.1 to A.3 (SHA-256) and A.4 (SHA-1); an
output of exactly 255 hash lengths, and one byte more, an error, for SHA-1,
-256 and -512; an empty output.

## Checks

On Rust 1.99.0 (2026-12-10): the fork tests of both patches pass (14 tests),
and their doctests; `cargo fmt --check` passes on the patches' files; `cargo
clippy --all-targets -- -D warnings -A unused_imports` is clean. Without
that allowance it fails at the base and the head alike, on one published
unused import in `src/hash.rs`'s tests, which the patches leave alone.
`cargo test` runs 185 of the crate's unit tests green; the published tests
that verify a certificate chain against the crate's `test/` certificates
fail, at the base as at the head, since those certificates expired on
2026-08-12 (`ssl::test::cert_verify`, `ssl::test::custom_verify`, the
`connector_*` tests and `x509::tests::*test_verify_cert`).

## Rebase procedure

1. A new btls release gets a new branch, `viper/btls-<version>`, whose root
   commit holds the published crate's tree; the base verification above is
   repeated.
2. Each patch is applied again as its own commit, its markers kept, and
   dropped if the new release has an equivalent (an `encrypt` module with
   these names, or an HKDF function).
3. The crate's tests and Clippy pass, and Viper's proofs pass at the new
   pin.
4. A Viper task moves the pin; Viper's gate step `wreq-fork` checks it.

## Rebase log

| Date | From | To | Conflicts | Effort |
| --- | --- | --- | --- | --- |
| none yet | | | | |

## Pin log

| Viper task | Commit | Change |
| --- | --- | --- |
| BTLS-FORK-OAEP-HKDF-1 | the last commit of this range | the branch and the patches `rsa-oaep-params` and `hkdf` |
