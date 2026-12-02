# Viper's btls-sys fork: patch ledger of btls-sys

This branch, `viper/btls-sys-0.5.6` of the Viper project's wreq fork
repository, carries [btls-sys](https://github.com/0x676e67/btls) 0.5.6, the
crate that builds the BoringSSL every TLS connection of Viper uses (wreq's,
through btls, and QUIC's, through viper-net-quic: one BoringSSL in the
binary). It holds the published crate's exact sources and a small set of
generic patches on top. Viper builds it from one exact commit of this branch,
through a Cargo `[patch.crates-io]` entry.

This file is the canonical ledger of this branch's patches: the verified
base, one row and one section per patch, the rebase procedure and the rebase
and pin logs. Viper's own record of the fork is its ADR 0034, "The wreq
fork".

Base: 83dc3f6538df41d2a1d4059e686d526126aff3bf
Branch: viper/btls-sys-0.5.6

## Rules

The rules of the `viper/wreq-0.16.1` branch's `PATCHES.md` apply: one
long-lived branch, never force-pushed or deleted while a Viper revision pins
it; a `VIPER-PATCH(<id>)` marker on every changed hunk and in every changed
file but this one (`//` in Rust, the first line of a patch file), naming a
ledger row; small, generic patches with tests and a proof in Viper's gate;
nothing offered upstream without the Viper owner's go-ahead; commits under
the Viper owner's GitHub noreply identity.

A patch to the vendored BoringSSL is a patch file under `patches/`, applied
by `build/main.rs` after btls's own patches, so `deps/boringssl` stays the
published source.

## Base

The base, this branch's root commit, holds the published crate's exact tree: the files of
crates.io's `btls-sys-0.5.6.crate`, whose SHA-256,
`9b1b8638a2e1c38a5ae4efa90ae57e643baec35a30d03fc5b399b893adc4954b`, equals
the crates.io index `cksum` and Viper's former `Cargo.lock` checksum. Its
`.cargo_vcs_info.json` names btls commit
`4edbf5d716ba014384569ac5c631cea83827abfc` (tag v0.5.6), path `btls-sys`.
The vendored BoringSSL under `deps/boringssl` is upstream
`91a66a59b6c1435120ff83e245d7719411294386` (API version 37); the crate
carries it as files, so the branch has no submodule.

## Ledger

| Id | Reason | Register entry | Tests | Licence and upstream attribution | Upstream status |
| --- | --- | --- | --- | --- | --- |
| `mldsa-grease-sigalgs` | a client may offer ML-DSA-44, -65 and -87 (0x0904-0x0906, TLS 1.3) and verify a server's ML-DSA CertificateVerify and ML-DSA certificate chain; and may put one GREASE value (RFC 8701) first in its `signature_algorithms` through its own switch, `SSL_CTX_set_grease_sigalgs_enabled`, off by default and apart from `SSL_CTX_set_grease_enabled` | none | Viper: `viper-net::transport_sigalgs an_ml_dsa_origin_completes_a_verified_handshake`, `viper-net::transport_sigalgs grease_comes_first_then_the_sigalgs_list_in_its_order`, `viper-net::transport_sigalgs basics_signature_algorithms_are_byte_for_byte_todays`, `viper-net::h3::tests::hello basics_quic_signature_algorithms_are_byte_for_byte_todays` | Apache-2.0: upstream BoringSSL commits `cb784dc9e613`, `4a3cda40b965` and `29e593e29165` | upstream already (BoringSSL); dropped when btls vendors a BoringSSL with them |

## mldsa-grease-sigalgs

`patches/viper-mldsa-grease-sigalgs.patch` (92 added lines in 8 files),
applied by `build/main.rs` after `boringssl-windows.patch`, takes the code of
three upstream BoringSSL commits, which the vendored BoringSSL predates. It
already has ML-DSA keys in EVP (`p_mldsa.cc`), so only their uses change:

- `cb784dc9e613` "Add ML-DSA support to X.509": X.509 signs and verifies with
  ML-DSA keys, with absent parameters (RFC 9881 section 2), and the default
  EVP algorithms parse ML-DSA keys.
- `4a3cda40b965` "Support ML-DSA in libssl": `SSL_SIGN_ML_DSA_44/65/87`, TLS
  1.3 only, named `mldsa44`, `mldsa65` and `mldsa87` in the sigalgs-list
  syntax; not in a client's default list, so nothing changes until a caller
  lists them.
- `29e593e29165` "Add GREASE for signature_algorithms":
  `SSL_CTX_set_grease_sigalgs_enabled`. Upstream folds it into
  `SSL_CTX_set_grease_enabled` in `558e6eef5d7c` (2026-10-15); this branch
  does not, so a client with GREASE on and this switch off sends the list it
  sent before.

bindgen generates the new function and constants from the patched headers,
so btls's sources are unchanged.

## Rebase procedure

1. A new btls-sys release gets a new branch, `viper/btls-sys-<version>`,
   whose root commit holds the published crate's tree; the base verification
   above is repeated.
2. Each patch is applied again as its own commit, its markers kept, and
   dropped if the new vendored BoringSSL has an equivalent. For
   `mldsa-grease-sigalgs`, a BoringSSL from `558e6eef5d7c` on folds the GREASE
   switch into `SSL_CTX_set_grease_enabled`: Viper's Basic hello, which has
   GREASE on, would then gain a GREASE signature algorithm, so the rebase
   restores a separate switch or Viper's tests fail.
3. The crate builds, and Viper's proofs pass at the new pin.
4. A Viper task moves the pin; Viper's gate step `wreq-fork` checks it.

## Rebase log

| Date | From | To | Conflicts | Effort |
| --- | --- | --- | --- | --- |
| none yet | | | | |

## Pin log

| Viper task | Commit | Change |
| --- | --- | --- |
| BORINGSSL-SIGALGS-1 | the last commit of this range | the branch and the patch `mldsa-grease-sigalgs` |
