// VIPER-PATCH(hkdf): the tests of the patch's `hkdf` module.
use hex::FromHex;

use super::hkdf;
use crate::hash::MessageDigest;

fn unhex(text: &str) -> Vec<u8> {
    Vec::from_hex(text).unwrap()
}

fn derive(digest: MessageDigest, len: usize, secret: &[u8], salt: &[u8], info: &[u8]) -> Vec<u8> {
    let mut out = vec![0; len];
    hkdf(digest, &mut out, secret, salt, info).unwrap();
    out
}

// RFC 5869, appendix A.1: basic test case with SHA-256.
#[test]
fn rfc5869_a1_sha256() {
    let out = derive(
        MessageDigest::sha256(),
        42,
        &[0x0b; 22],
        &unhex("000102030405060708090a0b0c"),
        &unhex("f0f1f2f3f4f5f6f7f8f9"),
    );
    assert_eq!(
        out,
        unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
}

// RFC 5869, appendix A.2: test with SHA-256 and longer inputs and outputs.
#[test]
fn rfc5869_a2_sha256_long() {
    let range = |from: u8, to: u16| (u16::from(from)..to).map(|b| b as u8).collect::<Vec<_>>();
    let out = derive(
        MessageDigest::sha256(),
        82,
        &range(0x00, 0x50),
        &range(0x60, 0xb0),
        &range(0xb0, 0x100),
    );
    assert_eq!(
        out,
        unhex(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87"
        )
    );
}

// RFC 5869, appendix A.3: test with SHA-256 and zero-length salt and info.
#[test]
fn rfc5869_a3_sha256_empty_salt_and_info() {
    let out = derive(MessageDigest::sha256(), 42, &[0x0b; 22], b"", b"");
    assert_eq!(
        out,
        unhex(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        )
    );
}

// RFC 5869, appendix A.4: basic test case with SHA-1.
#[test]
fn rfc5869_a4_sha1() {
    let out = derive(
        MessageDigest::sha1(),
        42,
        &[0x0b; 11],
        &unhex("000102030405060708090a0b0c"),
        &unhex("f0f1f2f3f4f5f6f7f8f9"),
    );
    assert_eq!(
        out,
        unhex(
            "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"
        )
    );
}

#[test]
fn an_output_of_255_hash_lengths_is_derived_and_a_longer_one_is_an_error() {
    for digest in [
        MessageDigest::sha1(),
        MessageDigest::sha256(),
        MessageDigest::sha512(),
    ] {
        let longest = 255 * digest.size();
        assert_eq!(
            derive(digest, longest, b"secret", b"salt", b"info").len(),
            longest
        );
        let mut out = vec![7; longest + 1];
        assert!(hkdf(digest, &mut out, b"secret", b"salt", b"info").is_err());
        assert!(out.iter().all(|&b| b == 7));
    }
}

#[test]
fn an_empty_output_is_derived() {
    assert!(derive(MessageDigest::sha256(), 0, b"secret", b"salt", b"info").is_empty());
}
