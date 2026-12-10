// VIPER-PATCH(rsa-oaep-params): the tests of the patch's `encrypt` module.
use hex::FromHex;

use super::{Decrypter, Encrypter};
use crate::hash::MessageDigest;
use crate::pkey::{PKey, Private};
use crate::rsa::{Padding, Rsa};

// Wycheproof (https://github.com/C2SP/wycheproof),
// testvectors_v1/rsa_oaep_2048_sha256_mgf1sha256_test.json,
// tcId 9 ("EncryptionWithLabel", valid): RSA-OAEP with SHA-256 and MGF1
// SHA-256, a 2048-bit key and a 20-byte label.
const KEY_PKCS8: &str = "\
308204bd020100300d06092a864886f70d0101010500048204a7308204a30201\
000282010100a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094f\
a1fee82224e637f9746d3f7cafd31878d80325b6ef5a1700f65903b469429e89\
d6eac8845097b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e\
42e46e48c98e254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed\
81299615d9814c22da610428e09c7d9658594266f5c021d0fceca08d945a12be\
82de4d1ece6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f11264\
22f590975a1969816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c\
4e5ac0f7c1a45d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf782\
0283f742b9d502030100010282010024cdc62317f5d72a6f6ba6cc9632899b01\
d1ff28867d72f61688995bc855a4e420a8405250089bdb13cf8e09543827b748\
b9d27fbb2b4d9e20af8c5a6a862796d1a4cc18ad16ea678bc1bd4a83bbbe9c5e\
57453b5ce7388e41a3ba4ce2b77b4438a229e954f720dae0353dc088ac8a76b2\
6dc276f8e1b7851ddd6398ad16ff2e78195123b9b036e945c38c9d12434f6df7\
6fe22359eb3e1ac9c011678fc926fad3ae475a4fffff55feb2d147e9c894f4c0\
e29a599e762462482d968bf42780945fc0d2c31c573c4431b8f4fe8b8c67bec8\
15abd44f7a86edca1c2308737358d2c2ae5e2e0e2dadf730980262377e58b13b\
7d9992060a0bc870ccfdb4a9319ee102818100dc431050f782e894fb5248247d\
98cb7d58b8d1e24f3b55d041c56e4de086b0d5bb028bda42eeb5d234d5681e58\
09d415e6a289ad4cfbf78f978f6c35814f50eebff1c5b80a69f788e81e6bab5d\
daa78369d659d143ec6f17e79813a575cfad9c569156b90113e2e9110ad9e7b4\
8a1c9348a6e653321191290ea36cfb3a5b18f102818100bd1a81e7977f989812\
2273ae3222b598ea5fb19eb4eabc38308a5e32196603b2e500ffb79f5b886816\
611debc472fac45544070beb057c941378a6868af3b7a03d3f9880ec47d5e089\
b94fbde542aba9ae8d72c57088d7abf5b131f39098f7bc160f90536abc9492fd\
4e06f3ed7299d4b97bb03677207d95669f140cfbc20f2502818100a94b528b28\
f291599121d91952ffd1c7f21d7c1479d99d478885fb161870ee1218bf084726\
12dbe5497e8d9c650688e09c786961ae3e2c354dc48ae34514759c4c23c45884\
88961dc06b414e61c0e1e7fbbd2923d31532fe289f96da220711e58c14019808\
e00414276933bb07e4efb9b4a9b37656917205209f33f09515d7c10281803af0\
e72a933aef09ff2503df78bafed531c02ff1a2bc437c540cdcbd4ad35435cf51\
1763596543480629b114ca7f780ff7efa32ea0cb6e000d6d9ea1f2ef71fd9cf9\
948422a165557e37e755edfe70d90b920502eb478bc98a63f788ce3a0f856d6e\
de7251a383bfa8fa480a81a925af7b3cc538c4bab8c9f7597ffb68011d8d0281\
802640fbfbcfefb163ee7a87b6483a66ee41f956d90fa8a7939bfc042ee0924b\
1b7993d0445f758d51933e85179c0320b0c968b48a91c38b5be923e1097c0c56\
2f88d42294b6a2759bafa5428a74f1270874e45f6fcc60f21602de5eccd143cf\
31241f5921b5ad3983fb54ef17be3b285367e50c999c67247b552fe4bfce945f\
7b";
const CIPHERTEXT: &str = "\
a0443ba434156d0b503ec662f5eb5b10e20ad0cb8233720ee187ba986e4811dd\
312844d3edb26bfaf51b4b9268dc3c76072dd47c199d713c91824da23ff00481\
ee69e9d4cc543120fc33b7244bf0c1ad5fdd1ae9cbada7fe9a70ad0afaaaad83\
61e8dc4b3198ae661a84e275b60bf2ebb85e512da785d2fc3482294fa1196768\
1d7bceffc08ce0e36f0a8af7fcfb1337186863c2c1c1b94c9ec9785cd3d94d15\
437c23b775677f3d29a4c9e52f13398fd14661160e5868bca97625aa6c7ecb07\
bbb479644def353f1f01a4c4100f9adb82c4f6a265a5ee962da58c3c042aa549\
c9d2de3008e7448e0c4b9b4ac8f5e4d8629873909bb995ccc0825fe87d81d596";
const LABEL: &str = "000102030405060708090a0b0c0d0e0f10111213";
const MESSAGE: &str = "313233343030";

fn unhex(text: &str) -> Vec<u8> {
    Vec::from_hex(text).unwrap()
}

fn key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn digests() -> [MessageDigest; 4] {
    [
        MessageDigest::sha1(),
        MessageDigest::sha256(),
        MessageDigest::sha384(),
        MessageDigest::sha512(),
    ]
}

fn encrypter<'a>(key: &'a PKey<Private>, md: MessageDigest, label: Option<&[u8]>) -> Encrypter<'a> {
    let mut encrypter = Encrypter::new(key).unwrap();
    encrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    encrypter.set_rsa_oaep_md(md).unwrap();
    encrypter.set_rsa_mgf1_md(md).unwrap();
    if let Some(label) = label {
        encrypter.set_rsa_oaep_label(label).unwrap();
    }
    encrypter
}

fn decrypter<'a>(key: &'a PKey<Private>, md: MessageDigest, label: Option<&[u8]>) -> Decrypter<'a> {
    let mut decrypter = Decrypter::new(key).unwrap();
    decrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    decrypter.set_rsa_oaep_md(md).unwrap();
    decrypter.set_rsa_mgf1_md(md).unwrap();
    if let Some(label) = label {
        decrypter.set_rsa_oaep_label(label).unwrap();
    }
    decrypter
}

fn encrypt(encrypter: &Encrypter<'_>, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0; encrypter.encrypt_len(data).unwrap()];
    let len = encrypter.encrypt(data, &mut out).unwrap();
    out.truncate(len);
    out
}

fn decrypt(decrypter: &Decrypter<'_>, data: &[u8]) -> Result<Vec<u8>, crate::error::ErrorStack> {
    let mut out = vec![0; decrypter.decrypt_len(data)?];
    let len = decrypter.decrypt(data, &mut out)?;
    out.truncate(len);
    Ok(out)
}

#[test]
fn oaep_round_trips_with_each_hash_with_and_without_a_label() {
    let key = key();
    let data = b"the quick brown fox";
    for md in digests() {
        for label in [None, Some(&b""[..]), Some(&b"a label"[..])] {
            let ciphertext = encrypt(&encrypter(&key, md, label), data);
            assert_eq!(ciphertext.len(), 256);
            let plaintext = decrypt(&decrypter(&key, md, label), &ciphertext).unwrap();
            assert_eq!(plaintext, data, "{:?} {label:?}", md.type_());
        }
    }
}

#[test]
fn a_sha256_oaep_ciphertext_with_a_label_decrypts_to_its_known_answer() {
    let key = PKey::private_key_from_pkcs8(&unhex(KEY_PKCS8)).unwrap();
    let label = unhex(LABEL);
    let decrypter = decrypter(&key, MessageDigest::sha256(), Some(&label));
    assert_eq!(
        decrypt(&decrypter, &unhex(CIPHERTEXT)).unwrap(),
        unhex(MESSAGE)
    );
}

#[test]
fn a_wrong_label_or_no_label_fails_to_decrypt() {
    let key = PKey::private_key_from_pkcs8(&unhex(KEY_PKCS8)).unwrap();
    let mut wrong = unhex(LABEL);
    wrong[0] ^= 1;
    for label in [Some(&wrong[..]), None] {
        let decrypter = decrypter(&key, MessageDigest::sha256(), label);
        assert!(decrypt(&decrypter, &unhex(CIPHERTEXT)).is_err());
    }
}

#[test]
fn a_ciphertext_of_the_sha1_path_decrypts_with_the_defaults() {
    let rsa = Rsa::generate(2048).unwrap();
    let data = b"from the old path";
    let mut ciphertext = vec![0; rsa.size() as usize];
    let len = rsa
        .public_encrypt(data, &mut ciphertext, Padding::PKCS1_OAEP)
        .unwrap();
    ciphertext.truncate(len);
    let key = PKey::from_rsa(rsa).unwrap();
    let mut decrypter = Decrypter::new(&key).unwrap();
    decrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    assert_eq!(decrypt(&decrypter, &ciphertext).unwrap(), data);
}

#[test]
fn the_defaults_encrypt_what_the_sha1_path_decrypts() {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa.clone()).unwrap();
    let mut encrypter = Encrypter::new(&key).unwrap();
    encrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    let ciphertext = encrypt(&encrypter, b"to the old path");
    let mut plaintext = vec![0; rsa.size() as usize];
    let len = rsa
        .private_decrypt(&ciphertext, &mut plaintext, Padding::PKCS1_OAEP)
        .unwrap();
    assert_eq!(&plaintext[..len], b"to the old path");
}

#[test]
fn a_short_output_buffer_is_an_error() {
    let key = key();
    let encrypter = encrypter(&key, MessageDigest::sha256(), None);
    let mut short = vec![0; 255];
    assert!(encrypter.encrypt(b"data", &mut short).is_err());
    let ciphertext = encrypt(&encrypter, b"data");
    let decrypter = decrypter(&key, MessageDigest::sha256(), None);
    assert!(decrypter.decrypt(&ciphertext, &mut short).is_err());
}

#[test]
fn oaep_settings_without_oaep_padding_are_errors() {
    let key = key();
    let mut encrypter = Encrypter::new(&key).unwrap();
    encrypter.set_rsa_padding(Padding::PKCS1).unwrap();
    assert!(encrypter.set_rsa_oaep_md(MessageDigest::sha256()).is_err());
    assert!(encrypter.set_rsa_oaep_label(b"label").is_err());
    assert!(encrypter.set_rsa_oaep_label(b"").is_err());
}

#[test]
fn a_message_longer_than_oaep_allows_is_an_error() {
    let key = key();
    let encrypter = encrypter(&key, MessageDigest::sha512(), None);
    let mut out = vec![0; encrypter.encrypt_len(&[0; 200]).unwrap()];
    assert!(encrypter.encrypt(&[0; 200], &mut out).is_err());
}
