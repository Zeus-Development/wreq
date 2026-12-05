//! VIPER-PATCH(tls-session-facts): fork tests. A loopback TLS origin with a
//! P-256 certificate answers one request; the response's `TlsInfo` names the
//! version, suite, group and signature scheme its handshake settled, over
//! TLS 1.3 and over TLS 1.2 with the suite the origin allows.

use std::pin::Pin;

use btls::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslVersion},
    x509::{X509Builder, X509NameBuilder},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_btls::SslStream;
use wreq::{
    Client,
    tls::{SessionFacts, TlsInfo},
};

/// An origin on a loopback port with a self-signed P-256 certificate and
/// `configure` applied to its TLS context, answering one request with 200.
async fn origin(configure: impl FnOnce(&mut SslContextBuilder)) -> String {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "origin").unwrap();
    let name = name.build();
    let mut cert = X509Builder::new().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_private_key(&key).unwrap();
    context.set_certificate(&cert.build()).unwrap();
    configure(&mut context);
    let context = context.build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = SslStream::new(Ssl::new(&context).unwrap(), stream).unwrap();
        Pin::new(&mut tls).accept().await.unwrap();
        let (mut head, mut buffer) = (Vec::new(), [0_u8; 1024]);
        while let Ok(read @ 1..) = tls.read(&mut buffer).await {
            head.extend_from_slice(&buffer[..read]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                let response = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                tls.write_all(response).await.ok();
                break;
            }
        }
    });
    format!("https://127.0.0.1:{port}/")
}

/// The session facts of a request to an origin made with `configure`.
async fn facts(configure: impl FnOnce(&mut SslContextBuilder)) -> SessionFacts {
    let url = origin(configure).await;
    let client = Client::builder()
        .tls_cert_verification(false)
        .tls_info(true)
        .build()
        .unwrap();
    let response = client.get(url).send().await.unwrap();
    response.extensions().get::<TlsInfo>().unwrap().session()
}

#[tokio::test]
async fn a_tls_1_3_session_names_its_version_suite_group_and_scheme() {
    let facts = facts(|_| {}).await;
    assert_eq!(facts.version, Some(0x0304));
    assert!(
        matches!(facts.cipher_suite, Some(0x1301..=0x1303)),
        "{facts:?}"
    );
    assert!(facts.group.is_some(), "{facts:?}");
    // ecdsa_secp256r1_sha256, the P-256 key's scheme.
    assert_eq!(facts.signature_scheme, Some(0x0403));
    assert!(!facts.ech_accepted);
}

#[tokio::test]
async fn a_tls_1_2_session_names_the_suite_the_origin_allows() {
    let facts = facts(|context| {
        context
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        context
            .set_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256")
            .unwrap();
    })
    .await;
    assert_eq!(facts.version, Some(0x0303));
    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.
    assert_eq!(facts.cipher_suite, Some(0xc02b));
    assert!(facts.group.is_some(), "{facts:?}");
    assert_eq!(facts.signature_scheme, Some(0x0403));
}
