//! VIPER-PATCH(grease-sigalgs): fork tests. A loopback TLS listener records
//! the `signature_algorithms` of each ClientHello it gets and ends the
//! handshake: with the switch on, one GREASE value (RFC 8701) comes first and
//! the configured list follows in its order, over a direct connection and to
//! an HTTPS proxy; off or unset, the list is unchanged, GREASE elsewhere on.

use std::sync::{Arc, Mutex};

use btls::ssl::{ExtensionType, SelectCertError, SslContext, SslMethod};
use tokio::net::TcpListener;
use wreq::{Client, tls::TlsOptions};

const LIST: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256";
const IDS: [u16; 3] = [0x0403, 0x0804, 0x0401];

/// A GREASE value of RFC 8701 section 2: 0x?a?a with equal bytes.
fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// A listener's address and the signature algorithms of each hello it got.
async fn listener() -> (String, Arc<Mutex<Vec<Vec<u16>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let hellos = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&hellos);
    let mut builder = SslContext::builder(SslMethod::tls()).unwrap();
    builder.set_select_certificate_callback(move |hello| {
        let body = hello
            .get_extension(ExtensionType::SIGNATURE_ALGORITHMS)
            .unwrap_or_default();
        let (ids, _) = body.get(2..).unwrap_or_default().as_chunks::<2>();
        let ids = ids.iter().map(|id| u16::from_be_bytes(*id)).collect();
        seen.lock().unwrap().push(ids);
        Err(SelectCertError::ERROR)
    });
    let context = builder.build();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ssl = btls::ssl::Ssl::new(&context).unwrap();
            let mut tls = tokio_btls::SslStream::new(ssl, stream).unwrap();
            tokio::spawn(async move { drop(std::pin::Pin::new(&mut tls).accept().await) });
        }
    });
    (address, hellos)
}

/// The signature algorithms an origin gets directly, and an HTTPS proxy
/// gets, from clients with GREASE on and the sigalgs switch at `switch`.
async fn sigalgs(switch: Option<bool>) -> (Vec<u16>, Vec<u16>) {
    let options = TlsOptions::builder()
        .grease_enabled(true)
        .grease_sigalgs_enabled(switch)
        .sigalgs_list(LIST)
        .build();
    let (origin, at_origin) = listener().await;
    let (proxy, at_proxy) = listener().await;
    let direct = Client::builder()
        .tls_options(options.clone())
        .build()
        .unwrap();
    direct
        .get(format!("https://{origin}/"))
        .send()
        .await
        .unwrap_err();
    let config = wreq::Proxy::all(format!("https://{proxy}")).unwrap();
    let proxied = Client::builder()
        .proxy(config)
        .tls_options(options)
        .build()
        .unwrap();
    proxied
        .get(format!("https://{origin}/"))
        .send()
        .await
        .unwrap_err();
    let origin = at_origin.lock().unwrap().clone();
    let proxy = at_proxy.lock().unwrap().clone();
    assert_eq!((origin.len(), proxy.len()), (1, 1));
    (origin[0].clone(), proxy[0].clone())
}

#[tokio::test]
async fn the_switch_puts_one_grease_value_first() {
    let (origin, proxy) = sigalgs(Some(true)).await;
    for ids in [origin, proxy] {
        assert!(is_grease(ids[0]), "{ids:04x?}");
        assert_eq!(ids[1..], IDS, "{ids:04x?}");
    }
}

#[tokio::test]
async fn off_or_unset_the_list_is_unchanged() {
    for switch in [None, Some(false)] {
        let (origin, proxy) = sigalgs(switch).await;
        assert_eq!(origin, IDS);
        assert_eq!(proxy, IDS);
    }
}
