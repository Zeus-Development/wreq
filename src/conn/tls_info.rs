use btls::ssl::{SslCipherRef, SslRef, SslVersion};
use bytes::Bytes;
use foreign_types::ForeignTypeRef;
use tokio_btls::SslStream;

// VIPER-PATCH(tls-session-facts)
use crate::tls::{SessionFacts, TlsInfo, conn::MaybeHttpsStream};

/// A trait for extracting TLS information from a connection.
pub trait TlsInfoFactory {
    #[inline]
    fn tls_info(&self) -> Option<TlsInfo> {
        None
    }
}

fn extract_tls_info<S>(ssl_stream: &SslStream<S>) -> TlsInfo {
    let ssl = ssl_stream.ssl();
    TlsInfo {
        peer_certificate: ssl
            .peer_certificate()
            .and_then(|cert| cert.to_der().ok())
            .map(Bytes::from),
        peer_certificate_chain: ssl.peer_cert_chain().map(|chain| {
            chain
                .iter()
                .filter_map(|cert| cert.to_der().ok())
                .map(Bytes::from)
                .collect()
        }),
        // VIPER-PATCH(tls-session-facts)
        session: session_facts(ssl),
    }
}

// VIPER-PATCH(tls-session-facts): RFC 8446 section 4.2.1's version codes,
// the session's suite and group (`SSL_get_curve_id`), the peer's signature
// scheme (`SSL_get_peer_signature_algorithm`) and the ECH outcome.
#[allow(unsafe_code)]
fn session_facts(ssl: &SslRef) -> SessionFacts {
    let versions = [
        (SslVersion::TLS1_3, 0x0304),
        (SslVersion::TLS1_2, 0x0303),
        (SslVersion::TLS1_1, 0x0302),
        (SslVersion::TLS1, 0x0301),
    ];
    let version = ssl.version2();
    // SAFETY: `ssl` is a live connection; the call only reads its session.
    let scheme = unsafe { btls_sys::SSL_get_peer_signature_algorithm(ssl.as_ptr()) };
    SessionFacts {
        version: versions
            .into_iter()
            .find(|(known, _)| Some(*known) == version)
            .map(|(_, code)| code),
        cipher_suite: ssl.current_cipher().map(SslCipherRef::protocol_id),
        group: ssl.curve(),
        signature_scheme: (scheme != 0).then_some(scheme),
        ech_accepted: ssl.ech_accepted(),
    }
}

// Generic impl: any SslStream can provide TLS info.
impl<T> TlsInfoFactory for SslStream<T> {
    #[inline]
    fn tls_info(&self) -> Option<TlsInfo> {
        Some(extract_tls_info(self))
    }
}

// Generic impl: MaybeHttpsStream delegates to the inner stream.
impl<T: TlsInfoFactory> TlsInfoFactory for MaybeHttpsStream<T> {
    fn tls_info(&self) -> Option<TlsInfo> {
        match self {
            MaybeHttpsStream::Https(tls) => tls.tls_info(),
            MaybeHttpsStream::Http(_) => None,
        }
    }
}
