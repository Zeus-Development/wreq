//! Extensions for HTTP messages in wreq_proto.

mod h1_reason_phrase;
mod informational;
mod preserve_header;
// VIPER-PATCH(h2-connect-refused-stream): a refused `CONNECT`'s stream.
pub(crate) mod refused_connect;

pub use self::{
    h1_reason_phrase::ReasonPhrase,
    informational::on_informational,
    preserve_header::{on_preserve_header, OnPreserveHeaderCallback},
    // VIPER-PATCH(h2-connect-refused-stream)
    refused_connect::RefusedConnect,
};
pub(crate) use self::{informational::OnInformational, preserve_header::OnPreserveHeader};
