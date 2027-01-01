//! XHTTP transport (batch 2).
use crate::config::BoxErr;
use crate::stream::BoxStream;
use crate::transport::TransportOptions;

pub async fn connect(
    _stream: BoxStream,
    _opts: &TransportOptions,
    _fallback_host: &str,
) -> Result<BoxStream, BoxErr> {
    Err("xhttp transport not implemented yet (phase 2 batch 2)".into())
}
