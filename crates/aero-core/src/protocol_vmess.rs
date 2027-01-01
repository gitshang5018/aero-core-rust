//! VMess AEAD client (batch 3).
use crate::config::{BoxErr, Outbound};
use crate::stream::BoxStream;

pub async fn handshake(
    _stream: BoxStream,
    _o: &Outbound,
    _host: &str,
    _port: u16,
) -> Result<BoxStream, BoxErr> {
    Err("vmess outbound not implemented yet (phase 2 batch 3)".into())
}
