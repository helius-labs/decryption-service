//! Enclave control-plane client backed directly by `qos_core::io::{SocketAddress, Stream}`.
//!
//! Opens a fresh bounded stream per control call (supports Linux `AF_VSOCK`
//! and local Unix sockets) so there is zero custom wire framing and no stale
//! socket state after enclave restarts.

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use qos_core::io::{SocketAddress, Stream};
use qos_core::protocol::msg::ProtocolMsg;

/// Maximum request frame (accommodates `BootStandardRequest` / `BootKeyForwardRequest`
/// carrying a ~4-16 MiB static musl `tvc_app` binary).
pub const MAX_CONTROL_REQUEST_BYTES: usize = 32 * 1024 * 1024;
/// Maximum response frame from the enclave control socket.
pub const MAX_CONTROL_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ControlClient {
    address: SocketAddress,
    timeout: Duration,
}

impl ControlClient {
    pub fn new(address: SocketAddress, timeout: Duration) -> Self {
        Self { address, timeout }
    }

    pub async fn send(&self, msg: ProtocolMsg) -> Result<ProtocolMsg> {
        let wire = msg
            .to_json_wire()
            .map_err(|e| anyhow::anyhow!("encode ProtocolMsg: {e:?}"))?;
        ensure!(
            wire.len() <= MAX_CONTROL_REQUEST_BYTES,
            "control request frame {} bytes exceeds limit {MAX_CONTROL_REQUEST_BYTES}",
            wire.len()
        );

        let resp_bytes = tokio::time::timeout(self.timeout, async {
            let mut stream = Stream::new(&self.address);
            stream
                .call(&wire)
                .await
                .map_err(|e| anyhow::anyhow!("QOS control socket call failed: {e:?}"))
        })
        .await
        .context("QOS control call timed out")??;

        ensure!(
            resp_bytes.len() <= MAX_CONTROL_RESPONSE_BYTES,
            "control response frame {} bytes exceeds limit {MAX_CONTROL_RESPONSE_BYTES}",
            resp_bytes.len()
        );
        ProtocolMsg::from_wire_any(&resp_bytes)
            .map_err(|e| anyhow::anyhow!("decode ProtocolMsg response: {e:?}"))
    }
}
