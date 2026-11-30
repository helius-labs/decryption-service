//! Framed control-plane transport to a QuorumOS enclave (`u64 LE length || JSON`).
//!
//! Supports:
//! - Real AWS Nitro `AF_VSOCK` (`cid:port`, Linux only)
//! - Local Unix domain socket (matches `qos_core::reaper::Reaper` in tests/dev)

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use qos_core::protocol::msg::ProtocolMsg;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;

/// Maximum request frame (accommodates `BootStandardRequest` / `BootKeyForwardRequest`
/// carrying a ~4-16 MiB static musl `tvc_app` binary).
pub const MAX_CONTROL_REQUEST_BYTES: usize = 32 * 1024 * 1024;
/// Maximum response frame from the enclave control socket (attestation docs + keys are < 64 KiB).
pub const MAX_CONTROL_RESPONSE_BYTES: usize = 1024 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Async transport for sending canonical `ProtocolMsg` frames to a QOS enclave.
pub trait QosControlTransport: Send + Sync {
    fn send(&self, msg: ProtocolMsg) -> BoxFuture<'_, Result<ProtocolMsg>>;
}

/// Concrete transport endpoint for `spr-qos-hostd`.
#[derive(Debug, Clone)]
pub enum ControlEndpoint {
    #[cfg(target_os = "linux")]
    Vsock {
        cid: u32,
        port: u32,
    },
    Unix(PathBuf),
}

pub struct FramedControlTransport {
    endpoint: ControlEndpoint,
    timeout: Duration,
}

impl FramedControlTransport {
    pub fn new(endpoint: ControlEndpoint, timeout: Duration) -> Self {
        Self { endpoint, timeout }
    }
}

impl QosControlTransport for FramedControlTransport {
    fn send(&self, msg: ProtocolMsg) -> BoxFuture<'_, Result<ProtocolMsg>> {
        Box::pin(async move {
            let wire = msg
                .to_json_wire()
                .map_err(|e| anyhow::anyhow!("encode ProtocolMsg: {e:?}"))?;
            ensure!(
                wire.len() <= MAX_CONTROL_REQUEST_BYTES,
                "control request frame {} bytes exceeds limit {}",
                wire.len(),
                MAX_CONTROL_REQUEST_BYTES
            );

            let fut = async {
                match &self.endpoint {
                    #[cfg(target_os = "linux")]
                    ControlEndpoint::Vsock { cid, port } => {
                        let addr = tokio_vsock::VsockAddr::new(*cid, *port);
                        let mut stream = tokio_vsock::VsockStream::connect(addr)
                            .await
                            .with_context(|| format!("connect vsock {cid}:{port}"))?;
                        exchange(&mut stream, &wire).await
                    }
                    ControlEndpoint::Unix(path) => {
                        let mut stream = UnixStream::connect(path)
                            .await
                            .with_context(|| format!("connect unix {}", path.display()))?;
                        exchange(&mut stream, &wire).await
                    }
                }
            };

            let resp_bytes = tokio::time::timeout(self.timeout, fut)
                .await
                .context("QOS control transport timed out")??;
            ProtocolMsg::from_wire_any(&resp_bytes)
                .map_err(|e| anyhow::anyhow!("decode ProtocolMsg response: {e:?}"))
        })
    }
}

async fn exchange<S>(stream: &mut S, request: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&(request.len() as u64).to_le_bytes())
        .await
        .context("write QOS frame length")?;
    stream
        .write_all(request)
        .await
        .context("write QOS frame body")?;
    stream.flush().await.context("flush QOS frame")?;

    let mut len_buf = [0u8; 8];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("read QOS response length")?;
    let resp_len = u64::from_le_bytes(len_buf);
    ensure!(
        resp_len <= MAX_CONTROL_RESPONSE_BYTES as u64,
        "QOS response frame {resp_len} bytes exceeds limit {MAX_CONTROL_RESPONSE_BYTES}"
    );
    let mut resp = vec![0u8; resp_len as usize];
    stream
        .read_exact(&mut resp)
        .await
        .context("read QOS response body")?;
    Ok(resp)
}
