//! Production self-hosted QuorumOS host daemon (`spr-qos-hostd`).
//!
//! Runs three cleanly separated listeners with graceful SIGTERM drain:
//! 1. **App data plane** (`--app-listen`, default `0.0.0.0:3000`): async HTTP/1.1
//!    reverse proxy over `AF_VSOCK` (replaces `socat`), gating `/health` on BOTH
//!    `QuorumKeyProvisioned` Boot Proof readiness AND enclave app `/health`.
//! 2. **Read-only Boot Proof plane** (`--boot-proof-listen`, default `0.0.0.0:3001`):
//!    gateway-facing authenticated `/internal/boot-proof[/{key}]` endpoint verified
//!    against real AWS Nitro Root G1. Never exposes enclave control operations.
//! 3. **Internal control plane** (`--control-listen`, default `0.0.0.0:3002`):
//!    authenticated peer/operator endpoint for `/control/status` and `/control/message`
//!    (`BootStandard`, `Provision`, `BootKeyForward`, `ExportKey`, `InjectKey`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use qos_nsm::mock::MOCK_ROOT_CERT_DER;
use qos_nsm::nitro::PCR_SHA384_LEN;
use spr_qos_host::app_proxy::{self, AppProxyConfig, AppProxyState, AppUpstream};
use spr_qos_host::attestation::aws_nitro_root_ca_der;
use spr_qos_host::auto_join::{AutoJoinConfig, run_auto_join};
use spr_qos_host::server::{HostState, boot_proof_router, control_router};
use spr_qos_host::transport::{ControlEndpoint, FramedControlTransport, QosControlTransport};
use spr_tvc_wire::constants::{MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES};
use tracing::info;
use tracing_subscriber::EnvFilter;

const MIN_AUTH_SECRET_LEN: usize = 32;

fn parse_pcr48(label: &str, value: &str) -> Result<[u8; PCR_SHA384_LEN]> {
    let bytes = hex::decode(value.trim()).with_context(|| format!("decode {label} hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must be {PCR_SHA384_LEN} bytes (96 hex chars)"))
}

#[derive(Debug, Parser)]
#[command(name = "spr-qos-hostd", about = "Self-hosted QuorumOS host daemon")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the host daemon (async vsock app proxy + Boot Proof server + control server).
    Serve {
        /// Enclave vsock CID (Linux Nitro mode).
        #[arg(long, env = "QOS_HOSTD_ENCLAVE_CID", default_value_t = 16)]
        enclave_cid: u32,
        /// Enclave QOS control vsock port (tkhq/qos binds port 3).
        #[arg(long, env = "QOS_HOSTD_CONTROL_PORT", default_value_t = 3)]
        enclave_control_port: u32,
        /// Enclave HTTP app vsock port (BridgeConfig::Server port).
        #[arg(long, env = "QOS_HOSTD_APP_PORT", default_value_t = 3000)]
        enclave_app_port: u32,
        /// Optional Unix socket path for QOS control (overrides vsock, for local dev/tests).
        #[arg(long, env = "QOS_HOSTD_CONTROL_UNIX")]
        control_unix: Option<PathBuf>,
        /// Optional TCP address for enclave app upstream (overrides vsock, for local dev/tests).
        #[arg(long, env = "QOS_HOSTD_APP_TCP")]
        app_tcp: Option<SocketAddr>,

        /// Data-plane HTTP listen address (ALB target group for `/v1/operations` & `/health`).
        #[arg(long, env = "QOS_HOSTD_APP_LISTEN", default_value = "0.0.0.0:3000")]
        app_listen: SocketAddr,
        /// Gateway-facing read-only Boot Proof listen address.
        #[arg(
            long,
            env = "QOS_HOSTD_BOOT_PROOF_LISTEN",
            default_value = "0.0.0.0:3001"
        )]
        boot_proof_listen: SocketAddr,
        /// Internal-only control-plane listen address (SG-self / operator peer `ExportKey`).
        #[arg(long, env = "QOS_HOSTD_CONTROL_LISTEN", default_value = "0.0.0.0:3002")]
        control_listen: SocketAddr,

        /// Expected `Authorization` header on `/internal/boot-proof*` requests from `tvc-gateway`.
        #[arg(long, env = "QOS_HOSTD_BOOT_PROOF_AUTH_HEADER")]
        boot_proof_auth_header: Option<String>,
        /// Expected `Authorization` header on `/control/*` requests from peers/operators.
        #[arg(long, env = "QOS_HOSTD_CONTROL_AUTH_HEADER")]
        control_auth_header: Option<String>,
        /// Allow unauthenticated HTTP endpoints (local dev only; never set in production).
        #[arg(long, default_value_t = false)]
        allow_insecure_unauthenticated: bool,

        /// Maximum concurrent in-flight data-plane requests to the enclave.
        #[arg(long, env = "QOS_HOSTD_MAX_IN_FLIGHT", default_value_t = 64)]
        max_in_flight: usize,
        /// Per-request timeout on data-plane calls (ms).
        #[arg(long, env = "QOS_HOSTD_REQUEST_TIMEOUT_MS", default_value_t = 55_000)]
        request_timeout_ms: u64,
        /// Per-call timeout on enclave control-plane calls (ms).
        #[arg(long, env = "QOS_HOSTD_CONTROL_TIMEOUT_MS", default_value_t = 30_000)]
        control_timeout_ms: u64,

        /// Comma-separated peer Boot Proof URLs (e.g. `http://10.0.1.10:3001,http://10.0.2.11:3001`)
        /// queried on local cache miss for multi-node ALB deployments.
        #[arg(long, env = "QOS_HOSTD_BOOT_PROOF_PEER_URLS", value_delimiter = ',')]
        boot_proof_peer_urls: Vec<String>,
        /// Optional newline-delimited peer Boot Proof URL file hot-reloaded on cache miss.
        #[arg(long, env = "QOS_HOSTD_BOOT_PROOF_PEERS_FILE")]
        boot_proof_peers_file: Option<PathBuf>,

        /// Use MockNsm root CA instead of real AWS Nitro Root G1 (local dev only).
        #[arg(long, default_value_t = false)]
        mock_root: bool,
    },

    /// Idempotent unattended join (`BootKeyForward -> ExportKey -> InjectKey`) for ASG boot.
    AutoJoin {
        #[arg(
            long,
            env = "QOS_HOSTD_LOCAL_CONTROL_URL",
            default_value = "http://127.0.0.1:3002"
        )]
        local_control_url: String,
        #[arg(
            long,
            env = "QOS_HOSTD_LOCAL_BOOT_PROOF_URL",
            default_value = "http://127.0.0.1:3001"
        )]
        local_boot_proof_url: String,
        /// Comma-separated peer control URLs (e.g. `http://10.0.1.10:3002,http://10.0.2.11:3002`).
        #[arg(long, env = "QOS_HOSTD_PEER_CONTROL_URLS", value_delimiter = ',')]
        peer_control_urls: Vec<String>,
        #[arg(long, env = "QOS_HOSTD_CONTROL_AUTH_HEADER")]
        control_auth_header: Option<String>,
        #[arg(long, env = "QOS_HOSTD_BOOT_PROOF_AUTH_HEADER")]
        boot_proof_auth_header: Option<String>,
        #[arg(long, env = "QOS_HOSTD_MANIFEST_PATH")]
        manifest: PathBuf,
        #[arg(long, env = "QOS_HOSTD_PIVOT_PATH")]
        pivot: PathBuf,
        /// Optional pinned PCR0 (96 hex chars) cross-checked against `manifest`.
        #[arg(long, env = "QOS_HOSTD_EXPECTED_PCR0")]
        expected_pcr0: Option<String>,
        /// Optional pinned PCR1 (96 hex chars) cross-checked against `manifest`.
        #[arg(long, env = "QOS_HOSTD_EXPECTED_PCR1")]
        expected_pcr1: Option<String>,
        /// Optional pinned PCR2 (96 hex chars) cross-checked against `manifest`.
        #[arg(long, env = "QOS_HOSTD_EXPECTED_PCR2")]
        expected_pcr2: Option<String>,
        /// Optional pinned host IAM role ARN cross-checked against `manifest` PCR3.
        #[arg(long, env = "QOS_HOSTD_EXPECTED_IAM_ROLE_ARN")]
        expected_iam_role_arn: Option<String>,
        #[arg(long, default_value_t = 120)]
        provision_timeout_secs: u64,
        #[arg(long, default_value_t = false)]
        mock_root: bool,
    },
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .init();
}

async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        let _ = interrupt.await;
        return;
    };
    tokio::select! {
        _ = interrupt => {}
        _ = terminate.recv() => {}
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();

    match cli.cmd {
        Command::Serve {
            enclave_cid,
            enclave_control_port,
            enclave_app_port,
            control_unix,
            app_tcp,
            app_listen,
            boot_proof_listen,
            control_listen,
            boot_proof_auth_header,
            control_auth_header,
            allow_insecure_unauthenticated,
            max_in_flight,
            request_timeout_ms,
            control_timeout_ms,
            boot_proof_peer_urls,
            boot_proof_peers_file,
            mock_root,
        } => {
            if !allow_insecure_unauthenticated {
                let bp = boot_proof_auth_header
                    .as_deref()
                    .context("QOS_HOSTD_BOOT_PROOF_AUTH_HEADER is required (or pass --allow-insecure-unauthenticated for local dev)")?;
                ensure!(
                    bp.len() >= MIN_AUTH_SECRET_LEN,
                    "boot_proof_auth_header must be at least {MIN_AUTH_SECRET_LEN} bytes"
                );
                let ctrl = control_auth_header
                    .as_deref()
                    .context("QOS_HOSTD_CONTROL_AUTH_HEADER is required (or pass --allow-insecure-unauthenticated for local dev)")?;
                ensure!(
                    ctrl.len() >= MIN_AUTH_SECRET_LEN,
                    "control_auth_header must be at least {MIN_AUTH_SECRET_LEN} bytes"
                );
            }

            let control_endpoint = match control_unix {
                Some(path) => ControlEndpoint::Unix(path),
                None => {
                    #[cfg(target_os = "linux")]
                    {
                        ControlEndpoint::Vsock {
                            cid: enclave_cid,
                            port: enclave_control_port,
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = (enclave_cid, enclave_control_port);
                        anyhow::bail!(
                            "AF_VSOCK is only available on Linux; pass --control-unix on non-Linux hosts"
                        );
                    }
                }
            };

            let app_upstream = match app_tcp {
                Some(addr) => AppUpstream::Tcp(addr),
                None => {
                    #[cfg(target_os = "linux")]
                    {
                        AppUpstream::Vsock {
                            cid: enclave_cid,
                            port: enclave_app_port,
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = (enclave_cid, enclave_app_port);
                        anyhow::bail!(
                            "AF_VSOCK is only available on Linux; pass --app-tcp on non-Linux hosts"
                        );
                    }
                }
            };

            let root_ca_der = if mock_root {
                MOCK_ROOT_CERT_DER.to_vec()
            } else {
                aws_nitro_root_ca_der()
            };

            let transport: Arc<dyn QosControlTransport> = Arc::new(FramedControlTransport::new(
                control_endpoint,
                Duration::from_millis(control_timeout_ms),
            ));
            let host_state = HostState::with_peers(
                transport,
                root_ca_der,
                boot_proof_auth_header,
                control_auth_header,
                boot_proof_peer_urls,
                boot_proof_peers_file,
            );

            let proxy_state = AppProxyState::new(
                Arc::clone(&host_state),
                AppProxyConfig {
                    upstream: app_upstream,
                    max_in_flight,
                    request_timeout: Duration::from_millis(request_timeout_ms),
                    max_request_bytes: usize::try_from(MAX_ENCRYPTED_REQUEST_BYTES)
                        .expect("MAX_ENCRYPTED_REQUEST_BYTES fits usize"),
                    max_response_bytes: usize::try_from(MAX_ENCRYPTED_RESPONSE_BYTES)
                        .expect("MAX_ENCRYPTED_RESPONSE_BYTES fits usize"),
                },
            );

            let app_listener = tokio::net::TcpListener::bind(app_listen)
                .await
                .with_context(|| format!("bind app listener {app_listen}"))?;
            let bp_listener = tokio::net::TcpListener::bind(boot_proof_listen)
                .await
                .with_context(|| format!("bind boot-proof listener {boot_proof_listen}"))?;
            let ctrl_listener = tokio::net::TcpListener::bind(control_listen)
                .await
                .with_context(|| format!("bind control listener {control_listen}"))?;

            info!(
                %app_listen,
                %boot_proof_listen,
                %control_listen,
                mock_root,
                "spr-qos-hostd starting"
            );

            let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);
            let mut rx1 = shutdown_tx.subscribe();
            let mut rx2 = shutdown_tx.subscribe();
            let mut rx3 = shutdown_tx.subscribe();
            let mut rx_sync = shutdown_tx.subscribe();

            // Background readiness sync: self-hydrates verified Boot Proof after
            // daemon restarts or manual `provision-share`, and clears readiness if
            // the enclave drops out of `QuorumKeyProvisioned`.
            let sync_state = Arc::clone(&host_state);
            let sync_task = tokio::spawn(async move {
                loop {
                    let delay = match sync_state.sync_readiness().await {
                        Ok(true) => Duration::from_secs(15),
                        Ok(false) => Duration::from_secs(2),
                        Err(error) => {
                            tracing::debug!(%error, "readiness sync waiting for enclave");
                            Duration::from_secs(2)
                        }
                    };
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = rx_sync.recv() => break,
                    }
                }
            });

            let app_task = tokio::spawn(async move {
                axum::serve(app_listener, app_proxy::router(proxy_state))
                    .with_graceful_shutdown(async move {
                        let _ = rx1.recv().await;
                    })
                    .await
            });
            let bp_host_state = Arc::clone(&host_state);
            let bp_task = tokio::spawn(async move {
                axum::serve(bp_listener, boot_proof_router(bp_host_state))
                    .with_graceful_shutdown(async move {
                        let _ = rx2.recv().await;
                    })
                    .await
            });
            let ctrl_task = tokio::spawn(async move {
                axum::serve(ctrl_listener, control_router(host_state))
                    .with_graceful_shutdown(async move {
                        let _ = rx3.recv().await;
                    })
                    .await
            });

            shutdown_signal().await;
            info!("spr-qos-hostd received shutdown signal; draining");
            let _ = shutdown_tx.send(());

            let (r1, r2, r3, _) = tokio::try_join!(app_task, bp_task, ctrl_task, sync_task)?;
            r1.context("app proxy exited with error")?;
            r2.context("boot-proof server exited with error")?;
            r3.context("control server exited with error")?;
            info!("spr-qos-hostd stopped cleanly");
            Ok(())
        }

        Command::AutoJoin {
            local_control_url,
            local_boot_proof_url,
            peer_control_urls,
            control_auth_header,
            boot_proof_auth_header,
            manifest,
            pivot,
            expected_pcr0,
            expected_pcr1,
            expected_pcr2,
            expected_iam_role_arn,
            provision_timeout_secs,
            mock_root,
        } => {
            let root_ca_der = if mock_root {
                MOCK_ROOT_CERT_DER.to_vec()
            } else {
                aws_nitro_root_ca_der()
            };
            let outcome = run_auto_join(&AutoJoinConfig {
                local_control_url,
                local_boot_proof_url,
                peer_control_urls,
                control_auth_header,
                boot_proof_auth_header,
                manifest_path: manifest,
                pivot_path: pivot,
                expected_pcr0: expected_pcr0
                    .as_deref()
                    .map(|v| parse_pcr48("expected-pcr0", v))
                    .transpose()?,
                expected_pcr1: expected_pcr1
                    .as_deref()
                    .map(|v| parse_pcr48("expected-pcr1", v))
                    .transpose()?,
                expected_pcr2: expected_pcr2
                    .as_deref()
                    .map(|v| parse_pcr48("expected-pcr2", v))
                    .transpose()?,
                expected_iam_role_arn,
                root_ca_der,
                provision_timeout: Duration::from_secs(provision_timeout_secs),
            })
            .await?;
            info!(
                already_provisioned = outcome.already_provisioned,
                source_peer = ?outcome.source_peer,
                ephemeral_public_key_hex = %outcome.ephemeral_public_key_hex,
                "auto-join complete"
            );
            Ok(())
        }
    }
}
