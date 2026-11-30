//! Self-hosted QuorumOS (`tkhq/qos`) host daemon, async vsock reverse proxy,
//! unattended fleet auto-join controller, and split-custody operator ceremony.

pub mod app_proxy;
pub mod attestation;
pub mod auto_join;
pub mod ceremony;
pub mod server;
pub mod transport;

pub use attestation::{
    WireBootProof, aws_nitro_root_ca_der, nitro_pcr3_for_iam_role, validate_production_manifest,
    verify_live_boot_proof, verify_setup_attestation,
};
