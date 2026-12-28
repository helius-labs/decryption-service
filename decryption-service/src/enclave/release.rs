//! Measured QOS launch arguments identifying a release.

use spr_decryption_wire::encoding::decode_lower_hex_array;
use spr_decryption_wire::protocol::Network;

// The arguments a QOS manifest starts a release with. Not a doc comment: clap would print it.
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct Release {
    #[arg(long)]
    pub network: Network,

    #[arg(long, value_parser = bytes32)]
    pub security_domain_id: [u8; 32],

    #[arg(long, value_parser = nonempty)]
    pub release_id: String,

    /// SHA3-256 of the request public key the release must derive.
    #[arg(long, value_parser = bytes32)]
    pub request_key_hash: Option<[u8; 32]>,
}

fn bytes32(value: &str) -> Result<[u8; 32], String> {
    decode_lower_hex_array(value)
        .map_err(|_| "must be exactly 32 bytes of lowercase unprefixed hex".to_owned())
}

fn nonempty(value: &str) -> Result<String, String> {
    if value.is_empty() {
        Err("must not be empty".to_owned())
    } else {
        Ok(value.to_owned())
    }
}
