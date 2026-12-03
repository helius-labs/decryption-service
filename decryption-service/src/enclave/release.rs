//! Measured QOS launch arguments identifying a release.

use spr_decryption_wire::encoding::{decode_decimal_u64, decode_lower_hex_array};
use spr_decryption_wire::protocol::Network;

// The arguments a QOS manifest starts a release with. Not a doc comment: clap would print it.
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct Release {
    #[arg(long)]
    pub network: Network,

    #[arg(long, value_parser = security_domain_id)]
    pub security_domain_id: [u8; 32],

    #[arg(long, value_parser = nonempty)]
    pub release_id: String,

    #[arg(long, value_parser = nonempty)]
    pub quorum_key_id: String,

    #[arg(long, value_parser = positive_epoch)]
    pub quorum_key_epoch: u64,
}

fn security_domain_id(value: &str) -> Result<[u8; 32], String> {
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

fn positive_epoch(value: &str) -> Result<u64, String> {
    decode_decimal_u64(value)
        .ok()
        .filter(|&epoch| epoch > 0)
        .ok_or_else(|| "must be a canonical positive u64".to_owned())
}
