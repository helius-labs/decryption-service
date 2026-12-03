//! Measured QOS launch arguments identifying a release.

use spr_decryption_wire::encoding::decode_lower_hex_array;
use spr_decryption_wire::protocol::Network;

// The arguments a QOS manifest starts a release with. Not a doc comment: clap would print it.
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct Release {
    #[arg(long, value_parser = network)]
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

fn network(value: &str) -> Result<Network, String> {
    match value {
        "devnet" => Ok(Network::Devnet),
        "mainnet" => Ok(Network::Mainnet),
        _ => Err("must be devnet or mainnet".to_owned()),
    }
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
    let epoch = value
        .parse::<u64>()
        .map_err(|_| "must be a canonical positive u64".to_owned())?;
    if epoch == 0 || epoch.to_string() != value {
        return Err("must be a canonical positive u64".to_owned());
    }
    Ok(epoch)
}
