//! What a release is, and what it advertises at `/v1/info`.

use qos_p256::P256Pair;
use spr_decryption_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES,
};
use spr_decryption_wire::decryption_service::SERVICE_PROOF_TYPE;
use spr_decryption_wire::encoding::decode_lower_hex_array;
use spr_decryption_wire::types::{Network, OperationKind, ServiceInfo};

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

impl Release {
    pub(crate) fn service_info(
        self,
        manifest_digest: [u8; 32],
        executable_digest: [u8; 32],
        quorum: &P256Pair,
    ) -> ServiceInfo {
        ServiceInfo {
            version: API_VERSION,
            network: self.network,
            security_domain_id: self.security_domain_id,
            release_id: self.release_id,
            manifest_digest,
            executable_digest,
            quorum_public_key: quorum.public_key().to_bytes(),
            quorum_key_id: self.quorum_key_id,
            quorum_key_epoch: self.quorum_key_epoch,
            supported_operations: vec![
                OperationKind::ServicePublicKeys,
                OperationKind::ServiceDecrypt,
            ],
            max_encrypted_request_bytes: MAX_ENCRYPTED_REQUEST_BYTES,
            max_encrypted_response_bytes: MAX_ENCRYPTED_RESPONSE_BYTES,
            proof_type: SERVICE_PROOF_TYPE.to_owned(),
        }
    }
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
