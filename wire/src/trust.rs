//! The pinned trust of one network: its QOS namespace, the operators who may
//! approve a manifest, the Quorum key, and the request key. Compiled into both clients.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::constants::{
    MAX_IDENTIFIER_LEN, MIN_MAINNET_THRESHOLD, QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN,
};
use crate::crypto::parse_uncompressed_sec1;
use crate::encoding::hex;
use crate::error::{ErrorCode, TvcError};
use crate::frame::FramePublicKey;
use crate::protocol::Network;

/// One manifest-set member: alias and QOS public key (`encrypt || sign`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetMember {
    pub alias: String,
    #[serde(with = "hex")]
    pub public_key: Vec<u8>,
}

/// The operators who may approve a manifest, and how many of them must.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSet {
    pub threshold: u32,
    pub members: Vec<ManifestSetMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkTrust {
    pub network: Network,
    /// QOS namespace name. A manifest for any other namespace is rejected.
    pub namespace: String,
    pub manifest_set: ManifestSet,
    #[serde(with = "hex")]
    pub quorum_public_key: Vec<u8>,
    /// The ML-KEM-1024 key requests are encrypted to.
    #[serde(with = "hex")]
    pub request_public_key: Vec<u8>,
}

impl NetworkTrust {
    /// Every failure is [`ErrorCode::TrustInvalid`].
    pub fn validate(&self) -> Result<(), TvcError> {
        let set = &self.manifest_set;
        let minimum = match self.network {
            Network::Devnet => 1,
            Network::Mainnet => u32::from(MIN_MAINNET_THRESHOLD),
        };
        let mut aliases = HashSet::new();
        let mut keys = HashSet::new();
        let valid = is_identifier(&self.namespace)
            && is_qos_public_key(&self.quorum_public_key)
            && FramePublicKey::from_bytes(&self.request_public_key).is_ok()
            && set.threshold >= minimum
            && set.threshold as usize <= set.members.len()
            && set.members.iter().all(|member| {
                is_identifier(&member.alias)
                    && is_qos_public_key(&member.public_key)
                    && aliases.insert(member.alias.as_str())
                    && keys.insert(member.public_key.as_slice())
            });
        if valid {
            Ok(())
        } else {
            Err(TvcError::new(ErrorCode::TrustInvalid))
        }
    }
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_IDENTIFIER_LEN
}

fn is_qos_public_key(bytes: &[u8]) -> bool {
    bytes.len() == QOS_P256_PUBLIC_LEN && {
        let (encryption, signing) = bytes.split_at(SEC1_UNCOMPRESSED_LEN);
        parse_uncompressed_sec1(encryption).is_ok() && parse_uncompressed_sec1(signing).is_ok()
    }
}
