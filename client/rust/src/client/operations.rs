//! Attested client posting to `POST /v1/decryption/operations`.
//! Each reply carries the Boot Proof of the replica that signed it, checked with
//! the App Proof before the result opens.

use base64::Engine;
use serde::Deserialize;
use spr_decryption_wire::constants::{QOS_P256_PUBLIC_LEN, SHA256_LEN};
use spr_decryption_wire::decryption_service::{ServiceRequest, ViewGrant, ADDRESS_LEN};
use spr_decryption_wire::encoding::{decode_lower_hex, parse_strict_json};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::release::PinnedReleaseAuthorities;
use spr_decryption_wire::types::{
    AppProof, EncryptedResponse, Network, ReleasePolicy, SignedReleasePolicy,
};
use spr_keypair::ShieldedAddress;

use super::exchange::{
    bind_operation_proof, fetch_address, open_keys, open_keys_for, ExchangeBackend,
    RESPONSE_ENVELOPE_SLACK,
};
use super::keys::ServiceKeys;
use crate::attestation::{BootProof, DynamicPolicyConfig};
#[cfg(feature = "local-dev")]
use crate::connection::local;
#[cfg(test)]
use crate::connection::session::verify_reply_boot;
use crate::connection::{join, ConnectConfig, Session, Transport};
use crate::{ClientError, OwnerSigner};

const BOOT_PROOF_SLACK: u64 = 512 * 1024;

/// HTTPS origin, API key sent as `x-api-key`, and optional static CDN policy source.
pub struct OperationsConfig {
    pub endpoint: String,
    pub api_key: String,
    /// Optional static HTTPS URL serving a `SignedReleasePolicy` JSON document.
    /// Never receives `x-api-key`, forbids redirects, and caps responses at 64 KiB.
    pub policy: Option<DynamicPolicyConfig>,
}

impl OperationsConfig {
    pub fn new(endpoint: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            api_key: api_key.into(),
            policy: None,
        }
    }

    pub fn with_policy_url(mut self, policy_url: impl Into<String>) -> Self {
        self.policy = Some(DynamicPolicyConfig::new(policy_url));
        self
    }

    pub fn with_dynamic_policy(mut self, policy: DynamicPolicyConfig) -> Self {
        self.policy = Some(policy);
        self
    }
}

/// `keys` and `decrypt` at `POST /v1/decryption/operations`. Each reply's Boot Proof is checked.
pub struct OperationsClient<T> {
    session: Session,
    transport: T,
    api_key: Option<String>,
}

impl<T: Transport> OperationsClient<T> {
    pub fn connect(
        network: Network,
        config: OperationsConfig,
        release: SignedReleasePolicy,
        authorities: PinnedReleaseAuthorities,
        transport: T,
    ) -> Result<Self, ClientError> {
        Self::connect_with_clock(network, config, Some(release), authorities, transport, None)
    }

    /// Connects with an optional bundled fallback policy and a dynamic policy CDN source
    /// (defaults to `default_policy_url(network)` when `config.policy` is `None`).
    pub fn connect_dynamic(
        network: Network,
        mut config: OperationsConfig,
        fallback_release: Option<SignedReleasePolicy>,
        authorities: PinnedReleaseAuthorities,
        transport: T,
    ) -> Result<Self, ClientError> {
        if config.policy.is_none() {
            config.policy = Some(DynamicPolicyConfig::for_network(network));
        }
        Self::connect_with_clock(
            network,
            config,
            fallback_release,
            authorities,
            transport,
            None,
        )
    }

    pub(crate) fn connect_with_clock(
        network: Network,
        config: OperationsConfig,
        fallback_release: Option<SignedReleasePolicy>,
        authorities: PinnedReleaseAuthorities,
        transport: T,
        clock: Option<fn() -> u64>,
    ) -> Result<Self, ClientError> {
        require_https_origin(&config.endpoint, &config.api_key)?;
        let (session, transport) = Session::connect(ConnectConfig {
            network,
            endpoint: config.endpoint,
            release: fallback_release,
            authorities,
            dynamic_policy: config.policy,
            transport,
            now_ms: clock,
        })?;
        Ok(Self {
            session,
            transport,
            api_key: Some(config.api_key),
        })
    }

    /// Connects to the unattested loopback testkit (`local-dev` only).
    /// The endpoint must be loopback HTTP.
    #[cfg(feature = "local-dev")]
    pub fn connect_local(endpoint: impl Into<String>, transport: T) -> Result<Self, ClientError> {
        let (session, transport) = local::connect(endpoint.into(), transport)?;
        Ok(Self {
            session,
            transport,
            api_key: None,
        })
    }

    /// The shielded address a sender pays `owner` at before that owner registers.
    pub fn address(&self, owner: &[u8; ADDRESS_LEN]) -> Result<ShieldedAddress, ClientError> {
        fetch_address(self, owner)
    }

    /// Keys for `signer`. Does not call `Decrypt`.
    pub fn keys<'a>(&'a self, signer: &'a dyn OwnerSigner) -> Result<ServiceKeys<'a>, ClientError> {
        open_keys(self, signer)
    }

    /// Keys for the grant's owner. `grantee` signs each later `Decrypt`.
    pub fn keys_for<'a>(
        &'a self,
        grantee: &'a dyn OwnerSigner,
        grant: &'a ViewGrant,
    ) -> Result<ServiceKeys<'a>, ClientError> {
        open_keys_for(self, grantee, grant)
    }
}

impl<T: Transport> ExchangeBackend for OperationsClient<T> {
    fn policy(&self) -> Result<ReleasePolicy, ClientError> {
        self.session.current_policy(&self.transport)
    }

    fn now_ms(&self) -> u64 {
        self.session.now_ms()
    }

    fn gate(&self) -> Result<(), ClientError> {
        self.session.require_current().map(|_| ())
    }

    fn response_overhead(&self) -> u64 {
        RESPONSE_ENVELOPE_SLACK + BOOT_PROOF_SLACK
    }

    fn post_operation(&self, body: &str, limit: usize) -> Result<Vec<u8>, ClientError> {
        let url = join(self.session.endpoint(), "/v1/decryption/operations");
        match &self.api_key {
            Some(api_key) => self.transport.post_with_api_key(&url, api_key, body, limit),
            None => self.transport.post(&url, body, limit),
        }
    }

    fn open_http(
        &self,
        body: &[u8],
    ) -> Result<(EncryptedResponse, Option<BootProof>), ClientError> {
        let text = std::str::from_utf8(body)
            .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
        let answer: OperationAnswer = parse_strict_json(text)?;
        let boot = match answer.boot_proof {
            Some(wire) => Some(decode_boot_proof(&wire)?),
            None if self.session.is_local_unattested() => None,
            None => return Err(TvcError::boot("decode").into()),
        };
        Ok((answer.response, boot))
    }

    fn check_reply(
        &self,
        proof: &AppProof,
        request_digest: &[u8; SHA256_LEN],
        encrypted_result: &[u8],
        request: &ServiceRequest,
        boot: Option<&BootProof>,
    ) -> Result<(), ClientError> {
        self.session
            .verify_reply_boot_cached(proof, boot, &self.transport)?;
        bind_operation_proof(proof, request_digest, encrypted_result, request)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBootProof {
    aws_attestation_doc_b64: String,
    ephemeral_public_key_hex: String,
    #[serde(default)]
    qos_manifest_envelope_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OperationAnswer {
    response: EncryptedResponse,
    boot_proof: Option<WireBootProof>,
}

fn decode_boot_proof(wire: &WireBootProof) -> Result<BootProof, TvcError> {
    let attestation = base64::engine::general_purpose::STANDARD
        .decode(wire.aws_attestation_doc_b64.as_bytes())
        .map_err(|_| TvcError::boot("decode"))?;
    let key =
        decode_lower_hex(&wire.ephemeral_public_key_hex).map_err(|_| TvcError::boot("decode"))?;
    let ephemeral_public_key: [u8; QOS_P256_PUBLIC_LEN] =
        key.try_into().map_err(|_| TvcError::boot("decode"))?;
    let manifest_envelope = base64::engine::general_purpose::STANDARD
        .decode(wire.qos_manifest_envelope_b64.as_bytes())
        .map_err(|_| TvcError::boot("decode"))?;
    Ok(BootProof {
        attestation,
        ephemeral_public_key,
        manifest_envelope,
    })
}

fn require_https_origin(endpoint: &str, api_key: &str) -> Result<(), ClientError> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| ClientError::InvalidServiceConfig)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
        || api_key.trim().is_empty()
        || reqwest::header::HeaderValue::from_str(api_key).is_err()
    {
        return Err(ClientError::InvalidServiceConfig);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/operations.rs"]
mod tests;
