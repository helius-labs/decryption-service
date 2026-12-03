//! Attested client posting to `POST /v1/decryption/operations`.
//! Each reply carries the Boot Proof of the replica that signed it, checked with
//! the App Proof before the result opens.

use spr_decryption_wire::policy::{PinnedReleaseAuthorities, SignedReleasePolicy};
use spr_decryption_wire::protocol::{Network, ViewGrant, ADDRESS_LEN};
use spr_keypair::ShieldedAddress;

use super::exchange::{fetch_address, open_keys, open_keys_for, ExchangeClient};
use super::keys::ServiceKeys;
use crate::attestation::DynamicPolicyConfig;
#[cfg(test)]
use crate::connection::session::verify_reply_boot;
use crate::connection::{ConnectConfig, Session, Transport};
use crate::{ClientError, OwnerSigner};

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
    api_key: String,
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
            api_key: config.api_key,
        })
    }

    /// The shielded address a sender pays `owner` at before that owner registers.
    pub fn address(&self, owner: &[u8; ADDRESS_LEN]) -> Result<ShieldedAddress, ClientError> {
        fetch_address(self.exchange_client(), owner)
    }

    /// Keys for `signer`. Does not call `Decrypt`.
    pub fn keys<'a>(&'a self, signer: &'a dyn OwnerSigner) -> Result<ServiceKeys<'a>, ClientError> {
        open_keys(self.exchange_client(), signer)
    }

    /// Keys for the grant's owner. `grantee` signs each later `Decrypt`.
    pub fn keys_for<'a>(
        &'a self,
        grantee: &'a dyn OwnerSigner,
        grant: &'a ViewGrant,
    ) -> Result<ServiceKeys<'a>, ClientError> {
        open_keys_for(self.exchange_client(), grantee, grant)
    }

    pub(super) fn exchange_client(&self) -> ExchangeClient<'_> {
        ExchangeClient {
            session: &self.session,
            transport: &self.transport,
            api_key: &self.api_key,
        }
    }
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
