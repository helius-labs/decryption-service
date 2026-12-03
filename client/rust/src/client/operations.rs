use spr_decryption_wire::policy::{PinnedReleaseAuthorities, SignedReleasePolicy};
use spr_decryption_wire::protocol::{Network, ViewGrant, ADDRESS_LEN};
use spr_keypair::ShieldedAddress;

use super::exchange::{fetch_address, ExchangeClient};
use super::keys::{grant_owner, ServiceKeys};
use crate::connection::DynamicPolicyConfig;
use crate::connection::{require_https_origin, ConnectConfig, Session, Transport};
use crate::{ClientError, OwnerSigner};

/// HTTPS origin, API key sent as `x-api-key`, and optional static CDN policy source.
pub struct OperationsConfig {
    pub endpoint: String,
    pub api_key: String,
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
        config
            .policy
            .get_or_insert_with(|| DynamicPolicyConfig::for_network(network));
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
        require_https_origin(&config.endpoint)?;
        if config.api_key.trim().is_empty()
            || reqwest::header::HeaderValue::from_str(&config.api_key).is_err()
        {
            return Err(ClientError::InvalidServiceConfig);
        }
        let session = Session::connect(ConnectConfig {
            network,
            endpoint: config.endpoint,
            release: fallback_release,
            authorities,
            dynamic_policy: config.policy,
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
        let client = self.exchange_client();
        let address = fetch_address(client, &signer.pubkey())?;
        Ok(ServiceKeys::new(client, signer, address, None))
    }

    /// Keys for the grant's owner. `grantee` signs each later `Decrypt`.
    pub fn keys_for<'a>(
        &'a self,
        grantee: &'a dyn OwnerSigner,
        grant: &'a ViewGrant,
    ) -> Result<ServiceKeys<'a>, ClientError> {
        let client = self.exchange_client();
        let policy = client.session.current_policy(client.transport)?;
        let owner = grant_owner(grantee, grant, &policy, client.session.now_ms())?;
        let address = fetch_address(client, &owner)?;
        Ok(ServiceKeys::new(client, grantee, address, Some(grant)))
    }

    pub(super) fn exchange_client(&self) -> ExchangeClient<'_> {
        ExchangeClient {
            session: &self.session,
            transport: &self.transport,
            api_key: &self.api_key,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/operations.rs"]
mod tests;
