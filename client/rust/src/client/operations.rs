use spr_decryption_wire::protocol::{Network, ViewGrant, ADDRESS_LEN};
use spr_decryption_wire::trust::NetworkTrust;
use spr_keypair::ShieldedAddress;

use super::exchange::{fetch_address, ExchangeClient};
use super::keys::{grant_owner, ServiceKeys};
use crate::connection::{pinned_trust, require_https_origin, Session, Transport};
use crate::{ClientError, OwnerSigner};

/// `keys` and `decrypt` at `POST /v1/decryption/operations`. Each reply's Boot Proof is checked.
pub struct OperationsClient<T> {
    session: Session,
    transport: T,
    api_key: String,
}

impl<T: Transport> OperationsClient<T> {
    /// A client that trusts what is compiled in for `network`. `endpoint` is an HTTPS origin and
    /// `api_key` is sent as `x-api-key`. Sends nothing.
    pub fn connect(
        network: Network,
        endpoint: impl Into<String>,
        api_key: impl Into<String>,
        transport: T,
    ) -> Result<Self, ClientError> {
        Self::connect_with_trust(pinned_trust(network)?, endpoint, api_key, transport)
    }

    /// As [`Self::connect`], for a deployment whose trust is not compiled in.
    pub fn connect_with_trust(
        trust: NetworkTrust,
        endpoint: impl Into<String>,
        api_key: impl Into<String>,
        transport: T,
    ) -> Result<Self, ClientError> {
        let (endpoint, api_key) = (endpoint.into(), api_key.into());
        require_https_origin(&endpoint)?;
        if api_key.trim().is_empty() || reqwest::header::HeaderValue::from_str(&api_key).is_err() {
            return Err(ClientError::InvalidServiceConfig);
        }
        Ok(Self {
            session: Session::new(trust, endpoint)?,
            transport,
            api_key,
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
        let session = &self.session;
        let owner = grant_owner(grantee, grant, session.trust(), session.now_ms())?;
        let address = fetch_address(client, &owner)?;
        Ok(ServiceKeys::new(client, grantee, address, Some(grant)))
    }

    fn exchange_client(&self) -> ExchangeClient<'_> {
        ExchangeClient {
            session: &self.session,
            transport: &self.transport,
            api_key: Some(&self.api_key),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/operations.rs"]
mod tests;
