use std::collections::HashSet;

use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::protocol::{KeyRecipient, Network, ViewGrant, MAX_KEY_RECIPIENTS};
use spr_decryption_wire::trust::NetworkTrust;

use super::exchange::{export_user_seed, fetch_encryption_keys, ExchangeClient};
use super::keys::{grant_owner, Recipient, SendKeys, ServiceKeys};
use crate::connection::{pinned_trust, require_https_origin, Session, Transport};
use crate::{ClientError, OwnerSigner, UserSeed};

/// The three operations at `POST /v1/decryption/operations`. Each reply's Boot Proof is checked.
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

    /// Keys to encrypt the UTXOs of one transaction to 1 to 16 recipients, none of which needs a
    /// shielded wallet. The same recipient may not appear twice with one tag.
    pub fn encryption_keys(&self, recipients: &[Recipient]) -> Result<SendKeys, ClientError> {
        let distinct: HashSet<_> = recipients.iter().collect();
        if recipients.is_empty()
            || recipients.len() > MAX_KEY_RECIPIENTS
            || distinct.len() != recipients.len()
        {
            return Err(TvcError::new(ErrorCode::InvalidRecipients).into());
        }
        let recipients: Vec<KeyRecipient> = recipients
            .iter()
            .map(|recipient| KeyRecipient {
                address: bs58::encode(recipient.address).into_string(),
                tag: recipient.tag,
            })
            .collect();
        let (issued, _) = fetch_encryption_keys(self.exchange_client(), &recipients)?;
        Ok(issued.into())
    }

    /// The seed of `owner`'s keys, for opening its UTXOs without the service. `owner` signs once.
    ///
    /// An export cannot be revoked: whoever holds the seed reads every UTXO sent to the address.
    pub fn export_user_seed(&self, owner: &dyn OwnerSigner) -> Result<UserSeed, ClientError> {
        export_user_seed(self.exchange_client(), owner)
    }

    /// Opens `signer`'s own UTXOs. Sends nothing; `signer` signs each later `Decrypt`.
    pub fn keys<'a>(&'a self, signer: &'a dyn OwnerSigner) -> ServiceKeys<'a> {
        ServiceKeys::new(self.exchange_client(), signer, signer.pubkey(), None)
    }

    /// Opens the UTXOs of the grant's owner. Sends nothing; `grantee` signs each later `Decrypt`.
    pub fn keys_for<'a>(
        &'a self,
        grantee: &'a dyn OwnerSigner,
        grant: &'a ViewGrant,
    ) -> Result<ServiceKeys<'a>, ClientError> {
        let session = &self.session;
        let owner = grant_owner(grantee, grant, session.trust(), session.now_ms())?;
        Ok(ServiceKeys::new(
            self.exchange_client(),
            grantee,
            owner,
            Some(grant),
        ))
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
