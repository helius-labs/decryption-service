use spr_decryption_wire::protocol::{
    accept_key_recipients, EncryptionKeys, KeyRecipient, Network, ViewGrant,
};
use spr_decryption_wire::trust::NetworkTrust;

use super::exchange::{export_user_seeds, fetch_encryption_keys, ExchangeClient};
use super::keys::{accept_grant, Recipient, ServiceKeys};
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
    pub fn encryption_keys(&self, recipients: &[Recipient]) -> Result<EncryptionKeys, ClientError> {
        let recipients: Vec<KeyRecipient> = recipients
            .iter()
            .map(|recipient| KeyRecipient {
                address: bs58::encode(recipient.address).into_string(),
                tag: recipient.tag,
            })
            .collect();
        accept_key_recipients(&recipients)?;
        fetch_encryption_keys(self.exchange_client(), &recipients).map(|(keys, _)| keys)
    }

    /// The seeds of `owner`'s keys, one per seed version, for opening its UTXOs without the
    /// service. `owner` signs once.
    ///
    /// An export cannot be revoked: whoever holds a seed reads every UTXO encrypted to the address
    /// under its version.
    pub fn export_user_seeds(&self, owner: &dyn OwnerSigner) -> Result<Vec<UserSeed>, ClientError> {
        export_user_seeds(self.exchange_client(), owner)
    }

    /// Opens `signer`'s own UTXOs. Sends nothing; `signer` signs each later `Decrypt`.
    pub fn keys<'a>(&'a self, signer: &'a dyn OwnerSigner) -> ServiceKeys<'a> {
        ServiceKeys::new(self.exchange_client(), signer, None)
    }

    /// Opens the UTXOs of the grant's owner. Sends nothing; `grantee` signs each later `Decrypt`.
    pub fn keys_for<'a>(
        &'a self,
        grantee: &'a dyn OwnerSigner,
        grant: &'a ViewGrant,
    ) -> Result<ServiceKeys<'a>, ClientError> {
        let session = &self.session;
        accept_grant(grantee, grant, session.trust(), session.now_ms())?;
        Ok(ServiceKeys::new(
            self.exchange_client(),
            grantee,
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
