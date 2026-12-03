//! Direct enclave client posting to `POST /v1/operations` with an external [`BootProofs`] source.

use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::decryption_service::{ServiceRequest, ViewGrant, ADDRESS_LEN};
use spr_decryption_wire::encoding::{is_rfc8785, parse_strict_json};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::release::PinnedReleaseAuthorities;
use spr_decryption_wire::types::{
    AppProof, EncryptedResponse, Network, ReleasePolicy, SignedReleasePolicy,
};
use spr_keypair::ShieldedAddress;

use super::exchange::{
    bind_operation_proof, fetch_address, open_keys, open_keys_for, ExchangeBackend,
};
use super::keys::ServiceKeys;
use crate::attestation::{BootProof, DynamicPolicyConfig};
#[cfg(feature = "local-dev")]
use crate::connection::local;
use crate::connection::{
    join, verify_app_signature, BootProofs, ConnectConfig, Session, Transport,
};
use crate::{ClientError, OwnerSigner};

pub struct DecryptionClient<T, B> {
    session: Session<B>,
    transport: T,
}

impl<T: Transport, B: BootProofs> DecryptionClient<T, B> {
    pub fn connect(
        network: Network,
        endpoint: impl Into<String>,
        release: SignedReleasePolicy,
        authorities: PinnedReleaseAuthorities,
        transport: T,
        boot_proofs: B,
    ) -> Result<Self, ClientError> {
        let (session, transport) = Session::connect(ConnectConfig {
            network,
            endpoint: endpoint.into(),
            release: Some(release),
            authorities,
            dynamic_policy: None,
            transport,
            boot_proofs,
            now_ms: None,
        })?;
        Ok(Self { session, transport })
    }

    pub fn connect_dynamic(
        network: Network,
        endpoint: impl Into<String>,
        dynamic_policy: DynamicPolicyConfig,
        fallback_release: Option<SignedReleasePolicy>,
        authorities: PinnedReleaseAuthorities,
        transport: T,
        boot_proofs: B,
    ) -> Result<Self, ClientError> {
        let (session, transport) = Session::connect(ConnectConfig {
            network,
            endpoint: endpoint.into(),
            release: fallback_release,
            authorities,
            dynamic_policy: Some(dynamic_policy),
            transport,
            boot_proofs,
            now_ms: None,
        })?;
        Ok(Self { session, transport })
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

#[cfg(feature = "local-dev")]
impl<T: Transport> DecryptionClient<T, ()> {
    /// Connects to the unattested loopback testkit. The endpoint must be loopback HTTP.
    pub fn connect_local(endpoint: impl Into<String>, transport: T) -> Result<Self, ClientError> {
        let (session, transport) = local::connect(endpoint.into(), transport)?;
        Ok(Self { session, transport })
    }
}

impl<T: Transport, B: BootProofs> ExchangeBackend for DecryptionClient<T, B> {
    fn policy(&self) -> Result<ReleasePolicy, ClientError> {
        self.session.current_policy(&self.transport)
    }

    fn now_ms(&self) -> u64 {
        self.session.now_ms()
    }

    fn gate(&self) -> Result<(), ClientError> {
        self.session.require_current().map(|_| ())
    }

    fn post_operation(&self, body: &str, limit: usize) -> Result<Vec<u8>, ClientError> {
        self.transport.post(
            &join(self.session.endpoint(), "/v1/operations"),
            body,
            limit,
        )
    }

    fn open_http(
        &self,
        body: &[u8],
    ) -> Result<(EncryptedResponse, Option<BootProof>), ClientError> {
        let text = std::str::from_utf8(body)
            .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
        if !is_rfc8785(text) {
            return Err(TvcError::new(ErrorCode::InvalidCanonicalJson).into());
        }
        let response = parse_strict_json(text)?;
        Ok((response, None))
    }

    fn check_reply(
        &self,
        proof: &AppProof,
        request_digest: &[u8; SHA256_LEN],
        encrypted_result: &[u8],
        request: &ServiceRequest,
        _: Option<&BootProof>,
    ) -> Result<(), ClientError> {
        verify_app_signature(proof)?;
        self.session.verify_operation_key(proof, &self.transport)?;
        bind_operation_proof(proof, request_digest, encrypted_result, request)
    }
}
