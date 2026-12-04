//! Live endpoint check for workspace operator tooling (`xtask`).

use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::protocol::{ServiceOperationRef, ServiceResult};
use spr_decryption_wire::trust::NetworkTrust;

use crate::client::exchange::{exchange, ExchangeClient};
use crate::connection::{require_https_origin, Session, Transport};
use crate::ClientError;

/// Ed25519 basepoint B (compressed Edwards Y, prime order l) — valid, on-curve, non-weak.
pub(crate) const PROBE_OWNER_ED25519: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Posts one `PublicKeys` probe to `POST <endpoint>/v1/decryption/operations` with no API key
/// and verifies the reply exactly as a client pinned to `trust` does: Boot Proof, App Proof, and
/// a result only the Quorum key holder could have produced. Returns the hash of the manifest
/// the replica runs, for the caller to compare with the deployment it expects.
pub fn verify_live_replica(
    endpoint: &str,
    trust: &NetworkTrust,
    transport: &dyn Transport,
) -> Result<[u8; SHA256_LEN], ClientError> {
    require_https_origin(endpoint)?;
    probe(
        &Session::new(trust.clone(), endpoint.to_owned())?,
        transport,
    )
}

pub(crate) fn probe(
    session: &Session,
    transport: &dyn Transport,
) -> Result<[u8; SHA256_LEN], ClientError> {
    let client = ExchangeClient {
        session,
        transport,
        api_key: None,
    };
    let address = bs58::encode(PROBE_OWNER_ED25519).into_string();
    match exchange(
        client,
        ServiceOperationRef::PublicKeys { address: &address },
        None,
    )? {
        (ServiceResult::PublicKeys { .. }, manifest_hash) => Ok(manifest_hash),
        _ => Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into()),
    }
}
