//! The Solana JSON-RPC methods the test needs. SPR's own `SolanaRpc` cannot be built next to the
//! decryption client: `qos_core` pins `libc =0.2.174`, and `solana-rpc-client` needs a newer one.

use std::str::FromStr;
use std::thread::sleep;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::blocking::Client;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use solana_commitment_config::CommitmentConfig;
use solana_hash::Hash;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_status_client_types::TransactionStatus;
use spr_client::{ClientError, Rpc};

const CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(500);

pub struct JsonRpc {
    url: String,
    http: Client,
}

impl JsonRpc {
    pub fn new(url: String) -> Result<Self, ClientError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| ClientError::Rpc(error.to_string()))?;
        Ok(Self { url, http })
    }

    pub fn genesis_hash(&self) -> Result<String, ClientError> {
        self.call("getGenesisHash", json!([]))
    }

    pub fn airdrop(&self, address: &str, lamports: u64) -> Result<Signature, ClientError> {
        let signature: String = self.call("requestAirdrop", json!([address, lamports]))?;
        self.confirm(parse(&signature)?)
    }

    fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, ClientError> {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        // The URL may carry an API key, so it stays out of the error.
        let failed = |error: reqwest::Error| rpc_error(method, error.without_url());
        let mut response: Value = self
            .http
            .post(&self.url)
            .json(&request)
            .send()
            .and_then(|response| response.json())
            .map_err(failed)?;
        if let Some(error) = response.get("error") {
            return Err(rpc_error(method, error));
        }
        serde_json::from_value(response["result"].take()).map_err(|error| rpc_error(method, error))
    }

    fn confirm(&self, signature: Signature) -> Result<Signature, ClientError> {
        let started = Instant::now();
        while started.elapsed() < CONFIRMATION_TIMEOUT {
            if let Some(status) = self
                .get_signature_statuses(vec![signature])?
                .pop()
                .flatten()
            {
                if let Some(error) = &status.err {
                    return Err(ClientError::Rpc(format!("{signature} failed: {error}")));
                }
                if status.satisfies_commitment(CommitmentConfig::confirmed()) {
                    return Ok(signature);
                }
            }
            sleep(POLL_INTERVAL);
        }
        Err(ClientError::Rpc(format!("{signature} was not confirmed")))
    }
}

impl Rpc for JsonRpc {
    fn get_latest_blockhash(&self) -> Result<(Hash, u64), ClientError> {
        let result: Value =
            self.call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
        let value = &result["value"];
        let blockhash = value["blockhash"].as_str().unwrap_or_default();
        let height = value["lastValidBlockHeight"].as_u64().unwrap_or_default();
        Ok((parse(blockhash)?, height))
    }

    fn get_slot(&self) -> Result<u64, ClientError> {
        self.call("getSlot", json!([{"commitment": "confirmed"}]))
    }

    fn get_signature_statuses(
        &self,
        signatures: Vec<Signature>,
    ) -> Result<Vec<Option<TransactionStatus>>, ClientError> {
        let signatures: Vec<_> = signatures.iter().map(ToString::to_string).collect();
        let mut result: Value = self.call("getSignatureStatuses", json!([signatures]))?;
        serde_json::from_value(result["value"].take())
            .map_err(|error| rpc_error("getSignatureStatuses", error))
    }

    fn process_transaction(
        &self,
        transaction: VersionedTransaction,
    ) -> Result<Signature, ClientError> {
        let bytes = wincode::serialize(&transaction)
            .map_err(|error| rpc_error("sendTransaction", error))?;
        let signature: String = self.call(
            "sendTransaction",
            json!([
                STANDARD.encode(bytes),
                {"encoding": "base64", "preflightCommitment": "confirmed"}
            ]),
        )?;
        self.confirm(parse(&signature)?)
    }
}

fn rpc_error(method: &str, error: impl std::fmt::Display) -> ClientError {
    ClientError::Rpc(format!("{method}: {error}"))
}

fn parse<T: FromStr>(value: &str) -> Result<T, ClientError> {
    value
        .parse()
        .map_err(|_| ClientError::Rpc(format!("unexpected value {value:?}")))
}
