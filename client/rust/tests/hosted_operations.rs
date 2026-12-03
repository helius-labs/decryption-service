//! Live hosted operations end-to-end test, ignored without SPR_E2E_* env vars (INV-13, INV-18, INV-28).

use std::sync::Mutex;

use ed25519_dalek::Signer;
use qos_p256::encrypt::P256EncryptPair;
use serde::Deserialize;
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::policy::{PinnedReleaseAuthorities, SignedReleasePolicy};
use spr_decryption_wire::protocol::{DecryptLabel, EncryptedResponse};
use spr_keypair::{random_salt, ShieldedAddress, ViewingKey};

use spr_decryption_client::{
    ClientError, OperationsClient, OperationsConfig, OwnerSigner, ReqwestTransport, Transport, Utxo,
};

struct Key(ed25519_dalek::SigningKey);

impl Key {
    fn from_seed(seed: u8) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }
}

impl OwnerSigner for Key {
    fn pubkey(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; 64], ClientError> {
        Ok(self.0.sign(message).to_bytes())
    }
}

fn one_utxo(address: &ShieldedAddress) -> (Utxo, Vec<u8>) {
    let sender = ViewingKey::new();
    let salt = random_salt();
    let plaintext = b"ten usdc".to_vec();
    let ciphertext = sender
        .encrypt_slot(&address.viewing_pubkey, &plaintext, salt, 0)
        .expect("encrypt one UTXO");
    let utxo = Utxo {
        ciphertext,
        ephemeral_viewing_public_key: *sender.pubkey().as_bytes(),
        salt: salt.to_vec(),
        slot_index: 0,
        label: DecryptLabel::Transfer,
    };
    (utxo, plaintext)
}

#[derive(Clone)]
struct Post {
    url: String,
    body: String,
    response: Vec<u8>,
}

struct Tape<T> {
    inner: T,
    posts: Mutex<Vec<Post>>,
}

impl<T> Tape<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            posts: Mutex::new(Vec::new()),
        }
    }

    fn posts(&self) -> Vec<Post> {
        self.posts.lock().expect("tape").clone()
    }

    fn record(&self, url: &str, body: &str, response: &[u8]) {
        self.posts.lock().expect("tape").push(Post {
            url: url.to_owned(),
            body: body.to_owned(),
            response: response.to_vec(),
        });
    }
}

impl<T: Transport> Transport for &Tape<T> {
    fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError> {
        self.inner.get(url, max_bytes)
    }

    fn post(&self, url: &str, body: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError> {
        let response = self.inner.post(url, body, max_bytes)?;
        self.record(url, body, &response);
        Ok(response)
    }

    fn post_with_api_key(
        &self,
        url: &str,
        api_key: &str,
        body: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ClientError> {
        let response = self
            .inner
            .post_with_api_key(url, api_key, body, max_bytes)?;
        self.record(url, body, &response);
        Ok(response)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pin {
    release_policy: SignedReleasePolicy,
    release_authorities: PinnedReleaseAuthorities,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OperationAnswer {
    response: EncryptedResponse,
}

fn encrypted_response(body: &[u8]) -> EncryptedResponse {
    let text = std::str::from_utf8(body).expect("utf-8 response");
    parse_strict_json::<OperationAnswer>(text)
        .expect("operation answer")
        .response
}

/// Sends the captured request again. The enclave seals each reply with a fresh nonce, so the
/// bytes differ, and a key that was not in the request cannot open either reply.
fn replay<T: Transport>(tape: &Tape<T>, post: &Post, api_key: &str) {
    let again = tape
        .inner
        .post_with_api_key(&post.url, api_key, &post.body, 16 * 1024 * 1024)
        .expect("replay");
    let first = encrypted_response(&post.response);
    let second = encrypted_response(&again);
    assert_eq!(first.request_id, second.request_id);
    let stranger = P256EncryptPair::generate();
    assert!(stranger.decrypt(&first.encrypted_result).is_err());
    assert!(stranger.decrypt(&second.encrypted_result).is_err());
}

#[test]
#[ignore = "needs SPR_E2E_ENDPOINT, an API key, and SPR_E2E_RELEASE_PIN"]
fn operations_open_one_utxo() {
    let endpoint = std::env::var("SPR_E2E_ENDPOINT").expect("SPR_E2E_ENDPOINT");
    let api_key = std::env::var("HELIUS_API_KEY")
        .or_else(|_| std::env::var("API_KEY"))
        .expect("HELIUS_API_KEY or API_KEY");
    let pin_path = std::env::var("SPR_E2E_RELEASE_PIN").expect("SPR_E2E_RELEASE_PIN");
    let pin: Pin =
        parse_strict_json(&std::fs::read_to_string(pin_path).expect("pin file")).expect("pin");
    let network = pin.release_policy.policy.network;
    let tape = Tape::new(ReqwestTransport::new().expect("client"));
    let client = OperationsClient::connect(
        network,
        OperationsConfig::new(endpoint, api_key.clone()),
        pin.release_policy,
        pin.release_authorities,
        &tape,
    )
    .expect("session");
    let owner = Key::from_seed(7);
    let other = Key::from_seed(8);
    let mut keys = client.keys(&owner).expect("keys");
    let (utxo, plaintext) = one_utxo(&keys.address());
    let opened = keys.decrypt(std::slice::from_ref(&utxo)).expect("decrypt");
    assert_eq!(opened, vec![plaintext.clone()]);

    let decrypt = tape
        .posts()
        .into_iter()
        .rfind(|post| post.url.ends_with("/v1/decryption/operations"))
        .expect("decrypt request");
    replay(&tape, &decrypt, &api_key);

    let mut other_keys = client.keys(&other).expect("other keys");
    let wrong = other_keys
        .decrypt(std::slice::from_ref(&utxo))
        .expect("other owner");
    assert_ne!(wrong, vec![plaintext]);
}
