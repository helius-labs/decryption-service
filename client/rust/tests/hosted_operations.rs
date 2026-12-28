//! Live hosted devnet operations end-to-end test, ignored without `SPR_E2E_ENDPOINT` and an API
//! key (INV-05, INV-13, INV-18). The endpoint is verified against the compiled-in devnet trust.

use std::sync::Mutex;

use ed25519_dalek::Signer;
use serde::Deserialize;
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::frame::{FrameDomain, FrameSecretKey};
use spr_decryption_wire::protocol::{EncryptedResponse, Network};

use spr_decryption_client::{
    ClientError, OperationsClient, OwnerSigner, Recipient, ReqwestTransport, Transport, Utxo,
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

fn one_utxo<T: Transport>(client: &OperationsClient<T>, owner: &Key) -> (Utxo, Vec<u8>) {
    let recipient = Recipient {
        address: owner.pubkey(),
        tag: [1; 32],
    };
    let issued = client.encryption_keys(&[recipient]).expect("UTXO key");
    let plaintext = b"ten usdc".to_vec();
    let utxo = Utxo {
        ciphertext: issued.keys[0].utxo_key.encrypt(&plaintext, &issued.salt, 0),
        tag: recipient.tag,
        salt: issued.salt,
        slot_index: 0,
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
struct OperationAnswer {
    response: EncryptedResponse,
}

fn encrypted_response(body: &[u8]) -> EncryptedResponse {
    let text = std::str::from_utf8(body).expect("utf-8 response");
    parse_strict_json::<OperationAnswer>(text)
        .expect("operation answer")
        .response
}

/// Sends the captured request again. The enclave seals each reply under a fresh shared
/// secret, so the bytes differ, and a key that was not in the request cannot open either reply.
fn replay<T: Transport>(tape: &Tape<T>, post: &Post, api_key: &str) {
    let again = tape
        .inner
        .post_with_api_key(&post.url, api_key, &post.body, 16 * 1024 * 1024)
        .expect("replay");
    let first = encrypted_response(&post.response);
    let second = encrypted_response(&again);
    assert_ne!(first.encrypted_result, second.encrypted_result);
    let stranger = FrameSecretKey::generate();
    for reply in [first, second] {
        assert!(stranger
            .open(FrameDomain::Response, &reply.encrypted_result)
            .is_none());
    }
}

#[test]
#[ignore = "needs SPR_E2E_ENDPOINT and an API key"]
fn operations_open_one_utxo() {
    let endpoint = std::env::var("SPR_E2E_ENDPOINT").expect("SPR_E2E_ENDPOINT");
    let api_key = std::env::var("HELIUS_API_KEY")
        .or_else(|_| std::env::var("API_KEY"))
        .expect("HELIUS_API_KEY or API_KEY");
    let tape = Tape::new(ReqwestTransport::new().expect("client"));
    let client = OperationsClient::connect(Network::Devnet, endpoint, api_key.clone(), &tape)
        .expect("devnet trust");
    let owner = Key::from_seed(7);
    let other = Key::from_seed(8);
    let mut keys = client.keys(&owner);
    let (utxo, plaintext) = one_utxo(&client, &owner);
    let opened = keys.decrypt(std::slice::from_ref(&utxo)).expect("decrypt");
    assert_eq!(opened, vec![plaintext.clone()]);

    let decrypt = tape
        .posts()
        .into_iter()
        .rfind(|post| post.url.ends_with("/v1/decryption/operations"))
        .expect("decrypt request");
    replay(&tape, &decrypt, &api_key);

    let mut other_keys = client.keys(&other);
    let wrong = other_keys
        .decrypt(std::slice::from_ref(&utxo))
        .expect("other owner");
    assert_ne!(wrong, vec![plaintext.clone()]);

    let seeds = client.export_user_seeds(&owner).expect("export");
    let [seed] = seeds.as_slice() else {
        panic!("one seed version, got {seeds:?}");
    };
    let own_key = seed.utxo_key(&utxo.tag, &utxo.salt);
    assert_eq!(own_key.decrypt(&utxo.ciphertext, &utxo.salt, 0), plaintext);
    assert_eq!(
        [seed.nullifier_secret()],
        keys.nullifier_secrets()
            .expect("nullifier secrets")
            .as_slice()
    );
}
