//! Inputs for the decrypt bench. Compiled only with the `bench` feature, which
//! the enclave binary does not enable.

use spr_decryption_wire::constants::API_VERSION;
use spr_decryption_wire::encoding::jcs_serialize;
use spr_decryption_wire::frame::{FrameDomain, FrameSecretKey, FRAME_PUBLIC_KEY_LEN};
use spr_decryption_wire::keys::{UserSeed, SEED_VERSION};
use spr_decryption_wire::protocol::{
    max_inner_len, DecryptItem, DecryptLabel, EncryptedRequest, ServiceOperation, ServiceRequest,
    OWNER_SIGNATURE_LEN, SALT_LEN, TAG_LEN,
};

use crate::ops::cipher::open_ciphertexts;
use crate::ops::envelope::open_envelope;

/// One transfer ciphertext, repeated `count` times, under the seed that opens it.
pub struct TransferBatch {
    user_seed: UserSeed,
    items: Vec<DecryptItem>,
}

impl TransferBatch {
    pub fn new(count: usize) -> Self {
        let user_seed = UserSeed {
            seed_version: SEED_VERSION,
            user_seed: [3; 32],
        };
        let (tag, salt) = ([2; TAG_LEN], [SEED_VERSION; SALT_LEN]);
        let item = DecryptItem {
            ciphertext: user_seed.utxo_key(&tag, &salt).encrypt(b"amount", &salt, 0),
            tag,
            salt,
            slot_index: 0,
            label: DecryptLabel::Transfer,
        };
        Self {
            user_seed,
            items: vec![item; count],
        }
    }

    pub fn open(&self) -> usize {
        open_ciphertexts(&self.user_seed, &self.items)
            .expect("bench open")
            .len()
    }
}

/// A request frame at the encrypted body cap.
pub struct MaxEnvelope {
    request_key: FrameSecretKey,
    body: Vec<u8>,
}

impl MaxEnvelope {
    pub fn page() -> Self {
        let request_key = FrameSecretKey::from_seed(&[7; 64]);
        let mut request = ServiceRequest {
            version: API_VERSION,
            client_response_public_key: vec![0x04; FRAME_PUBLIC_KEY_LEN],
            operation: ServiceOperation::Decrypt {
                signer: "1".repeat(44),
                signature: vec![0; OWNER_SIGNATURE_LEN],
                grant: None,
                items: vec![DecryptItem {
                    ciphertext: Vec::new(),
                    tag: [0; TAG_LEN],
                    salt: [0; SALT_LEN],
                    slot_index: 0,
                    label: DecryptLabel::Transfer,
                }],
            },
        };
        let base = jcs_serialize(&request).expect("bench request").len();
        let extra = max_inner_len().expect("inner cap").saturating_sub(base) / 2;
        let ServiceOperation::Decrypt { items, .. } = &mut request.operation else {
            unreachable!("bench request is a Decrypt");
        };
        items[0].ciphertext.extend(std::iter::repeat_n(0, extra));
        let plaintext = jcs_serialize(&request).expect("max request");
        let ciphertext = request_key
            .public_key()
            .seal(FrameDomain::Request, plaintext.as_bytes())
            .expect("bench envelope");
        let body = jcs_serialize(&EncryptedRequest { ciphertext }).expect("bench request");
        Self {
            request_key,
            body: body.into_bytes(),
        }
    }

    pub fn open(&self) -> usize {
        let (request, _digest) =
            open_envelope(&self.request_key, &self.body).expect("bench decrypt");
        match request.operation {
            ServiceOperation::Decrypt { items, .. } => items.len(),
            _ => 0,
        }
    }
}
