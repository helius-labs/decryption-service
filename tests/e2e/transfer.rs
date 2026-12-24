//! A private SOL transfer to a Solana address with no shielded wallet, on chain, with the keys the
//! decryption service issues and SPR's `DecryptionServiceAes` output (INV-06, INV-13).
//!
//! `localnet` runs the chain, the indexer and the prover of `zolana dev start`, with a stand-in
//! for the enclave. `devnet` runs the same flow against the deployed enclave. Both are ignored by
//! default; `tests/README.md` says how to run them.

mod keys;
mod rpc;

use std::env;
use std::path::Path;

use anyhow::{anyhow, bail, ensure, Context, Result};
use borsh::BorshDeserialize;
use keys::{KeyService, LocalKeys, Owner};
use rpc::JsonRpc;
use solana_keypair::{read_keypair_file, Keypair};
use solana_signature::Signature;
use solana_signer::Signer;
use spr_client::prover::tee::{SignedTeePolicy, TeeNetwork};
use spr_client::{
    HistoryFilters, IndexerRpcConfig, ProofAuthority, ProofDataSource, Rpc, SprClient,
};
use spr_decryption_client::{
    Network, OperationsClient, OwnerSigner, Recipient, ReqwestTransport, SendKeys, Utxo,
};
use spr_event::{MessageData, OutputDataEncoding};
use spr_instruction::instruction::{AssetDeposit, Deposit, DepositAsset, Transact};
use spr_interface::pda;
use spr_keypair::v2::TxKey;
use spr_keypair::{
    NullifierKey, PublicKey, ShieldedAddress, ShieldedKeypair, SigningKey, ViewingKey,
};
use spr_transaction::instructions::transact::{ConfidentialTransaction, SppProofInputs};
use spr_transaction::serialization::confidential::ConfidentialOutputPlaintext;
use spr_transaction::serialization::confidential_aes::{
    ConfidentialAes, ConfidentialAesEncode, DecryptionServiceAes, DecryptionServiceAesEncode,
};
use spr_transaction::{
    decrypt_spendable, AssetRegistry, EncryptedScheme, Mint, OutputSlot, ShieldedTransaction,
    WalletUtxo,
};

const DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
const TREE: u16 = 0;
const FUNDING: u64 = 20_000_000;
const DEPOSIT: u64 = 3_000_000;
const SEND: u64 = 1_000_000;
/// The sender signs alone, so it is the first of the transaction's senders.
const SENDER_INDEX: u8 = 0;

type Client = SprClient<JsonRpc>;

#[test]
#[ignore = "needs the local network of `zolana dev start`"]
fn localnet_transfer_to_an_address_without_a_wallet() {
    let url = |name: &str, default: &str| env::var(name).unwrap_or_else(|_| default.into());
    let rpc = JsonRpc::new(url("ZOLANA_LOCALNET_URL", "http://127.0.0.1:8899")).unwrap();
    let payer = Keypair::new();
    rpc.airdrop(&payer.pubkey().to_string(), 10 * FUNDING)
        .expect("airdrop");
    let client = SprClient::from_urls(
        rpc,
        url("ZOLANA_INDEXER_URL", "http://127.0.0.1:8784"),
        url("ZOLANA_PROVER_URL", "http://127.0.0.1:3001"),
        None,
    )
    .unwrap()
    .with_proof_data_source(ProofDataSource::Client);
    transfer(&client, &LocalKeys, &payer).unwrap();
}

#[test]
#[ignore = "submits funded transactions to Solana devnet"]
fn devnet_transfer_to_an_address_without_a_wallet() {
    let api_key = env::var("HELIUS_API_KEY")
        .or_else(|_| env::var("API_KEY"))
        .expect("set HELIUS_API_KEY or API_KEY");
    let payer = env::var_os("SPR_E2E_PAYER").expect("set SPR_E2E_PAYER to a devnet keypair file");
    if let Err(error) = devnet(&api_key, Path::new(&payer)) {
        // The RPC and indexer URLs carry the key.
        panic!("{}", format!("{error:#}").replace(&api_key, "<redacted>"));
    }
}

fn devnet(api_key: &str, payer: &Path) -> Result<()> {
    let endpoint =
        env::var("SPR_E2E_ENDPOINT").unwrap_or_else(|_| "https://devnet.helius-rpc.com".into());
    // Before anything is spent: the network must be pinned.
    let service =
        OperationsClient::connect(Network::Devnet, endpoint, api_key, ReqwestTransport::new()?)?;
    let rpc = JsonRpc::new(format!("https://devnet.helius-rpc.com/?api-key={api_key}"))?;
    ensure!(
        rpc.genesis_hash()? == DEVNET_GENESIS,
        "expected Solana devnet"
    );
    let spr = format!("https://devnet.helius-rpc.com/v1/spr?api-key={api_key}");
    let client = SprClient::from_urls(
        rpc,
        &spr,
        spr.clone(),
        Some(SignedTeePolicy::for_network(TeeNetwork::Devnet)),
    )?
    .with_proof_data_source(ProofDataSource::Client);
    let payer = read_keypair_file(payer).map_err(|error| anyhow!("read the payer: {error}"))?;
    transfer(&client, &service, &payer)
}

fn transfer(client: &Client, service: &dyn KeyService, payer: &Keypair) -> Result<()> {
    let sender = Keypair::new();
    let sender_keys =
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(sender.secret_bytes()))?;
    let sender_address = sender_keys.shielded_address()?;
    let sender_tag = sender_address.confidential_view_tag()?;
    // The recipient is an ordinary Solana keypair. It never derives a shielded wallet.
    let recipient = Keypair::new();
    let recipient_owner = Owner::new(recipient.secret_bytes());
    let recipient_key = recipient_owner.pubkey();

    // 1. The sender deposits SOL into its own private balance.
    let funding =
        solana_system_interface::instruction::transfer(&payer.pubkey(), &sender.pubkey(), FUNDING);
    client
        .create_and_send_transaction(
            &[funding],
            payer.pubkey(),
            &[payer],
            client.compute_budget(),
        )
        .context("fund the sender")?;
    let deposit = Deposit {
        tree: pda::tree(TREE),
        depositor: sender.pubkey(),
        deposits: vec![AssetDeposit {
            asset: DepositAsset::Sol,
            view_tag: sender_tag,
            owner: sender_address.owner_hash()?,
            amount: DEPOSIT,
            memo: None,
        }],
    }
    .instruction()?;
    let deposited = client
        .create_and_send_transaction(
            &[deposit],
            sender.pubkey(),
            &[&sender],
            client.compute_budget(),
        )
        .context("deposit")?;
    println!("deposit: {deposited}");
    let note = own_note(client, &sender_keys, deposited, DEPOSIT)?;

    // 2. The service issues the keys of one transaction, and the sender pays the address.
    let issued = service.encryption_keys(Recipient {
        address: recipient_key,
        tag: sender_tag,
    })?;
    let recipient_address = service_address(&recipient_key, issued.keys[0].nullifier_public_key);
    let mut payment =
        ConfidentialTransaction::new(vec![note], sender.pubkey())?.with_output_tree_id(TREE)?;
    payment.transfer_sol(&recipient_address, SEND)?;
    let mut proof_inputs = payment.encrypt(&sender_keys)?;
    let sender_key = sender_tx_key(&sender_keys, &proof_inputs.first_nullifier()?)?;
    encrypt_with_aes(&mut proof_inputs, &recipient_key, &issued, &sender_key)?;
    let sent = submit(
        client,
        proof_inputs,
        &sender_keys,
        &sender,
        &[&sender],
        landed_slot(client, deposited)?,
    )
    .context("pay the recipient")?;
    println!("transfer: {sent}");

    // 3. The recipient finds the output by its own address and has the service decrypt it.
    let received = transaction_tagged(client, recipient_key, sent)?;
    ensure!(
        received.tx_viewing_pk.is_none(),
        "no output uses X25519, so no key is published"
    );
    let salt = received
        .salt
        .context("the transaction publishes its salt")?;
    ensure!(
        salt == issued.salt,
        "the published salt is not the service's"
    );
    let (slot_index, slot) = slot_of(&received, &recipient_key)?;
    let ciphertext = service_ciphertext(slot)?;
    let item = Utxo {
        ciphertext: ciphertext.clone(),
        tag: sender_tag,
        salt,
        slot_index,
    };
    let (plaintexts, nullifier_key) =
        service.decrypt(&recipient_owner, std::slice::from_ref(&item))?;
    ensure!(
        nullifier_key.pubkey()? == recipient_address.nullifier_pubkey,
        "the nullifier secret does not match the issued public key"
    );
    let incoming = verified_note(
        &plaintexts[0],
        &recipient_address,
        &nullifier_key,
        &received,
        slot_index,
    )?;
    ensure!(incoming.utxo.amount == SEND && incoming.utxo.asset == Mint::SOL);

    // Another owner's keys turn the same item into unrelated bytes.
    let (unrelated, other_key) = service.decrypt(
        &Owner::new(sender.secret_bytes()),
        std::slice::from_ref(&item),
    )?;
    ensure!(unrelated[0] != plaintexts[0]);
    ensure!(other_key.pubkey()? != nullifier_key.pubkey()?);

    // 4. The sender reads both of its outputs back without the service.
    let sent_output = DecryptionServiceAes::decode(&message(slot))?;
    ensure!(sent_output.sender_index == SENDER_INDEX);
    let wrapped = sent_output.utxo_key(&sender_key, salt, slot_index)?;
    ensure!(
        sent_output.decrypt(&wrapped, salt, slot_index)?
            == ConfidentialOutputPlaintext::deserialize(&plaintexts[0])?,
        "the sender does not recover what it sent"
    );
    let (change_index, change_slot) = slot_of(&received, &sender_tag)?;
    let change =
        ConfidentialAes::decode(&message(change_slot))?.decrypt(&sender_key, salt, change_index)?;
    verified_note(
        &change.serialize()?,
        &sender_address,
        &sender_keys.nullifier_key,
        &received,
        change_index,
    )?;
    ensure!(change.amount == DEPOSIT - SEND);

    // 5. With its exported seed, the recipient opens the UTXO without the service.
    let seed = service.export(&recipient_owner)?;
    ensure!(
        seed.utxo_key(&sender_tag, &salt)
            .decrypt(&ciphertext, &salt, slot_index)
            == plaintexts[0],
        "the exported seed opens something else"
    );
    ensure!(*seed.nullifier_secret() == *nullifier_key.secret());

    // 6. The recipient spends it. The sender only pays the fee and receives the SOL back.
    let mut spend =
        ConfidentialTransaction::new(vec![incoming], sender.pubkey())?.with_output_tree_id(TREE)?;
    spend.transfer_sol(&sender_address, SEND)?;
    let proof_inputs = spend.encrypt_with_viewing_key(&recipient_address, &ViewingKey::new())?;
    let spent = submit(
        client,
        proof_inputs,
        &nullifier_key,
        &sender,
        &[&sender, &recipient],
        received.slot,
    )
    .context("spend with the service's nullifier secret")?;
    println!("spend: {spent}");
    own_note(client, &sender_keys, spent, SEND)?;
    Ok(())
}

/// The recipient as SPR addresses it. The UTXO commits to the signing and nullifier keys only.
/// No output is encrypted to the viewing key, which such an address does not have.
fn service_address(owner: &[u8; 32], nullifier_pubkey: [u8; 32]) -> ShieldedAddress {
    ShieldedAddress {
        signing_pubkey: PublicKey::from_ed25519(owner),
        nullifier_pubkey,
        viewing_pubkey: ViewingKey::new().pubkey(),
    }
}

/// The key of the sender's own outputs in the transaction that spends `first_nullifier`.
fn sender_tx_key(sender: &ShieldedKeypair, first_nullifier: &[u8; 32]) -> Result<TxKey> {
    let tag = sender.signing_pubkey().confidential_view_tag()?;
    let v2 = sender.v2.as_ref().context("the sender has V2 keys")?;
    Ok(v2
        .view_root
        .pair_secret(&tag)?
        .tx_key(first_nullifier, &tag)?)
}

/// Replaces the X25519 ciphertexts SPR's builder wrote. It cannot write the AES outputs yet; the
/// ciphertexts are bound to the proof only through the external data hash, computed later.
fn encrypt_with_aes(
    transaction: &mut SppProofInputs,
    recipient: &[u8; 32],
    issued: &SendKeys,
    sender_key: &TxKey,
) -> Result<()> {
    let utxo_key = TxKey::from_bytes(issued.keys[0].utxo_key.as_bytes());
    let external = &mut transaction.external_data;
    for (index, output) in external.outputs.iter_mut().enumerate() {
        let utxo = &transaction.output_utxos[index];
        if utxo.owner_address.is_none() {
            continue; // Padding.
        }
        let plaintext = ConfidentialOutputPlaintext {
            asset_id: utxo.asset.asset_id,
            amount: utxo.amount,
            blinding: utxo.blinding,
            ring_program_id: utxo.ring_program_id,
            data: utxo.data.clone(),
        };
        let tag = external.resolved_owner_tags[index];
        let slot_index = u32::try_from(index)?;
        let encoded = if tag == *recipient {
            DecryptionServiceAes::encode_plaintext(
                &plaintext,
                tag,
                &DecryptionServiceAesEncode {
                    sender_index: SENDER_INDEX,
                    utxo_key: &utxo_key,
                    sender_key,
                    salt: issued.salt,
                    slot_index,
                },
            )?
        } else {
            ConfidentialAes::encode_plaintext(
                &plaintext,
                tag,
                &ConfidentialAesEncode {
                    sender_index: SENDER_INDEX,
                    tx_key: sender_key,
                    salt: issued.salt,
                    slot_index,
                },
            )?
        };
        output.data = Some(encoded.data);
    }
    external.salt = issued.salt;
    external.tx_viewing_pk = [0; 33];
    Ok(())
}

/// Proves, signs, sends and confirms. The owner of the inputs is the last signer.
fn submit(
    client: &Client,
    transaction: SppProofInputs,
    authority: &dyn ProofAuthority,
    payer: &Keypair,
    signers: &[&Keypair],
    indexed_slot: u64,
) -> Result<Signature> {
    let data = client
        .prove_transact(
            transaction,
            Some(IndexerRpcConfig::at_slot(indexed_slot)),
            authority,
        )
        .context("prove")?;
    let owner = signers.last().context("a transaction needs an owner")?;
    let instruction = Transact {
        payer: payer.pubkey(),
        input_trees: vec![pda::tree(TREE)],
        output_tree: pda::tree(TREE),
        owner_signers: vec![owner.pubkey()],
        interface_transfer_accounts: Vec::new(),
        data,
    }
    .instruction();
    let signers: Vec<&dyn Signer> = signers.iter().map(|&signer| signer as _).collect();
    Ok(client.create_and_send_transaction(
        &[instruction],
        payer.pubkey(),
        &signers,
        client.compute_budget(),
    )?)
}

fn landed_slot(client: &Client, signature: Signature) -> Result<u64> {
    let statuses = client.get_signature_statuses(vec![signature])?;
    let status = statuses
        .first()
        .and_then(Option::as_ref)
        .context("no status for a confirmed transaction")?;
    ensure!(status.status.is_ok(), "transaction {signature} failed");
    Ok(status.slot)
}

/// The transaction `signature`, as the indexer returns it to whoever asks for `tag`.
fn transaction_tagged(
    client: &Client,
    tag: [u8; 32],
    signature: Signature,
) -> Result<ShieldedTransaction> {
    let slot = landed_slot(client, signature)?;
    client
        .get_shielded_transactions_by_tags(
            vec![tag],
            None,
            Some(20),
            HistoryFilters::default(),
            Some(IndexerRpcConfig::at_slot(slot)),
        )?
        .data
        .into_iter()
        .flat_map(|item| item.events)
        .find(|transaction| transaction.tx_signature == signature)
        .with_context(|| format!("the indexer does not return {signature} by its tag"))
}

/// The one UTXO a regular SPR wallet finds in `signature`.
fn own_note(
    client: &Client,
    keys: &ShieldedKeypair,
    signature: Signature,
    amount: u64,
) -> Result<WalletUtxo> {
    let tag = keys.signing_pubkey().confidential_view_tag()?;
    let transaction = transaction_tagged(client, tag, signature)?;
    let found = decrypt_spendable(keys, &[transaction], &AssetRegistry::default())?;
    let notes: Vec<_> = found.utxos().collect();
    let [note] = notes[..] else {
        bail!("expected one UTXO in {signature}, found {}", notes.len());
    };
    ensure!(note.utxo.amount == amount && note.utxo.asset == Mint::SOL);
    Ok(note.clone())
}

fn slot_of<'a>(
    transaction: &'a ShieldedTransaction,
    tag: &[u8; 32],
) -> Result<(u32, &'a OutputSlot)> {
    let (index, slot) = transaction
        .output_slots
        .iter()
        .enumerate()
        .find(|(_, slot)| slot.view_tag == *tag)
        .context("no output carries the tag")?;
    Ok((u32::try_from(index)?, slot))
}

fn message(slot: &OutputSlot) -> MessageData {
    MessageData {
        view_tag: slot.view_tag,
        data: slot.payload.clone(),
    }
}

/// What `Decrypt` takes of a `DecryptionServiceAes` output:
/// `scheme || sender_index || encrypted_utxo_key[32] || ciphertext`, without the first three.
/// `DecryptionServiceAes` decodes the same layout but does not expose the ciphertext.
fn service_ciphertext(slot: &OutputSlot) -> Result<Vec<u8>> {
    let OutputDataEncoding::Encrypted(blob) = OutputDataEncoding::try_from_slice(&slot.payload)?
    else {
        bail!("the output is not encrypted");
    };
    ensure!(blob.first() == Some(&EncryptedScheme::DecryptionServiceAes.as_byte()));
    Ok(blob.get(34..).context("the output is truncated")?.to_vec())
}

/// The UTXO in `plaintext`, once its commitment is the one on chain.
fn verified_note(
    plaintext: &[u8],
    owner: &ShieldedAddress,
    nullifier_key: &NullifierKey,
    transaction: &ShieldedTransaction,
    slot_index: u32,
) -> Result<WalletUtxo> {
    let context = &transaction.output_slots[slot_index as usize].output_context;
    let utxo = ConfidentialOutputPlaintext::deserialize(plaintext)?
        .into_utxo(owner.signing_pubkey, &AssetRegistry::default())?;
    let utxo_hash = utxo.hash(&owner.nullifier_pubkey, &[0; 32], &[0; 32], context.tree_id)?;
    ensure!(
        utxo_hash == context.hash,
        "the plaintext does not match its commitment on chain"
    );
    Ok(WalletUtxo {
        nullifier: utxo.nullifier(&utxo_hash, nullifier_key)?,
        utxo,
        nullifier_pubkey: owner.nullifier_pubkey,
        utxo_hash,
        tree_id: context.tree_id,
        leaf_index: context.leaf_index,
        slot: transaction.slot,
        tx_signature: transaction.tx_signature,
        slot_index,
        ..WalletUtxo::dummy(context.tree_id)?
    })
}
