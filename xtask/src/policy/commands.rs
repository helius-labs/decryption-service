//! CLI commands for the release-policy ceremony: `propose`, `sign`, `assemble`, and `verify`.

use std::env;
use std::fs;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use spr_decryption_wire::constants::default_policy_url;
use spr_decryption_wire::release::IdentityPcrs;
use spr_decryption_wire::types::{Network, ReleasePolicy, SignedReleasePolicy};
use zeroize::Zeroizing;

use super::ceremony::{
    assemble_signed_policy, build_policy_proposal, devnet_sign, sign_policy_proposal,
    verify_policy_document, AssembleInput, ExpiryTier, PolicyProposal, PolicyProposalInput,
    PolicySignatureFragment, VerifyPolicyInput, DAY_MS,
};
use super::store::{
    check_policy_accepts_deployment, load_mainnet_trust_file, load_optional_bundled_policy,
    load_policy_file, now_ms, DevnetReleasePin,
};
use crate::cli::{PolicyAssembleArgs, PolicyProposeArgs, PolicySignArgs, PolicyVerifyArgs};
use crate::config::{read_json, with_release_context, write_json, ReleaseContext};
use crate::deploy::live_deployment_id;
use crate::tools::Credentials;

const POLICY_CDN_S3_PREFIX: &str = "s3://zolana-proving-keys/decryption-policy";

fn policy_cdn_s3_uri(network: Network) -> String {
    format!("{POLICY_CDN_S3_PREFIX}/{network}.json")
}

pub(crate) fn sign_command(args: &PolicySignArgs) -> Result<()> {
    let proposal: PolicyProposal = read_json(&args.proposal)?;
    let secret_hex = Zeroizing::new(match (&args.secret_key_env, &args.secret_key_file) {
        (Some(var), None) => {
            env::var(var).with_context(|| format!("environment variable {var} is not set"))?
        }
        (None, Some(path)) => fs::read_to_string(path)
            .with_context(|| format!("read secret key file {}", path.display()))?,
        _ => anyhow::bail!("specify exactly one of --secret-key-env or --secret-key-file"),
    });
    let fragment = sign_policy_proposal(&proposal, &args.key_id, &secret_hex)?;
    let out = args
        .out
        .clone()
        .unwrap_or_else(|| Path::new(&format!("{}.sig.json", args.key_id)).to_path_buf());
    write_json(&out, &fragment)?;
    println!(
        "signed proposal digest {} as authority '{}'",
        proposal.digest, args.key_id
    );
    Ok(())
}

pub(crate) fn assemble_command(args: &PolicyAssembleArgs) -> Result<()> {
    let proposal: PolicyProposal = read_json(&args.proposal)?;
    ensure!(
        proposal.policy.network == Network::Mainnet,
        "policy assemble is for threshold-signed mainnet policies; use `policy propose --network devnet --devnet-sign` for devnet"
    );
    let trust = load_mainnet_trust_file()?;
    let mut fragments = Vec::with_capacity(args.signatures.len());
    for path in &args.signatures {
        fragments.push(read_json::<PolicySignatureFragment>(path)?);
    }

    let previous = match &args.previous_policy {
        Some(path) => Some(read_json::<SignedReleasePolicy>(path)?.policy),
        None => {
            let bundled = Path::new("client/sdk/releases/mainnet.json");
            if bundled.try_exists()? {
                read_json::<Option<SignedReleasePolicy>>(bundled)?.map(|s| s.policy)
            } else {
                None
            }
        }
    };

    let now = now_ms()?;
    let signed = assemble_signed_policy(AssembleInput {
        proposal: &proposal,
        fragments: &fragments,
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: previous.as_ref(),
        now_ms: now,
    })?;

    if args.verify_live {
        with_release_context(Network::Mainnet, |ctx| {
            ctx.verify_policy_against_live(&signed.policy)
        })?;
    }

    let out = args
        .out
        .clone()
        .unwrap_or_else(|| Path::new("mainnet-policy.json").to_path_buf());
    write_json(&out, &signed)?;
    if args.write_bundled_fallback {
        write_json(Path::new("client/sdk/releases/mainnet.json"), &signed)?;
    }
    println!(
        "assembled verified mainnet SignedReleasePolicy (revocationEpoch={}, minimumManifestNonce={}, allowedQosIdentityPcrs={})",
        signed.policy.revocation_epoch,
        signed.policy.minimum_manifest_nonce,
        signed.policy.allowed_qos_identity_pcrs.len()
    );
    println!(
        "Upload to the policy CDN:\n  aws s3 cp {} {} \\\n    --content-type application/json \\\n    --cache-control \"public, max-age=300\"\nCDN URL: {}",
        out.display(),
        policy_cdn_s3_uri(Network::Mainnet),
        default_policy_url(Network::Mainnet)
    );
    Ok(())
}

pub(crate) fn verify_command(args: &PolicyVerifyArgs) -> Result<()> {
    let trust = if args.network == Network::Mainnet {
        Some(load_mainnet_trust_file()?)
    } else {
        None
    };
    let loaded = load_policy_file(&args.policy, args.network, trust.as_ref())?;
    let previous = match &args.previous_policy {
        Some(path) => Some(
            load_policy_file(path, args.network, trust.as_ref())?
                .signed
                .policy,
        ),
        None => None,
    };
    let assessment = verify_policy_document(VerifyPolicyInput {
        signed: &loaded.signed,
        network: args.network,
        authorities: &loaded.authorities,
        trust: trust.as_ref(),
        previous: previous.as_ref(),
        now_ms: now_ms()?,
    })?;

    if args.verify_live {
        with_release_context(args.network, |ctx| {
            ctx.verify_policy_against_live(&loaded.signed.policy)
        })?;
    }

    let remaining_days = assessment.remaining_ms / DAY_MS;
    let status = match assessment.tier {
        ExpiryTier::Healthy => "OK",
        ExpiryTier::WarningUnder14Days => "WARNING (<14d remaining)",
        ExpiryTier::CriticalUnder7Days => "CRITICAL (<7d remaining)",
    };
    println!(
        "verified {} policy: revocationEpoch={}, minimumManifestNonce={}, pcrs={}, expires in {}d [{}]",
        args.network,
        loaded.signed.policy.revocation_epoch,
        loaded.signed.policy.minimum_manifest_nonce,
        loaded.signed.policy.allowed_qos_identity_pcrs.len(),
        remaining_days,
        status
    );
    Ok(())
}

impl ReleaseContext<'_> {
    fn verify_policy_against_live(&self, policy: &ReleasePolicy) -> Result<()> {
        let credentials = Credentials::load()?;
        let live_id = live_deployment_id(&self.app.app_id)?
            .context("no live deployment found for configured app")?;
        let approved = self.approved_live_deployment(&live_id, &credentials)?;
        check_policy_accepts_deployment(policy, &approved, &self.config.qos_identity_pcrs)?;
        let info = self.live_info()?;
        self.verify_live_attestation(&credentials, &info, &approved)
    }

    pub(crate) fn policy_propose(&self, args: &PolicyProposeArgs) -> Result<()> {
        let trust = (self.network() == Network::Mainnet)
            .then(|| self.production_trust())
            .transpose()?;
        let credentials = Credentials::load()?;
        let live_id = live_deployment_id(&self.app.app_id)?
            .context("no live deployment found; promote a deployment before proposing a policy")?;
        let approved = self.approved_live_deployment(&live_id, &credentials)?;
        let info = self.live_info()?;
        self.verify_live_attestation(&credentials, &info, &approved)?;

        let extra_qos_pcrs: Option<IdentityPcrs> =
            args.extra_qos_pcrs.as_deref().map(read_json).transpose()?;
        let previous = match &args.previous_policy {
            Some(path) => Some(
                load_policy_file(path, self.network(), trust.as_ref())?
                    .signed
                    .policy,
            ),
            None => load_optional_bundled_policy(self, trust.as_ref())?.map(|p| p.signed.policy),
        };

        let proposal = build_policy_proposal(PolicyProposalInput {
            network: self.network(),
            security_domain_id: self.app.security_domain_id,
            quorum_key_id: &self.app.quorum_key_id,
            quorum_key_epoch: self.app.quorum_key_epoch,
            turnkey_trust_root_id: &self.config.turnkey_trust_root_id,
            default_validity_days: self.config.policy_validity_days,
            current_qos_pcrs: self.config.qos_identity_pcrs,
            extra_qos_pcrs,
            approved: &approved,
            trust: trust.as_ref(),
            previous: previous.as_ref(),
            minimum_manifest_nonce: args.minimum_manifest_nonce,
            revocation_epoch: args.revocation_epoch,
            valid_days: args.valid_days,
            valid_from_ms: now_ms()?,
        })?;

        if args.devnet_sign {
            let (signed, authorities) = devnet_sign(proposal.policy)?;
            let out = args
                .out
                .clone()
                .unwrap_or_else(|| self.bundled_policy_path());
            write_json(
                &out,
                &DevnetReleasePin {
                    release_policy: signed,
                    release_authorities: authorities,
                },
            )?;
            println!("wrote devnet release pin to {}", out.display());
            println!(
                "Note: --devnet-sign generates a one-time authority keypair. Existing devnet clients\n\
                 stay on their bundled pin by default; if you also publish to the devnet CDN for\n\
                 monitors or explicit policyUrl callers, extract .releasePolicy:\n\
                   jq '.releasePolicy' {} > /tmp/devnet-signed-policy.json\n\
                   aws s3 cp /tmp/devnet-signed-policy.json {} \\\n\
                     --content-type application/json \\\n\
                     --cache-control \"public, max-age=300\"\n\
                 CDN URL: {}",
                out.display(),
                policy_cdn_s3_uri(Network::Devnet),
                default_policy_url(Network::Devnet)
            );
            return Ok(());
        }

        let out = args
            .out
            .clone()
            .unwrap_or_else(|| Path::new("policy-proposal.json").to_path_buf());
        write_json(&out, &proposal)?;
        println!("proposal digest: {}", proposal.digest);
        println!(
            "Next: each Release Authority signs {} with `cargo xtask policy sign {} --key-id <id> --secret-key-env <VAR>`",
            out.display(),
            out.display()
        );
        Ok(())
    }
}
