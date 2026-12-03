//! Dynamic signed release-policy loading, compatibility gates, and offline signing ceremony.

mod ceremony;
mod commands;
mod store;

#[cfg(test)]
pub(crate) use ceremony::{
    assemble_signed_policy, build_policy_proposal, devnet_sign, sign_policy_proposal,
    verify_policy_document, AssembleInput, ExpiryTier, PolicyProposalInput,
    PolicySignatureFragment, VerifyPolicyInput, DAY_MS,
};
pub(crate) use commands::{assemble_command, sign_command, verify_command};
pub(crate) use store::{
    check_policy_accepts_deployment, load_mainnet_trust_file, load_verified_active_policy,
};
#[cfg(test)]
pub(crate) use store::{load_policy_file, DevnetReleasePin};
