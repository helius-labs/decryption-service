//! Turnkey enclave deployment workflows: image provenance, TVC operations,
//! manifest verification, and stage/review/promote/rollback/devnet commands.

mod commands;
mod image;
mod manifest;
mod tvc;

#[cfg(test)]
pub(crate) use commands::{confirm_operator_approval, format_review_diff, rollback_hint};
#[cfg(test)]
pub(crate) use image::{
    image_digest, normalize_deployment_image, parse_repo_digest, provenance_command,
};
pub(crate) use manifest::{Approved, OPERATIONS};
#[cfg(test)]
pub(crate) use manifest::{DeploymentSummary, TurnkeyDeployment};
pub(crate) use tvc::live_deployment_id;
#[cfg(test)]
pub(crate) use tvc::{
    check_candidate_nonce, expected_pivot_args, is_retryable_tvc_error, parse_deployment_ready,
    parse_manifest_approval_outcome,
};
