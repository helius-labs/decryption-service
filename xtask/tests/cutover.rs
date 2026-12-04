//! `promote` and `rollback` gating and ordering against recorded Turnkey effects (INV-21).

use std::cell::RefCell;
use std::time::Duration;

use anyhow::Result;
use spr_decryption_wire::encoding::decode_lower_hex_array;
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::NetworkTrust;

use super::trust::{approved_for, devnet_trust, release, release_config};
use crate::deploy::cutover::CutoverOps;
use crate::deploy::manifest::Approved;

/// Records every external effect in call order; `set-live` is the only write.
struct FakeTurnkey {
    live: Option<&'static str>,
    ready: bool,
    approved: Approved,
    trust: Option<NetworkTrust>,
    /// Manifest hash the live replica reports; `None` when its reply does not verify.
    replica_manifest: Option<String>,
    calls: RefCell<Vec<String>>,
}

impl FakeTurnkey {
    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    fn log(&self, call: String) {
        self.calls.borrow_mut().push(call);
    }
}

impl CutoverOps for FakeTurnkey {
    const LIVE_CHECK_WINDOW: Duration = Duration::ZERO;

    fn live_deployment_id(&self) -> Result<Option<String>> {
        self.log("live-id".into());
        Ok(self.live.map(str::to_owned))
    }

    fn deployment_status(&self, deploy_id: &str) -> Result<(bool, String)> {
        self.log(format!("status {deploy_id}"));
        Ok((self.ready, "1/3 replicas ready".into()))
    }

    fn approved_deployment(&self, deploy_id: &str) -> Result<Approved> {
        self.log(format!("approved {deploy_id}"));
        Ok(self.approved.clone())
    }

    fn trust(&self) -> Result<Option<NetworkTrust>> {
        self.log("trust".into());
        Ok(self.trust.clone())
    }

    fn set_live_deployment(&self, deploy_id: &str) -> Result<()> {
        self.log(format!("set-live {deploy_id}"));
        Ok(())
    }

    fn live_manifest_hash(&self, trust: &NetworkTrust) -> Result<[u8; 32]> {
        self.log("live-check".into());
        assert_eq!(Some(trust), self.trust.as_ref());
        let hash = self
            .replica_manifest
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("live replica did not verify"))?;
        Ok(decode_lower_hex_array(hash)?)
    }
}

/// A READY, non-live target that matches the pinned trust and is what the replica runs.
fn accepted_target() -> FakeTurnkey {
    let trust = devnet_trust();
    let approved = approved_for(&trust);
    FakeTurnkey {
        live: Some("dep-live"),
        ready: true,
        replica_manifest: Some(approved.manifest_digest.clone()),
        approved,
        trust: Some(trust),
        calls: RefCell::default(),
    }
}

/// The same target approved by a manifest set the pinned trust does not name.
fn unpinned_target() -> FakeTurnkey {
    let mut turnkey = accepted_target();
    turnkey.approved.manifest_set.threshold = 3;
    turnkey
}

fn unpinned_network() -> FakeTurnkey {
    FakeTurnkey {
        trust: None,
        ..accepted_target()
    }
}

fn wrote_live(turnkey: &FakeTurnkey) -> bool {
    turnkey.calls().iter().any(|c| c.starts_with("set-live"))
}

#[test]
fn rollback_checks_trust_then_ready_before_set_live_and_verifies_after() {
    let config = release_config();
    let turnkey = accepted_target();
    release(&config, Network::Devnet)
        .rollback_with(&turnkey, "dep-old")
        .unwrap();
    assert_eq!(
        turnkey.calls(),
        [
            "live-id",
            "approved dep-old",
            "trust",
            "status dep-old",
            "set-live dep-old",
            "live-check",
        ]
    );
}

#[test]
fn rollback_to_a_target_that_is_not_ready_never_sets_live() {
    let config = release_config();
    let turnkey = FakeTurnkey {
        ready: false,
        ..accepted_target()
    };
    let error = release(&config, Network::Devnet)
        .rollback_with(&turnkey, "dep-old")
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("rollback target dep-old is not READY (status: 1/3 replicas ready)"));
    assert_eq!(turnkey.calls().last().unwrap(), "status dep-old");
    assert!(!wrote_live(&turnkey));
}

#[test]
fn rollback_to_the_already_live_target_skips_set_live_but_still_gates_and_verifies() {
    let config = release_config();
    let turnkey = FakeTurnkey {
        // Not READY: re-verifying the live deployment must not depend on a status read.
        ready: false,
        ..accepted_target()
    };
    release(&config, Network::Devnet)
        .rollback_with(&turnkey, "dep-live")
        .unwrap();
    assert_eq!(
        turnkey.calls(),
        ["live-id", "approved dep-live", "trust", "live-check"]
    );

    let unpinned = unpinned_target();
    assert!(release(&config, Network::Devnet)
        .rollback_with(&unpinned, "dep-live")
        .is_err());
    assert!(!unpinned.calls().contains(&"live-check".to_owned()));
}

#[test]
fn rollback_to_a_target_the_pinned_trust_rejects_aborts_before_cutover() {
    let config = release_config();
    let turnkey = unpinned_target();
    let error = release(&config, Network::Devnet)
        .rollback_with(&turnkey, "dep-old")
        .unwrap_err();
    assert!(error.to_string().contains("deployment manifestSet differs"));
    assert_eq!(turnkey.calls(), ["live-id", "approved dep-old", "trust"]);
}

#[test]
fn rollback_fails_when_the_live_replica_does_not_verify_or_runs_another_manifest() {
    let config = release_config();
    for (replica_manifest, expected) in [
        (None, "live replica did not verify"),
        (Some("33".repeat(32)), "live replica runs manifest 3333"),
    ] {
        let turnkey = FakeTurnkey {
            replica_manifest,
            ..accepted_target()
        };
        let error = release(&config, Network::Devnet)
            .rollback_with(&turnkey, "dep-old")
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        assert_eq!(turnkey.calls().last().unwrap(), "live-check");
    }
}

#[test]
fn promote_checks_ready_then_trust_before_set_live_and_verifies_after() {
    let config = release_config();
    let turnkey = accepted_target();
    release(&config, Network::Devnet)
        .promote_with(&turnkey, "dep-new")
        .unwrap();
    assert_eq!(
        turnkey.calls(),
        [
            "live-id",
            "status dep-new",
            "approved dep-new",
            "trust",
            "set-live dep-new",
            "live-check",
        ]
    );
}

#[test]
fn promote_of_a_candidate_that_is_not_ready_never_sets_live() {
    let config = release_config();
    let turnkey = FakeTurnkey {
        ready: false,
        ..accepted_target()
    };
    let error = release(&config, Network::Devnet)
        .promote_with(&turnkey, "dep-new")
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("deployment dep-new is not READY (status: 1/3 replicas ready)"));
    assert_eq!(turnkey.calls(), ["live-id", "status dep-new"]);
}

#[test]
fn promote_of_a_candidate_the_pinned_trust_rejects_never_sets_live() {
    let config = release_config();
    let turnkey = unpinned_target();
    let error = release(&config, Network::Devnet)
        .promote_with(&turnkey, "dep-new")
        .unwrap_err();
    assert!(error.to_string().contains("deployment manifestSet differs"));
    assert_eq!(
        turnkey.calls(),
        ["live-id", "status dep-new", "approved dep-new", "trust"]
    );
}

#[test]
fn without_a_pinned_trust_the_gate_and_live_check_are_skipped_and_cutover_proceeds() {
    let config = release_config();
    for network in [Network::Devnet, Network::Mainnet] {
        // A deployment no trust could match and a replica that would not verify: neither is consulted.
        let promoted = FakeTurnkey {
            replica_manifest: None,
            ..unpinned_network()
        };
        release(&config, network)
            .promote_with(&promoted, "dep-new")
            .unwrap();
        assert_eq!(promoted.calls()[3..], ["trust", "set-live dep-new"]);

        let rolled_back = unpinned_network();
        release(&config, network)
            .rollback_with(&rolled_back, "dep-old")
            .unwrap();
        assert_eq!(
            rolled_back.calls()[2..],
            ["trust", "status dep-old", "set-live dep-old"]
        );
    }
}

#[test]
fn promote_of_the_already_live_deployment_skips_set_live_but_still_gates_and_verifies() {
    let config = release_config();
    let turnkey = FakeTurnkey {
        ready: false,
        ..accepted_target()
    };
    release(&config, Network::Devnet)
        .promote_with(&turnkey, "dep-live")
        .unwrap();
    assert_eq!(
        turnkey.calls(),
        ["live-id", "approved dep-live", "trust", "live-check"]
    );

    let unpinned = unpinned_target();
    assert!(release(&config, Network::Devnet)
        .promote_with(&unpinned, "dep-live")
        .is_err());
    assert!(!unpinned.calls().contains(&"live-check".to_owned()));
}

#[test]
fn promote_reports_the_rollback_target_when_the_live_replica_runs_another_manifest() {
    let config = release_config();
    let turnkey = FakeTurnkey {
        replica_manifest: Some("33".repeat(32)),
        ..accepted_target()
    };
    let error = release(&config, Network::Devnet)
        .promote_with(&turnkey, "dep-new")
        .unwrap_err()
        .to_string();
    assert!(error.contains("post-cutover verification failed: live replica runs manifest 3333"));
    assert!(error.contains("cargo xtask rollback --network devnet --deploy-id dep-live"));
    assert!(wrote_live(&turnkey));
}
