//! Operator CLI argument validation, `release.json`, and TVC profile tests (INV-21).

use std::fs;

use clap::Parser;

use super::trust::{release, release_config};
use crate::cli::{Cli, Command};
use crate::config::{network_config, HostedOperator, ReleaseConfig};
use crate::tools::Credentials;
use spr_decryption_wire::protocol::Network;

#[test]
fn cli_validates_inputs_for_every_command() {
    let parse_ok = |argv: &[&str]| Cli::try_parse_from(argv).map(drop);
    let sha = "1".repeat(40);
    let short_sha = "1".repeat(12);

    // Invalid invocations must fail closed in parsing.
    for bad in [
        vec![
            "xtask",
            "stage",
            "--network",
            "mainnet",
            "--commit",
            &short_sha,
        ],
        vec![
            "xtask",
            "stage",
            "--network",
            "devnet",
            "--commit",
            &sha,
            "--deploy-id",
            "",
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &short_sha,
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "",
            "--commit",
            &sha,
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "devnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--yes",
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--approve",
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--provision",
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--approve",
            "--operator-id",
            "   ",
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--operator-id",
            "op-1",
        ],
        vec![
            "xtask",
            "promote",
            "--network",
            "mainnet",
            "--deploy-id",
            "",
        ],
        vec!["xtask", "devnet", "--commit", &short_sha],
        vec!["xtask", "trust", "mainnet", "--deploy-id", " "],
    ] {
        assert!(
            parse_ok(&bad).is_err(),
            "expected validation failure for {bad:?}"
        );
    }

    // `--yes` parses on any network; `review` refuses it on mainnet before contacting Turnkey.
    let yes_on_mainnet = [
        "xtask",
        "review",
        "--network",
        "mainnet",
        "--deploy-id",
        "dep-1",
        "--commit",
        &sha,
        "--approve",
        "--operator-id",
        "op-1",
        "--yes",
    ];
    let Command::Review(args) = Cli::try_parse_from(yes_on_mainnet).unwrap().command else {
        panic!("expected the review command");
    };
    let config = release_config();
    let error = release(&config, Network::Mainnet)
        .review(&args)
        .unwrap_err();
    assert!(error.to_string().contains("--yes is disabled on mainnet"));

    // Valid invocations across every subcommand.
    for good in [
        vec![
            "xtask",
            "stage",
            "--network",
            "mainnet",
            "--commit",
            &sha,
            "--reproduce",
        ],
        vec!["xtask", "stage", "--network", "devnet", "--commit", &sha],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--reproduce",
            "--approve",
            "--operator-id",
            "op-1",
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--provision",
            "--operator-id",
            "op-1",
        ],
        vec![
            "xtask",
            "review",
            "--network",
            "devnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--approve",
            "--provision",
            "--operator-id",
            "op-1",
            "--yes",
        ],
        vec![
            "xtask",
            "promote",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
        ],
        vec!["xtask", "devnet", "--commit", &sha],
        vec![
            "xtask",
            "devnet",
            "--commit",
            &sha,
            "--operator-id",
            "op-1",
            "--operator-id",
            "op-2",
        ],
        vec!["xtask", "trust", "devnet", "--deploy-id", "dep-1"],
    ] {
        parse_ok(&good).unwrap_or_else(|e| panic!("expected {good:?} to pass: {e}"));
    }
}

#[test]
fn tvc_profile_loader_reads_the_active_org_and_ignores_nested_operator_ids() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.json");
    fs::write(
        &key,
        format!(
            r#"{{"public_key":"{}","private_key":"{}"}}"#,
            "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "00".repeat(31) + "01"
        ),
    )
    .unwrap();
    fs::write(
        dir.path().join("tvc.config.toml"),
        format!(
            r#"
        active_org = "active.profile"
        [orgs.inactive]
        id = "other-org"
        [orgs."active.profile"]
        id = "active-org"
        api_key_path = {:?}
        [[orgs."active.profile".operators]]
        id = "operator"
    "#,
            key.to_str().unwrap()
        ),
    )
    .unwrap();
    assert_eq!(
        Credentials::profile(dir.path()).unwrap().organization_id,
        "active-org"
    );
}

#[test]
fn replicas_are_optional_bounded_per_network_and_sent_only_when_set() {
    let base: serde_json::Value =
        serde_json::from_str(include_str!("../../decryption-service/deploy/release.json")).unwrap();
    let with = |replicas: Option<u32>| -> ReleaseConfig {
        let mut value = base.clone();
        let app = value["networks"]["devnet"].as_object_mut().unwrap();
        match replicas {
            Some(replicas) => app.insert("replicas".into(), replicas.into()),
            None => app.remove("replicas"),
        };
        value["networks"]["mainnet"] = value["networks"]["devnet"].clone();
        serde_json::from_value(value).unwrap()
    };
    let accepted = |network, replicas| network_config(&with(replicas), network).is_ok();
    assert!(accepted(Network::Devnet, None));
    assert!(accepted(Network::Devnet, Some(1)));
    assert!(!accepted(Network::Devnet, Some(0)));
    assert!(accepted(Network::Mainnet, None));
    assert!(accepted(Network::Mainnet, Some(2)));
    assert!(!accepted(Network::Mainnet, Some(1)));

    let descriptor = |replicas| {
        let config = with(replicas);
        let context = crate::config::ReleaseContext {
            network: Network::Devnet,
            config: &config,
            app: &config.networks.devnet,
        };
        serde_json::to_value(context.deployment_descriptor("image", "release", "digest", None))
            .unwrap()
    };
    assert_eq!(descriptor(Some(1))["replicas"], 1);
    // Absent, so Turnkey applies its default.
    assert!(descriptor(None).get("replicas").is_none());
}

#[test]
fn hosted_operator_config_validates_thresholds_and_resolves_selectors() {
    let load = || -> ReleaseConfig {
        serde_json::from_str(include_str!("../../decryption-service/deploy/release.json")).unwrap()
    };
    let config = load();
    let devnet = network_config(&config, Network::Devnet).unwrap();
    assert_eq!(devnet.quorum_threshold, 2);
    assert_eq!(devnet.hosted_operators.len(), 3);

    // Default selection returns the first `quorum_threshold` hosted operator IDs.
    let defaults = devnet.resolve_operator_ids(&[]).unwrap();
    assert_eq!(
        defaults,
        vec![
            devnet.hosted_operators[0].operator_id.clone(),
            devnet.hosted_operators[1].operator_id.clone(),
        ]
    );

    // Explicit selectors resolve by either operator UUID or operator name.
    assert_eq!(
        devnet
            .resolve_operator_id(&devnet.hosted_operators[2].name)
            .unwrap(),
        devnet.hosted_operators[2].operator_id
    );
    assert_eq!(
        devnet
            .resolve_operator_ids(&[
                devnet.hosted_operators[0].name.clone(),
                devnet.hosted_operators[2].operator_id.clone(),
            ])
            .unwrap(),
        vec![
            devnet.hosted_operators[0].operator_id.clone(),
            devnet.hosted_operators[2].operator_id.clone(),
        ]
    );

    // Unknown, blank, repeated, and name+UUID duplicate selectors fail closed.
    assert!(devnet.resolve_operator_id("unknown-operator").is_err());
    assert!(devnet.resolve_operator_id(" ").is_err());
    let first = devnet.hosted_operators[0].name.clone();
    assert!(devnet
        .resolve_operator_ids(&[first.clone(), first])
        .is_err());
    assert!(devnet
        .resolve_operator_ids(&[
            devnet.hosted_operators[0].name.clone(),
            devnet.hosted_operators[0].operator_id.clone(),
        ])
        .is_err());

    // Invalid hosted-operator configs fail closed in `network_config`.
    let mut bad_threshold = load();
    bad_threshold.networks.devnet.quorum_threshold = 4;
    assert!(network_config(&bad_threshold, Network::Devnet).is_err());

    let mut dup_id = load();
    dup_id
        .networks
        .devnet
        .hosted_operators
        .push(HostedOperator {
            name: "decryption-service-devnet-operator-4".into(),
            operator_id: dup_id.networks.devnet.hosted_operators[0]
                .operator_id
                .clone(),
        });
    assert!(network_config(&dup_id, Network::Devnet).is_err());

    let mut mainnet_low_threshold = load();
    let mut mainnet_cfg = load().networks.devnet;
    mainnet_cfg.quorum_threshold = 1;
    mainnet_low_threshold.networks.mainnet = Some(mainnet_cfg);
    assert!(network_config(&mainnet_low_threshold, Network::Mainnet).is_err());
}
