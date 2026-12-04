//! Operator CLI argument validation, `release.json`, and TVC profile tests (INV-21).

use std::fs;

use clap::error::ErrorKind;
use clap::Parser;

use crate::cli::Cli;
use crate::config::{network_config, HostedOperator, ReleaseConfig};
use crate::tools::Credentials;
use spr_decryption_wire::protocol::Network;

#[test]
fn cli_validates_inputs_for_every_command() {
    let parse_ok = |argv: &[&str]| {
        Cli::try_parse_from(argv)
            .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"))
            .command
            .validate()
    };
    let sha = "1".repeat(40);
    let short_sha = "1".repeat(12);

    // Invalid invocations must fail closed in validation.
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
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--commit",
            &sha,
            "--approve",
            "--operator-id",
            "op-1",
            "--yes",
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
        vec![
            "xtask",
            "rollback",
            "--network",
            "mainnet",
            "--deploy-id",
            "   ",
        ],
        vec!["xtask", "devnet", "--commit", &short_sha],
        vec!["xtask", "trust", "mainnet", "--deploy-id", " "],
    ] {
        assert!(
            parse_ok(&bad).is_err(),
            "expected validation failure for {bad:?}"
        );
    }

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
        vec![
            "xtask",
            "rollback",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-0",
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
fn removed_flags_and_the_policy_subcommand_are_rejected() {
    let sha = "1".repeat(40);
    let promote = [
        "xtask",
        "promote",
        "--network",
        "devnet",
        "--deploy-id",
        "d",
    ];
    let devnet = ["xtask", "devnet", "--commit", &sha];
    let review = [&promote[..], &["--commit", &sha]].concat();
    let review = [&["xtask", "review"], &review[2..]].concat();
    for (base, removed) in [
        (&promote[..], &["--skip-set-live"][..]),
        (&promote[..], &["--allow-bootstrap"][..]),
        (&promote[..], &["--policy", "p.json"][..]),
        (&review[..], &["--policy", "p.json"][..]),
        (&devnet[..], &["--policy", "p.json"][..]),
        (&devnet[..], &["--api-key-env", "SPR_E2E_API_KEY"][..]),
        (&devnet[..], &["--ready-timeout-secs", "300"][..]),
    ] {
        // The base invocation parses, so the removed flag alone causes the rejection.
        assert!(Cli::try_parse_from(base).is_ok());
        let argv = [base, removed].concat();
        let Err(error) = Cli::try_parse_from(&argv) else {
            panic!("expected {argv:?} to be rejected");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{argv:?}");
    }
    let Err(error) = Cli::try_parse_from(["xtask", "policy", "verify", "p.json"]) else {
        panic!("expected the policy subcommand to be rejected");
    };
    assert_eq!(error.kind(), ErrorKind::InvalidSubcommand);
}

#[test]
fn tvc_profile_loader_reads_the_active_org_and_ignores_nested_operator_ids() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.json");
    fs::write(&key, r#"{"public_key":"unused","private_key":"unused"}"#).unwrap();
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
