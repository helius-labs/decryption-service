//! Operator deploy and policy CLI argument validation and TVC profile tests (INV-21).

use std::fs;

use clap::Parser;

use crate::tools::Credentials;
use crate::Cli;

#[test]
fn cli_validates_inputs_for_all_operator_and_policy_commands() {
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
            "--approve",
            "--operator-id",
            "op-1",
            "--serial",
            "abcd",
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
            "promote",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--allow-bootstrap",
            "--policy",
            "mainnet.json",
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
        vec![
            "xtask",
            "devnet",
            "--commit",
            &sha,
            "--ready-timeout-secs",
            "0",
        ],
        vec![
            "xtask",
            "policy",
            "propose",
            "--network",
            "mainnet",
            "--devnet-sign",
        ],
        vec![
            "xtask",
            "policy",
            "propose",
            "--network",
            "mainnet",
            "--valid-days",
            "0",
        ],
        vec!["xtask", "policy", "sign", "proposal.json", "--key-id", "k1"],
        vec![
            "xtask",
            "policy",
            "sign",
            "proposal.json",
            "--key-id",
            "k1",
            "--secret-key-env",
            "K1",
            "--secret-key-file",
            "k1.hex",
        ],
        vec![
            "xtask",
            "policy",
            "sign",
            "proposal.json",
            "--key-id",
            "../escape",
            "--secret-key-env",
            "K1",
        ],
    ] {
        assert!(
            parse_ok(&bad).is_err(),
            "expected validation failure for {bad:?}"
        );
    }

    // Valid invocations across every operator & policy subcommand.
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
            "--serial",
            "1234",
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
            "promote",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-1",
            "--allow-bootstrap",
        ],
        vec![
            "xtask",
            "rollback",
            "--network",
            "mainnet",
            "--deploy-id",
            "dep-0",
        ],
        vec!["xtask", "devnet", "--commit", &sha, "--operator-id", "op-1"],
        vec![
            "xtask",
            "policy",
            "propose",
            "--network",
            "mainnet",
            "--minimum-manifest-nonce",
            "3",
            "--valid-days",
            "14",
            "--extra-qos-pcrs",
            "next-pcrs.json",
        ],
        vec![
            "xtask",
            "policy",
            "propose",
            "--network",
            "devnet",
            "--devnet-sign",
        ],
        vec![
            "xtask",
            "policy",
            "sign",
            "proposal.json",
            "--key-id",
            "release-1",
            "--secret-key-env",
            "AUTHORITY_1_KEY",
        ],
        vec![
            "xtask",
            "policy",
            "assemble",
            "proposal.json",
            "s1.json",
            "s2.json",
            "--write-bundled-fallback",
        ],
        vec![
            "xtask",
            "policy",
            "verify",
            "mainnet.json",
            "--network",
            "mainnet",
            "--verify-live",
        ],
    ] {
        parse_ok(&good).unwrap_or_else(|e| panic!("expected {good:?} to pass: {e}"));
    }
}

#[test]
fn tvc_uses_the_active_profile_and_ignores_nested_operator_ids() {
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
