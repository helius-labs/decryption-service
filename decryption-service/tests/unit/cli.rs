//! Enclave listen-address launch-argument tests (INV-01).

use clap::error::ErrorKind;
use clap::Parser as _;

use super::Cli;

const ARGS: [(&str, &str); 5] = [
    ("--host", "0.0.0.0"),
    ("--port", "3000"),
    ("--network", "devnet"),
    (
        "--security-domain-id",
        "1111111111111111111111111111111111111111111111111111111111111111",
    ),
    ("--release-id", "0123456789ab"),
];

fn parse(args: &[(&str, &str)]) -> Result<Cli, clap::Error> {
    let argv = args.iter().flat_map(|&(flag, value)| [flag, value]);
    Cli::try_parse_from(std::iter::once("tvc_app").chain(argv))
}

#[test]
fn launch_arguments_require_a_host_and_a_port() {
    let cli = parse(&ARGS).unwrap();
    assert_eq!(cli.host.to_string(), "0.0.0.0");
    assert_eq!(cli.port, 3000);

    // A missing --host or --port is refused (never defaults silently).
    for missing in ["--host", "--port"] {
        let args: Vec<_> = ARGS.into_iter().filter(|arg| arg.0 != missing).collect();
        let error = parse(&args).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        assert!(error.to_string().contains(missing), "{error}");
    }

    for invalid in [("--host", "localhost"), ("--host", ""), ("--port", "65536")] {
        let args = ARGS.map(|arg| if arg.0 == invalid.0 { invalid } else { arg });
        let error = parse(&args).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ValueValidation, "{invalid:?}");
    }

    let hash = "22".repeat(32);
    let args: Vec<_> = ARGS
        .into_iter()
        .chain([("--request-key-hash", hash.as_str())])
        .collect();
    assert_eq!(cli.release.request_key_hash, None);
    assert_eq!(
        parse(&args).unwrap().release.request_key_hash,
        Some([0x22; 32])
    );

    // The arguments a release no longer takes are refused, so an old manifest cannot start it.
    for removed in [
        ("--quorum-key-id", "quorum-test"),
        ("--quorum-key-epoch", "1"),
    ] {
        let args: Vec<_> = ARGS.into_iter().chain([removed]).collect();
        assert_eq!(parse(&args).unwrap_err().kind(), ErrorKind::UnknownArgument);
    }
}
