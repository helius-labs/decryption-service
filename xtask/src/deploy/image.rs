use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{ensure, Context, Result};
use spr_decryption_wire::protocol::Network;

use super::tvc::PIVOT_PATH;
use crate::config::{
    lower_hex, validate_commit, ReleaseContext, SHA256_HEX_LEN, SHORT_SHA_HEX_LEN,
};
use crate::tools::{capture, run, run_interactive};

pub(super) fn release_label(commit: &str) -> Result<&str> {
    validate_commit(commit)?;
    Ok(&commit[..SHORT_SHA_HEX_LEN])
}

/// Validates a network-agnostic published image reference `<repository>:<12-hex-sha>@sha256:<digest>`
/// and optionally binds the tag to a reviewed 40-hex `source_commit`.
pub(crate) fn image_digest<'a>(
    image: &'a str,
    repository: &str,
    source_commit: Option<&str>,
) -> Result<&'a str> {
    let (tag, digest) = image
        .split_once("@sha256:")
        .context("image needs an immutable SHA-256 digest")?;
    let prefix = format!("{repository}:");
    let suffix = tag
        .strip_prefix(&prefix)
        .context("image must belong to the release repository")?;
    ensure!(
        lower_hex(digest, SHA256_HEX_LEN) && lower_hex(suffix, SHORT_SHA_HEX_LEN),
        "image needs a 12-character commit tag and a lowercase SHA-256 digest"
    );
    if let Some(commit) = source_commit {
        ensure!(
            release_label(commit)? == suffix,
            "image tag must name the reviewed source commit"
        );
    }
    Ok(digest)
}

/// Resolves a Turnkey deployment's immutable `containerUrl` (either tagged `<repo>:<sha12>@sha256:<digest>`
/// or canonical digest-only `<repo>@sha256:<digest>`) into the tagged immutable reference for `commit`,
/// avoiding any mutable tag lookup when the deployment already specifies a digest.
pub(crate) fn normalize_deployment_image(
    container_url: &str,
    repository: &str,
    commit: &str,
) -> Option<String> {
    let label = release_label(commit).ok()?;
    if image_digest(container_url, repository, Some(commit)).is_ok() {
        return Some(container_url.to_owned());
    }
    let (prefix, digest) = container_url.split_once("@sha256:")?;
    if prefix == repository && lower_hex(digest, SHA256_HEX_LEN) {
        return Some(format!("{repository}:{label}@sha256:{digest}"));
    }
    None
}

/// Parses `docker image inspect --format '{{json .RepoDigests}}'` output for `<repository>@sha256:<digest>`.
pub(crate) fn parse_repo_digest(repo_digests_json: &[u8], repository: &str) -> Result<String> {
    let entries: Vec<String> =
        serde_json::from_slice(repo_digests_json).context("decode docker RepoDigests")?;
    let prefix = format!("{repository}@sha256:");
    let mut matches: Vec<String> = entries
        .into_iter()
        .filter_map(|entry| entry.strip_prefix(&prefix).map(str::to_owned))
        .filter(|digest| lower_hex(digest, SHA256_HEX_LEN))
        .collect();
    matches.sort();
    matches.dedup();
    ensure!(
        matches.len() == 1,
        "expected exactly one RepoDigest for {repository}, found {}",
        matches.len()
    );
    Ok(matches.remove(0))
}

pub(crate) fn provenance_command(repository: &str, digest: &str, commit: &str) -> Command {
    let mut command = Command::new("gh");
    command.args([
        "attestation",
        "verify",
        &format!("oci://{repository}@sha256:{digest}"),
        "--repo",
        "helius-labs/decryption-service",
        "--signer-workflow",
        "helius-labs/decryption-service/.github/workflows/publish-enclave-image.yml",
        "--source-ref",
        "refs/heads/main",
        "--source-digest",
        commit,
        "--predicate-type",
        "https://slsa.dev/provenance/v1",
    ]);
    command
}

struct TempDockerImage {
    tag: String,
}

impl Drop for TempDockerImage {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rmi", "-f", &self.tag])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Runs a release check to completion; injected so tests can observe which checks a network requires.
type RunCheck<'a> = &'a dyn Fn(&mut Command) -> Result<()>;
/// Runs a command and returns its stdout.
type CaptureOutput<'a> = &'a dyn Fn(&mut Command) -> Result<Vec<u8>>;

fn measure_pivot_digest(image: &str, capture: CaptureOutput<'_>) -> Result<String> {
    let output = capture(Command::new("docker").args([
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--platform",
        "linux/amd64",
        "--entrypoint",
        "sha256sum",
        image,
        PIVOT_PATH,
    ]))?;
    let digest = std::str::from_utf8(&output)?
        .split_ascii_whitespace()
        .next()
        .filter(|digest| lower_hex(digest, SHA256_HEX_LEN))
        .context("could not read /tvc_app SHA-256")?;
    Ok(digest.to_owned())
}

fn reproduce_pivot_digest(commit: &str) -> Result<String> {
    let label = release_label(commit)?;
    let epoch_bytes = capture(Command::new("git").args(["show", "-s", "--format=%ct", commit]))
        .with_context(|| format!("resolve git commit timestamp for {commit}"))?;
    let source_date_epoch = std::str::from_utf8(&epoch_bytes)?.trim().to_owned();
    ensure!(
        !source_date_epoch.is_empty() && source_date_epoch.bytes().all(|b| b.is_ascii_digit()),
        "invalid git commit timestamp '{source_date_epoch}'"
    );

    let archive = capture(Command::new("git").args(["archive", "--format=tar", commit]))
        .with_context(|| format!("export clean git tree for {commit}"))?;
    let build_dir = tempfile::tempdir().context("create clean build directory")?;
    let mut tar = Command::new("tar")
        .args(["-xf", "-", "-C"])
        .arg(build_dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("extract git archive with tar")?;
    if let Some(mut stdin) = tar.stdin.take() {
        stdin.write_all(&archive)?;
    }
    let tar_out = tar.wait_with_output()?;
    ensure!(
        tar_out.status.success(),
        "tar extract failed: {}",
        String::from_utf8_lossy(&tar_out.stderr).trim()
    );

    let temp_image = TempDockerImage {
        tag: format!("decryption-service-repro:{label}-{}", std::process::id()),
    };
    println!("reproducing /tvc_app locally from git commit {commit} (SOURCE_DATE_EPOCH={source_date_epoch})...");
    run_interactive(
        Command::new("docker")
            .args([
                "build",
                "--platform",
                "linux/amd64",
                "--no-cache",
                "--build-arg",
                &format!("SOURCE_DATE_EPOCH={source_date_epoch}"),
                "-f",
                "decryption-service/Dockerfile",
                "-t",
                &temp_image.tag,
            ])
            .arg(build_dir.path()),
    )?;
    measure_pivot_digest(&temp_image.tag, &capture)
}

impl ReleaseContext<'_> {
    fn resolve_image(
        &self,
        commit: &str,
        explicit: Option<&str>,
        capture: CaptureOutput<'_>,
    ) -> Result<String> {
        let repository = &self.config.image_repository;
        let label = release_label(commit)?;
        if let Some(image) = explicit {
            image_digest(image, repository, Some(commit))?;
            return Ok(image.to_owned());
        }
        let tagged = format!("{repository}:{label}");
        capture(Command::new("docker").args(["pull", "--platform", "linux/amd64", &tagged]))?;
        let digests_json = capture(Command::new("docker").args([
            "image",
            "inspect",
            "--format",
            "{{json .RepoDigests}}",
            &tagged,
        ]))?;
        let digest = parse_repo_digest(&digests_json, repository)?;
        Ok(format!("{tagged}@sha256:{digest}"))
    }

    pub(super) fn resolve_and_verify_image(
        &self,
        commit: &str,
        explicit_image: Option<&str>,
        reproduce: bool,
    ) -> Result<(String, String)> {
        self.resolve_and_verify_image_with(commit, explicit_image, reproduce, &run, &capture)
    }

    /// `resolve_and_verify_image` with the provenance check runner and the `docker` output
    /// runner injected (a local `--reproduce` build still runs the real tools).
    pub(crate) fn resolve_and_verify_image_with(
        &self,
        commit: &str,
        explicit_image: Option<&str>,
        reproduce: bool,
        run: RunCheck<'_>,
        capture: CaptureOutput<'_>,
    ) -> Result<(String, String)> {
        let image = self.resolve_image(commit, explicit_image, capture)?;
        let repository = &self.config.image_repository;
        let digest = image_digest(&image, repository, Some(commit))?;
        if self.network == Network::Mainnet {
            run(&mut provenance_command(repository, digest, commit))?;
        }
        let pivot_digest = measure_pivot_digest(&image, capture)?;
        if reproduce {
            let reproduced = reproduce_pivot_digest(commit)?;
            ensure!(
                reproduced == pivot_digest,
                "reproduced /tvc_app SHA-256 ({reproduced}) does not match published image ({pivot_digest})"
            );
            println!("reproduced /tvc_app SHA-256 matches published image: {pivot_digest}");
        }
        Ok((image, pivot_digest))
    }
}
