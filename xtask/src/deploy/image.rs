//! The enclave image of a commit: its immutable reference, provenance, and `/tvc_app` hash.

use anyhow::{ensure, Context, Result};
use spr_decryption_wire::protocol::Network;
use xshell::{cmd, Cmd, Shell};

use super::tvc::PIVOT_PATH;
use crate::cli::BuildArgs;
use crate::config::{lower_hex, ReleaseContext, SHA256_HEX_LEN, SHORT_SHA_HEX_LEN};

/// The 12-hex commit prefix that tags the image and is the enclave's `--release-id`.
pub(super) fn release_label(commit: &str) -> Result<&str> {
    ensure!(
        lower_hex(commit, 40),
        "commit must be a 40-character lowercase git SHA"
    );
    Ok(&commit[..SHORT_SHA_HEX_LEN])
}

/// The digest of `<repository>:<12-hex-sha>@sha256:<digest>`, whose tag must name `commit`.
pub(crate) fn image_digest<'a>(image: &'a str, repository: &str, commit: &str) -> Result<&'a str> {
    let (tag, digest) = image
        .split_once("@sha256:")
        .context("image needs an immutable SHA-256 digest")?;
    let label = tag
        .strip_prefix(repository)
        .and_then(|tag| tag.strip_prefix(':'))
        .context("image must belong to the release repository")?;
    ensure!(
        lower_hex(digest, SHA256_HEX_LEN) && lower_hex(label, SHORT_SHA_HEX_LEN),
        "image needs a 12-character commit tag and a lowercase SHA-256 digest"
    );
    ensure!(
        release_label(commit)? == label,
        "image tag must name the reviewed source commit"
    );
    Ok(digest)
}

/// A deployment's `containerUrl`, tagged (`<repo>:<sha12>@sha256:<digest>`) or digest-only
/// (`<repo>@sha256:<digest>`), as the tagged reference for `commit`. The digest comes from the
/// deployment, so no mutable tag is looked up.
pub(crate) fn normalize_deployment_image(
    container_url: &str,
    repository: &str,
    commit: &str,
) -> Option<String> {
    if image_digest(container_url, repository, commit).is_ok() {
        return Some(container_url.to_owned());
    }
    let label = release_label(commit).ok()?;
    let digest = container_url
        .strip_prefix(repository)?
        .strip_prefix("@sha256:")
        .filter(|digest| lower_hex(digest, SHA256_HEX_LEN))?;
    Some(format!("{repository}:{label}@sha256:{digest}"))
}

/// The one `<repository>@sha256:<digest>` in `docker image inspect --format '{{json .RepoDigests}}'`.
pub(crate) fn parse_repo_digest(repo_digests_json: &str, repository: &str) -> Result<String> {
    let entries: Vec<String> =
        serde_json::from_str(repo_digests_json).context("decode docker RepoDigests")?;
    let mut digests: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry.strip_prefix(repository)?.strip_prefix("@sha256:"))
        .filter(|digest| lower_hex(digest, SHA256_HEX_LEN))
        .collect();
    digests.sort_unstable();
    digests.dedup();
    match digests[..] {
        [digest] => Ok(digest.to_owned()),
        _ => anyhow::bail!(
            "expected exactly one RepoDigest for {repository}, found {}",
            digests.len()
        ),
    }
}

/// GitHub SLSA v1 provenance: the publish workflow built `digest` from `commit` on `main`.
pub(crate) fn provenance_command<'a>(
    sh: &'a Shell,
    repository: &str,
    digest: &str,
    commit: &str,
) -> Cmd<'a> {
    let image = format!("oci://{repository}@sha256:{digest}");
    cmd!(
        sh,
        "gh attestation verify {image}
            --repo helius-labs/decryption-service
            --signer-workflow helius-labs/decryption-service/.github/workflows/publish-enclave-image.yml
            --source-ref refs/heads/main
            --source-digest {commit}
            --predicate-type https://slsa.dev/provenance/v1"
    )
}

/// How commands run: on the terminal, or for their output. Tests record them instead.
pub(crate) struct Runner<'a> {
    pub(crate) run: &'a dyn Fn(Cmd<'_>) -> Result<()>,
    pub(crate) read: &'a dyn Fn(Cmd<'_>) -> Result<String>,
}

impl Runner<'_> {
    const REAL: Self = Runner {
        run: &|cmd| Ok(cmd.run()?),
        read: &|cmd| Ok(cmd.read()?),
    };

    /// The SHA-256 of `/tvc_app` in `image`, read in a container without network.
    fn pivot_digest(&self, sh: &Shell, image: &str) -> Result<String> {
        let output = (self.read)(cmd!(
            sh,
            "docker run --rm --network none --read-only --platform linux/amd64
                --entrypoint sha256sum {image} {PIVOT_PATH}"
        ))?;
        let digest = output
            .split_ascii_whitespace()
            .next()
            .filter(|digest| lower_hex(digest, SHA256_HEX_LEN))
            .context("could not read /tvc_app SHA-256")?;
        Ok(digest.to_owned())
    }

    /// Builds the image from a clean export of `commit` and measures its `/tvc_app`.
    fn reproduced_pivot_digest(&self, sh: &Shell, commit: &str) -> Result<String> {
        let label = release_label(commit)?;
        let epoch = (self.read)(cmd!(
            sh,
            "git show -s --no-show-signature --format=%ct {commit}"
        ))?;
        ensure!(
            !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()),
            "invalid git commit timestamp '{epoch}'"
        );
        let build_dir = tempfile::tempdir().context("create clean build directory")?;
        let dir = build_dir.path();
        let archive = cmd!(sh, "git archive --format=tar {commit}").output()?;
        cmd!(sh, "tar -xf - -C {dir}").stdin(archive.stdout).run()?;

        let tag = format!("decryption-service-repro:{label}-{}", std::process::id());
        let dockerfile = dir.join("decryption-service/Dockerfile");
        (self.run)(cmd!(
            sh,
            "docker build --platform linux/amd64 --no-cache
                --build-arg SOURCE_DATE_EPOCH={epoch} -f {dockerfile} -t {tag} {dir}"
        ))?;
        let digest = self.pivot_digest(sh, &tag);
        let _ = cmd!(sh, "docker rmi -f {tag}")
            .quiet()
            .ignore_stdout()
            .run();
        digest
    }
}

impl ReleaseContext<'_> {
    /// The immutable image of `build` and the SHA-256 of its `/tvc_app`.
    pub(super) fn resolve_and_verify_image(&self, build: &BuildArgs) -> Result<(String, String)> {
        self.resolve_and_verify_image_with(build, &Runner::REAL)
    }

    pub(crate) fn resolve_and_verify_image_with(
        &self,
        build: &BuildArgs,
        runner: &Runner<'_>,
    ) -> Result<(String, String)> {
        let sh = Shell::new()?;
        let repository = &self.config.image_repository;
        let commit = &build.commit;
        let image = match &build.image {
            Some(image) => image.clone(),
            None => {
                let tagged = format!("{repository}:{}", release_label(commit)?);
                (runner.read)(cmd!(sh, "docker pull --platform linux/amd64 {tagged}"))?;
                let format = "{{json .RepoDigests}}";
                let digests =
                    (runner.read)(cmd!(sh, "docker image inspect --format {format} {tagged}"))?;
                let digest = parse_repo_digest(&digests, repository)?;
                format!("{tagged}@sha256:{digest}")
            }
        };
        let digest = image_digest(&image, repository, commit)?;
        // Provenance comes first: an image nobody vouches for is never run.
        if self.network == Network::Mainnet {
            (runner.run)(provenance_command(&sh, repository, digest, commit))?;
        }
        let pivot_digest = runner.pivot_digest(&sh, &image)?;
        if build.reproduce {
            let reproduced = runner.reproduced_pivot_digest(&sh, commit)?;
            ensure!(
                reproduced == pivot_digest,
                "reproduced /tvc_app SHA-256 ({reproduced}) does not match published image ({pivot_digest})"
            );
            println!("reproduced /tvc_app SHA-256 matches published image: {pivot_digest}");
        }
        Ok((image, pivot_digest))
    }
}
