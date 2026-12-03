//! Dynamic signed release-policy fetching, offline verification, monotonicity,
//! fail-closed expiry fallback, and rate-limited reactive refresh.

use std::sync::Mutex;

use spr_decryption_wire::constants::{default_policy_url, MAX_RELEASE_POLICY_BYTES, SHA256_LEN};
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::release::{
    check_policy_monotonicity, policy_signing_digest, verify_signed_release_policy,
    verify_signed_release_policy_ignoring_expiry, MainnetTrust, PinnedReleaseAuthorities,
};
use spr_decryption_wire::types::{Network, ReleasePolicy, SignedReleasePolicy};

use crate::connection::Transport;
use crate::ClientError;

/// Default policy cache lifetime matching CDN `Cache-Control: public, max-age=300`.
pub const DEFAULT_POLICY_CACHE_TTL_MS: u64 = 300_000;

/// Minimum interval between reactive refreshes triggered by a Boot Proof mismatch.
pub const DEFAULT_POLICY_REFRESH_COOLDOWN_MS: u64 = 10_000;

/// Configuration for fetching signed release policies from a static HTTPS CDN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicPolicyConfig {
    /// Static HTTPS URL serving a `SignedReleasePolicy` JSON document.
    /// Never receives `x-api-key`, forbids redirects, and caps responses at 64 KiB.
    pub policy_url: String,
    /// Optional cache TTL in milliseconds (defaults to [`DEFAULT_POLICY_CACHE_TTL_MS`]).
    pub cache_ttl_ms: Option<u64>,
    /// Optional cooldown between reactive refreshes on Boot Proof mismatch
    /// (defaults to [`DEFAULT_POLICY_REFRESH_COOLDOWN_MS`]).
    pub refresh_cooldown_ms: Option<u64>,
}

impl DynamicPolicyConfig {
    pub fn new(policy_url: impl Into<String>) -> Self {
        Self {
            policy_url: policy_url.into(),
            cache_ttl_ms: None,
            refresh_cooldown_ms: None,
        }
    }

    /// Uses the canonical static HTTPS policy CDN URL for `network`.
    pub fn for_network(network: Network) -> Self {
        Self::new(default_policy_url(network))
    }
}

pub(crate) fn require_https_policy_url(url: &str) -> Result<(), ClientError> {
    let parsed = reqwest::Url::parse(url).map_err(|_| ClientError::InvalidServiceConfig)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ClientError::InvalidServiceConfig);
    }
    Ok(())
}

struct PolicyState {
    best: Option<SignedReleasePolicy>,
    best_digest: Option<[u8; SHA256_LEN]>,
    last_fetch_ms: Option<u64>,
    last_reactive_refresh_ms: Option<u64>,
}

pub(crate) struct PolicyStore {
    network: Network,
    authorities: Option<PinnedReleaseAuthorities>,
    mainnet_trust: Option<MainnetTrust>,
    policy_url: Option<String>,
    cache_ttl_ms: u64,
    refresh_cooldown_ms: u64,
    now_ms: fn() -> u64,
    state: Mutex<PolicyState>,
}

impl PolicyStore {
    /// Constructs a static store for an already-verified release (e.g., loopback testkit).
    #[cfg(feature = "local-dev")]
    pub(crate) fn static_verified(
        network: Network,
        release: SignedReleasePolicy,
        now_ms: fn() -> u64,
    ) -> Self {
        let best_digest = policy_signing_digest(&release.policy).ok();
        Self {
            network,
            authorities: None,
            mainnet_trust: None,
            policy_url: None,
            cache_ttl_ms: DEFAULT_POLICY_CACHE_TTL_MS,
            refresh_cooldown_ms: DEFAULT_POLICY_REFRESH_COOLDOWN_MS,
            now_ms,
            state: Mutex::new(PolicyState {
                best: Some(release),
                best_digest,
                last_fetch_ms: None,
                last_reactive_refresh_ms: None,
            }),
        }
    }

    pub(crate) fn new(
        network: Network,
        initial_policy: Option<SignedReleasePolicy>,
        authorities: PinnedReleaseAuthorities,
        mainnet_trust: Option<MainnetTrust>,
        dynamic: Option<DynamicPolicyConfig>,
        now_ms: fn() -> u64,
    ) -> Result<Self, ClientError> {
        if network == Network::Mainnet {
            let trust = mainnet_trust
                .as_ref()
                .ok_or_else(|| TvcError::new(ErrorCode::ReleaseNotPinned))?;
            trust.validate()?;
            if authorities != trust.release_authorities {
                return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid).into());
            }
        }

        let (policy_url, cache_ttl_ms, refresh_cooldown_ms) = match dynamic {
            Some(cfg) => {
                require_https_policy_url(&cfg.policy_url)?;
                (
                    Some(cfg.policy_url),
                    cfg.cache_ttl_ms.unwrap_or(DEFAULT_POLICY_CACHE_TTL_MS),
                    cfg.refresh_cooldown_ms
                        .unwrap_or(DEFAULT_POLICY_REFRESH_COOLDOWN_MS),
                )
            }
            None => (
                None,
                DEFAULT_POLICY_CACHE_TTL_MS,
                DEFAULT_POLICY_REFRESH_COOLDOWN_MS,
            ),
        };

        if initial_policy.is_none() && policy_url.is_none() {
            return Err(TvcError::new(ErrorCode::ReleaseNotPinned).into());
        }

        let initial_digest = match &initial_policy {
            Some(initial) => {
                if let Some(trust) = &mainnet_trust {
                    trust.bind_release(initial, &authorities)?;
                }
                if policy_url.is_some() {
                    // Authenticate the bundled fallback as the monotonicity baseline even if its
                    // validity window has elapsed, so the first CDN fetch can replace it cleanly.
                    verify_signed_release_policy_ignoring_expiry(initial, &authorities, network)?;
                } else {
                    verify_signed_release_policy(initial, &authorities, network, now_ms())?;
                }
                Some(policy_signing_digest(&initial.policy)?)
            }
            None => None,
        };

        Ok(Self {
            network,
            authorities: Some(authorities),
            mainnet_trust,
            policy_url,
            cache_ttl_ms,
            refresh_cooldown_ms,
            now_ms,
            state: Mutex::new(PolicyState {
                best: initial_policy,
                best_digest: initial_digest,
                last_fetch_ms: None,
                last_reactive_refresh_ms: None,
            }),
        })
    }

    pub(crate) fn now_ms(&self) -> u64 {
        (self.now_ms)()
    }

    /// Returns the currently trusted, unexpired release policy, refreshing from `policy_url`
    /// when configured and stale, missing, or expired.
    pub(crate) fn current_policy<T: Transport>(
        &self,
        transport: &T,
    ) -> Result<SignedReleasePolicy, ClientError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = (self.now_ms)();

        let needs_fetch = self.policy_url.is_some()
            && (state
                .best
                .as_ref()
                .is_none_or(|best| !is_within_window(&best.policy, now))
                || state
                    .last_fetch_ms
                    .is_none_or(|last| now.saturating_sub(last) >= self.cache_ttl_ms));

        if needs_fetch {
            let url = self
                .policy_url
                .as_deref()
                .expect("policy_url checked above");
            let authorities = self
                .authorities
                .as_ref()
                .ok_or_else(|| TvcError::new(ErrorCode::ReleaseNotPinned))?;
            match fetch_and_verify_policy(
                transport,
                url,
                self.network,
                authorities,
                self.mainnet_trust.as_ref(),
                state.best.as_ref(),
                now,
            ) {
                Ok(fetched) => {
                    let digest = policy_signing_digest(&fetched.policy)?;
                    state.best = Some(fetched.clone());
                    state.best_digest = Some(digest);
                    state.last_fetch_ms = Some(now);
                    return Ok(fetched);
                }
                Err(error @ (ClientError::Transport | ClientError::RateLimited { .. })) => {
                    return match state.best.as_ref() {
                        Some(best) if is_within_window(&best.policy, now) => Ok(best.clone()),
                        Some(_) => Err(TvcError::new(ErrorCode::ExpiredRequest).into()),
                        None => Err(error),
                    };
                }
                Err(error) => return Err(error),
            }
        }

        let best = state
            .best
            .as_ref()
            .ok_or_else(|| TvcError::new(ErrorCode::ReleaseNotPinned))?;
        if !is_within_window(&best.policy, now) {
            return Err(TvcError::new(ErrorCode::ExpiredRequest).into());
        }
        Ok(best.clone())
    }

    /// Checks that the currently cached policy is still inside its validity window
    /// without performing network I/O.
    pub(crate) fn require_current(&self) -> Result<SignedReleasePolicy, ClientError> {
        self.require_current_with_digest().map(|(signed, _)| signed)
    }

    /// Checks that the currently cached policy is still inside its validity window
    /// and returns both the signed policy and its canonical signing digest.
    pub(crate) fn require_current_with_digest(
        &self,
    ) -> Result<(SignedReleasePolicy, [u8; SHA256_LEN]), ClientError> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let best = state
            .best
            .as_ref()
            .ok_or_else(|| TvcError::new(ErrorCode::ReleaseNotPinned))?;
        let now = (self.now_ms)();
        if !is_within_window(&best.policy, now) {
            return Err(TvcError::new(ErrorCode::ExpiredRequest).into());
        }
        let digest = match state.best_digest {
            Some(digest) => digest,
            None => policy_signing_digest(&best.policy)?,
        };
        Ok((best.clone(), digest))
    }

    /// Performs at most one rate-limited refresh after a Boot Proof mismatch (`manifest` or `bindings`).
    /// Returns `Ok(Some(policy))` only when a verified, monotonic, updated policy was obtained.
    pub(crate) fn try_reactive_refresh<T: Transport>(
        &self,
        transport: &T,
    ) -> Result<Option<SignedReleasePolicy>, ClientError> {
        let Some(url) = self.policy_url.as_deref() else {
            return Ok(None);
        };
        let authorities = self
            .authorities
            .as_ref()
            .ok_or_else(|| TvcError::new(ErrorCode::ReleaseNotPinned))?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = (self.now_ms)();
        if state
            .last_reactive_refresh_ms
            .is_some_and(|last| now.saturating_sub(last) < self.refresh_cooldown_ms)
        {
            return Ok(None);
        }
        state.last_reactive_refresh_ms = Some(now);
        match fetch_and_verify_policy(
            transport,
            url,
            self.network,
            authorities,
            self.mainnet_trust.as_ref(),
            state.best.as_ref(),
            now,
        ) {
            Ok(fetched) => {
                let changed = state.best.as_ref() != Some(&fetched);
                let digest = policy_signing_digest(&fetched.policy)?;
                state.best = Some(fetched.clone());
                state.best_digest = Some(digest);
                state.last_fetch_ms = Some(now);
                Ok(changed.then_some(fetched))
            }
            Err(ClientError::Transport | ClientError::RateLimited { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn fetch_and_verify_policy<T: Transport>(
    transport: &T,
    url: &str,
    network: Network,
    authorities: &PinnedReleaseAuthorities,
    mainnet_trust: Option<&MainnetTrust>,
    current: Option<&SignedReleasePolicy>,
    now: u64,
) -> Result<SignedReleasePolicy, ClientError> {
    let bytes = transport.get(url, MAX_RELEASE_POLICY_BYTES)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    let fetched: SignedReleasePolicy = parse_strict_json(text)?;
    if let Some(trust) = mainnet_trust {
        trust.bind_release(&fetched, authorities)?;
    }
    verify_signed_release_policy(&fetched, authorities, network, now)?;
    if let Some(current) = current {
        check_policy_monotonicity(&current.policy, &fetched.policy)?;
    }
    Ok(fetched)
}

fn is_within_window(policy: &ReleasePolicy, now_ms: u64) -> bool {
    now_ms >= policy.valid_from_ms && now_ms <= policy.expires_at_ms
}

#[cfg(test)]
#[path = "../../tests/unit/policy.rs"]
mod tests;
