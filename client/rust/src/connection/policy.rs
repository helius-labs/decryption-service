use std::sync::{Mutex, MutexGuard};

use spr_decryption_wire::constants::{default_policy_url, MAX_RELEASE_POLICY_BYTES, SHA256_LEN};
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::policy::{
    check_policy_monotonicity, policy_signing_digest, verify_signed_release_policy,
    verify_signed_release_policy_ignoring_expiry, MainnetTrust, PinnedReleaseAuthorities,
    ReleasePolicy, SignedReleasePolicy,
};
use spr_decryption_wire::protocol::Network;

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
    /// Defaults to [`DEFAULT_POLICY_CACHE_TTL_MS`].
    pub cache_ttl_ms: Option<u64>,
    /// Defaults to [`DEFAULT_POLICY_REFRESH_COOLDOWN_MS`].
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

/// A verified policy and its canonical signing digest.
type PolicyEntry = (SignedReleasePolicy, [u8; SHA256_LEN]);

struct PolicyState {
    best: Option<PolicyEntry>,
    last_fetch_ms: Option<u64>,
    last_reactive_refresh_ms: Option<u64>,
}

pub(crate) struct PolicyStore {
    network: Network,
    authorities: PinnedReleaseAuthorities,
    mainnet_trust: Option<MainnetTrust>,
    policy_url: Option<String>,
    cache_ttl_ms: u64,
    refresh_cooldown_ms: u64,
    now_ms: fn() -> u64,
    state: Mutex<PolicyState>,
}

impl PolicyStore {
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

        let cache_ttl_ms = dynamic.as_ref().and_then(|cfg| cfg.cache_ttl_ms);
        let refresh_cooldown_ms = dynamic.as_ref().and_then(|cfg| cfg.refresh_cooldown_ms);
        let policy_url = dynamic.map(|cfg| cfg.policy_url);
        match &policy_url {
            Some(url) => require_https_policy_url(url)?,
            None if initial_policy.is_none() => {
                return Err(TvcError::new(ErrorCode::ReleaseNotPinned).into());
            }
            None => {}
        }

        let initial = match initial_policy {
            Some(initial) => {
                if let Some(trust) = &mainnet_trust {
                    trust.bind_release(&initial, &authorities)?;
                }
                if policy_url.is_some() {
                    // Authenticate the bundled fallback as the monotonicity baseline even if its
                    // validity window has elapsed, so the first CDN fetch can replace it cleanly.
                    verify_signed_release_policy_ignoring_expiry(&initial, &authorities, network)?;
                } else {
                    verify_signed_release_policy(&initial, &authorities, network, now_ms())?;
                }
                let digest = policy_signing_digest(&initial.policy)?;
                Some((initial, digest))
            }
            None => None,
        };

        Ok(Self {
            network,
            authorities,
            mainnet_trust,
            policy_url,
            cache_ttl_ms: cache_ttl_ms.unwrap_or(DEFAULT_POLICY_CACHE_TTL_MS),
            refresh_cooldown_ms: refresh_cooldown_ms.unwrap_or(DEFAULT_POLICY_REFRESH_COOLDOWN_MS),
            now_ms,
            state: Mutex::new(PolicyState {
                best: initial,
                last_fetch_ms: None,
                last_reactive_refresh_ms: None,
            }),
        })
    }

    pub(crate) fn now_ms(&self) -> u64 {
        (self.now_ms)()
    }

    fn lock(&self) -> MutexGuard<'_, PolicyState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Fetches and verifies the CDN policy, then commits it as `best` unless it is older than
    /// the one held. The mutex is not held across the blocking fetch, so the monotonicity
    /// check runs against whatever a concurrent refresh committed in the meantime.
    fn refresh(
        &self,
        transport: &dyn Transport,
        url: &str,
        now: u64,
    ) -> Result<PolicyEntry, ClientError> {
        let fetched = fetch_and_verify_policy(
            transport,
            url,
            self.network,
            &self.authorities,
            self.mainnet_trust.as_ref(),
            now,
        );
        let mut state = self.lock();
        // Failed attempts count too, so a broken CDN is retried once per TTL, not per call.
        state.last_fetch_ms = Some(now);
        let fetched = fetched?;
        if let Some((current, _)) = state.best.as_ref() {
            check_policy_monotonicity(&current.policy, &fetched.policy)?;
        }
        let entry = (fetched.clone(), policy_signing_digest(&fetched.policy)?);
        state.best = Some(entry.clone());
        Ok(entry)
    }

    /// Returns the currently trusted, unexpired release policy, refreshing from `policy_url`
    /// when configured and stale, missing, or expired. A rejected or unreachable refresh never
    /// displaces a verified policy: `best` is served until it expires, then the call fails closed.
    pub(crate) fn current_policy(
        &self,
        transport: &dyn Transport,
    ) -> Result<SignedReleasePolicy, ClientError> {
        let now = (self.now_ms)();
        let usable = |state: &PolicyState| {
            state
                .best
                .as_ref()
                .filter(|(best, _)| is_within_window(&best.policy, now))
                .map(|(best, _)| best.clone())
        };
        let refresh_from = {
            let state = self.lock();
            let fresh = state
                .last_fetch_ms
                .is_some_and(|last| now.saturating_sub(last) < self.cache_ttl_ms);
            match (self.policy_url.as_deref(), usable(&state)) {
                (Some(_), Some(best)) if fresh => return Ok(best),
                (None, Some(best)) => return Ok(best),
                (None, None) => return Err(TvcError::new(ErrorCode::ExpiredRequest).into()),
                (Some(url), _) => url,
            }
        };
        match self.refresh(transport, refresh_from, now) {
            Ok((policy, _)) => Ok(policy),
            Err(error) => {
                let state = self.lock();
                match usable(&state) {
                    Some(best) => Ok(best),
                    None if state.best.is_some()
                        && matches!(
                            error,
                            ClientError::Transport | ClientError::RateLimited { .. }
                        ) =>
                    {
                        Err(TvcError::new(ErrorCode::ExpiredRequest).into())
                    }
                    None => Err(error),
                }
            }
        }
    }

    /// The held policy and its signing digest, without refreshing; fails once it has expired.
    pub(crate) fn require_current_with_digest(&self) -> Result<PolicyEntry, ClientError> {
        let state = self.lock();
        let (best, digest) = state
            .best
            .as_ref()
            .ok_or_else(|| TvcError::new(ErrorCode::ReleaseNotPinned))?;
        let now = (self.now_ms)();
        if !is_within_window(&best.policy, now) {
            return Err(TvcError::new(ErrorCode::ExpiredRequest).into());
        }
        Ok((best.clone(), *digest))
    }

    /// Performs at most one rate-limited refresh after a Boot Proof mismatch (`manifest` or `bindings`).
    /// Returns `Ok(Some((policy, digest)))` only when the trusted policy changed, whether this
    /// call or a concurrent one committed it.
    pub(crate) fn try_reactive_refresh(
        &self,
        transport: &dyn Transport,
    ) -> Result<Option<PolicyEntry>, ClientError> {
        let Some(url) = self.policy_url.as_deref() else {
            return Ok(None);
        };
        let now = (self.now_ms)();
        let previous = {
            let mut state = self.lock();
            if state
                .last_reactive_refresh_ms
                .is_some_and(|last| now.saturating_sub(last) < self.refresh_cooldown_ms)
            {
                return Ok(None);
            }
            state.last_reactive_refresh_ms = Some(now);
            state.best.clone()
        };
        let refreshed = self.refresh(transport, url, now);
        let current = self.lock().best.clone();
        match refreshed {
            _ if current != previous => Ok(current),
            Ok(_) | Err(ClientError::Transport | ClientError::RateLimited { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn fetch_and_verify_policy(
    transport: &dyn Transport,
    url: &str,
    network: Network,
    authorities: &PinnedReleaseAuthorities,
    mainnet_trust: Option<&MainnetTrust>,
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
    Ok(fetched)
}

fn is_within_window(policy: &ReleasePolicy, now_ms: u64) -> bool {
    now_ms >= policy.valid_from_ms && now_ms <= policy.expires_at_ms
}

#[cfg(test)]
#[path = "../../tests/unit/policy.rs"]
mod tests;
