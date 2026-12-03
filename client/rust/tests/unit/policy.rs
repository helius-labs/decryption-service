//! Dynamic signed release policy tests covering static CDN fetch bounds,
//! offline verification, strict monotonicity, expired fallback recovery,
//! fail-closed expiry during CDN outages, and rate-limited reactive refresh.

use std::cell::{Cell, RefCell};

use p256::ecdsa::SigningKey;
use spr_decryption_wire::constants::{
    API_VERSION, EXPECTED_TURNKEY_TRUST_ROOT_ID, MAX_RELEASE_POLICY_BYTES, SHA384_LEN,
};
use spr_decryption_wire::encoding::jcs_serialize;
use spr_decryption_wire::error::ErrorCode;
use spr_decryption_wire::policy::{
    sign_release_policy, IdentityPcrs, MainnetTrust, ManifestSetMember, ManifestSetPolicy,
    PinnedReleaseAuthorities, ReleaseAuthorityKey, ReleaseAuthoritySignature, ReleasePolicy,
    SignedReleasePolicy,
};
use spr_decryption_wire::protocol::{Network, OperationKind};

use super::*;

thread_local! {
    static CLOCK_MS: Cell<u64> = const { Cell::new(1_700_000_000_000) };
}

fn test_clock() -> u64 {
    CLOCK_MS.with(Cell::get)
}

fn set_clock(ms: u64) {
    CLOCK_MS.with(|clock| clock.set(ms));
}

struct MockCdn {
    responses: RefCell<Vec<Result<Vec<u8>, ClientError>>>,
    gets: RefCell<Vec<(String, usize)>>,
    post_count: Cell<usize>,
}

impl MockCdn {
    fn new(responses: Vec<Result<Vec<u8>, ClientError>>) -> Self {
        Self {
            responses: RefCell::new(responses),
            gets: RefCell::new(Vec::new()),
            post_count: Cell::new(0),
        }
    }
}

impl Transport for MockCdn {
    fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError> {
        self.gets.borrow_mut().push((url.to_owned(), max_bytes));
        let mut queue = self.responses.borrow_mut();
        if queue.is_empty() {
            return Err(ClientError::Transport);
        }
        let next = queue.remove(0)?;
        if next.len() > max_bytes {
            return Err(ClientError::ResponseTooLarge);
        }
        Ok(next)
    }

    fn post(&self, _: &str, _: &str, _: usize) -> Result<Vec<u8>, ClientError> {
        self.post_count.set(self.post_count.get() + 1);
        Err(ClientError::Transport)
    }

    fn post_with_api_key(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: usize,
    ) -> Result<Vec<u8>, ClientError> {
        self.post_count.set(self.post_count.get() + 1);
        Err(ClientError::Transport)
    }
}

fn pcrs(seed: u8) -> IdentityPcrs {
    IdentityPcrs {
        pcr0: [seed; SHA384_LEN],
        pcr1: [seed.wrapping_add(1); SHA384_LEN],
        pcr2: [seed.wrapping_add(2); SHA384_LEN],
        pcr3: [seed.wrapping_add(3); SHA384_LEN],
    }
}

struct PolicyFixture {
    policy: ReleasePolicy,
    authorities: PinnedReleaseAuthorities,
    trust: Option<MainnetTrust>,
    keys: Vec<(String, [u8; 32])>,
}

fn fixture(network: Network) -> PolicyFixture {
    let s1 = [21u8; 32];
    let s2 = [22u8; 32];
    let p1 = SigningKey::from_slice(&s1)
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let p2 = SigningKey::from_slice(&s2)
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let quorum = [p1.as_slice(), p2.as_slice()].concat();
    let policy = ReleasePolicy {
        version: API_VERSION,
        network,
        security_domain_id: [0x33; 32],
        namespace: "spr-decryption".into(),
        manifest_set: ManifestSetPolicy {
            threshold: 1,
            members: vec![ManifestSetMember {
                alias: "op".into(),
                public_key: quorum.clone(),
            }],
        },
        minimum_manifest_nonce: 2,
        allowed_qos_identity_pcrs: vec![pcrs(0x10)],
        quorum_key_id: "quorum-1".into(),
        quorum_key_epoch: 1,
        quorum_public_key: quorum.clone(),
        allowed_operations: vec![
            OperationKind::ServicePublicKeys,
            OperationKind::ServiceDecrypt,
        ],
        max_encrypted_request_bytes: 1_000_000,
        max_encrypted_response_bytes: 1_000_000,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID.into(),
        valid_from_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_086_400_000,
        revocation_epoch: 3,
    };
    let authorities = PinnedReleaseAuthorities {
        authority_set_id: "release-auth-v1".into(),
        threshold: 2,
        keys: vec![
            ReleaseAuthorityKey {
                key_id: "k1".into(),
                public_key: p1,
            },
            ReleaseAuthorityKey {
                key_id: "k2".into(),
                public_key: p2,
            },
        ],
        minimum_revocation_epoch: 1,
    };
    let trust = (network == Network::Mainnet).then(|| MainnetTrust {
        release_authorities: authorities.clone(),
        security_domain_id: [0x33; 32],
        quorum_public_key: quorum,
        maximum_policy_lifetime_ms: 86_400_000,
    });
    PolicyFixture {
        policy,
        authorities,
        trust,
        keys: vec![("k1".into(), s1), ("k2".into(), s2)],
    }
}

fn sign(
    policy: ReleasePolicy,
    authority_set_id: &str,
    keys: &[(String, [u8; 32])],
) -> SignedReleasePolicy {
    let signatures = keys
        .iter()
        .map(|(key_id, secret)| ReleaseAuthoritySignature {
            key_id: key_id.clone(),
            signature: sign_release_policy(&policy, secret).unwrap().to_vec(),
        })
        .collect();
    SignedReleasePolicy {
        policy,
        authority_set_id: authority_set_id.into(),
        signatures,
    }
}

fn to_bytes(signed: &SignedReleasePolicy) -> Vec<u8> {
    jcs_serialize(signed).unwrap().into_bytes()
}

#[test]
fn rejects_non_https_and_malformed_policy_urls() {
    for invalid in [
        "http://releases.example/devnet.json",
        "https://user:pass@releases.example/devnet.json",
        "https://releases.example/devnet.json#frag",
        "not-a-url",
    ] {
        assert!(
            matches!(
                require_https_policy_url(invalid),
                Err(ClientError::InvalidServiceConfig)
            ),
            "{invalid}"
        );
    }
    require_https_policy_url("https://releases.example/decryption-policy/mainnet.json").unwrap();
    require_https_policy_url("https://releases.example/decryption-policy/mainnet.json?v=1")
        .unwrap();
}

#[test]
fn fetches_verifies_caches_and_transitions_qos_pcrs_over_static_cdn() {
    let PolicyFixture {
        policy: base,
        authorities,
        trust,
        keys,
    } = fixture(Network::Mainnet);
    let initial = sign(base.clone(), &authorities.authority_set_id, &keys);

    let mut transition_policy = base.clone();
    transition_policy.allowed_qos_identity_pcrs = vec![pcrs(0x10), pcrs(0x20)];
    transition_policy.valid_from_ms = base.valid_from_ms + 1_000;
    transition_policy.expires_at_ms = transition_policy.valid_from_ms + 86_400_000;
    let transition = sign(transition_policy, &authorities.authority_set_id, &keys);

    let mut steady_policy = base.clone();
    steady_policy.allowed_qos_identity_pcrs = vec![pcrs(0x20)];
    steady_policy.valid_from_ms = base.valid_from_ms + 500_000;
    steady_policy.expires_at_ms = steady_policy.valid_from_ms + 86_400_000;
    let steady = sign(steady_policy, &authorities.authority_set_id, &keys);

    set_clock(base.valid_from_ms + 10_000);
    let store = PolicyStore::new(
        Network::Mainnet,
        Some(initial),
        authorities,
        trust,
        Some(DynamicPolicyConfig {
            policy_url: "https://cdn.example/decryption-policy/mainnet.json".into(),
            cache_ttl_ms: Some(300_000),
            refresh_cooldown_ms: Some(10_000),
        }),
        test_clock,
    )
    .unwrap();

    let cdn = MockCdn::new(vec![Ok(to_bytes(&transition)), Ok(to_bytes(&steady))]);
    let first = store.current_policy(&cdn).unwrap();
    assert_eq!(first, transition);
    assert_eq!(
        cdn.gets.borrow().as_slice(),
        [(
            "https://cdn.example/decryption-policy/mainnet.json".to_owned(),
            MAX_RELEASE_POLICY_BYTES
        )]
    );
    assert_eq!(cdn.post_count.get(), 0);

    // Within TTL: served from cache without hitting the CDN again.
    set_clock(base.valid_from_ms + 10_000 + 299_999);
    let cached = store.current_policy(&cdn).unwrap();
    assert_eq!(cached, transition);
    assert_eq!(cdn.gets.borrow().len(), 1);

    // After TTL: fetches the steady-state [new_pcrs] policy.
    set_clock(base.valid_from_ms + 10_000 + 500_000);
    let updated = store.current_policy(&cdn).unwrap();
    assert_eq!(updated, steady);
    assert_eq!(cdn.gets.borrow().len(), 2);
}

#[test]
fn expired_bundled_fallback_recovers_from_cdn_and_fails_closed_when_cdn_is_down() {
    let PolicyFixture {
        policy: base,
        authorities,
        trust,
        keys,
    } = fixture(Network::Mainnet);
    let expired_fallback = sign(base.clone(), &authorities.authority_set_id, &keys);

    let mut renewed_policy = base.clone();
    renewed_policy.valid_from_ms = base.expires_at_ms + 1_000;
    renewed_policy.expires_at_ms = renewed_policy.valid_from_ms + 86_400_000;
    let renewed = sign(renewed_policy, &authorities.authority_set_id, &keys);

    // Clock is past the bundled fallback's expiry.
    set_clock(base.expires_at_ms + 60_000);
    let store = PolicyStore::new(
        Network::Mainnet,
        Some(expired_fallback),
        authorities,
        trust,
        Some(DynamicPolicyConfig::new(
            "https://cdn.example/decryption-policy/mainnet.json",
        )),
        test_clock,
    )
    .expect("expired fallback authenticates as monotonicity baseline when policy_url is set");

    // Transient CDN failure with expired fallback -> fails closed with ExpiredRequest.
    let down_cdn = MockCdn::new(vec![Err(ClientError::Transport)]);
    assert!(matches!(
        store.current_policy(&down_cdn),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::ExpiredRequest,
            ..
        }))
    ));

    // When CDN recovers with a fresh signed policy, client adopts it seamlessly.
    let up_cdn = MockCdn::new(vec![Ok(to_bytes(&renewed))]);
    assert_eq!(store.current_policy(&up_cdn).unwrap(), renewed);
}

#[test]
fn transient_cdn_outage_falls_back_to_unexpired_policy_then_fails_closed_at_expiry() {
    let PolicyFixture {
        policy: base,
        authorities,
        trust,
        keys,
    } = fixture(Network::Devnet);
    let fallback = sign(base.clone(), &authorities.authority_set_id, &keys);

    set_clock(base.valid_from_ms + 1_000);
    let store = PolicyStore::new(
        Network::Devnet,
        Some(fallback.clone()),
        authorities,
        trust,
        Some(DynamicPolicyConfig::new(
            "https://cdn.example/decryption-policy/devnet.json",
        )),
        test_clock,
    )
    .unwrap();

    let outage = MockCdn::new(vec![
        Err(ClientError::Transport),
        Err(ClientError::Transport),
    ]);
    assert_eq!(store.current_policy(&outage).unwrap(), fallback);

    // Once past expires_at_ms, fallback refuses to serve and fails closed.
    set_clock(base.expires_at_ms + 1);
    assert!(matches!(
        store.current_policy(&outage),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::ExpiredRequest,
            ..
        }))
    ));
}

#[test]
fn rejects_rolled_back_forged_oversized_and_redirected_cdn_policies() {
    let PolicyFixture {
        policy: base,
        authorities,
        trust,
        keys,
    } = fixture(Network::Mainnet);
    let initial = sign(base.clone(), &authorities.authority_set_id, &keys);

    set_clock(base.valid_from_ms + 5_000);
    let store = PolicyStore::new(
        Network::Mainnet,
        Some(initial),
        authorities.clone(),
        trust,
        Some(DynamicPolicyConfig {
            policy_url: "https://cdn.example/decryption-policy/mainnet.json".into(),
            cache_ttl_ms: Some(0),
            refresh_cooldown_ms: Some(0),
        }),
        test_clock,
    )
    .unwrap();

    // Rolled-back revocation_epoch.
    let mut lower_epoch = base.clone();
    lower_epoch.revocation_epoch = base.revocation_epoch - 1;
    lower_epoch.valid_from_ms += 1_000;
    lower_epoch.expires_at_ms += 1_000;
    let cdn = MockCdn::new(vec![Ok(to_bytes(&sign(
        lower_epoch,
        &authorities.authority_set_id,
        &keys,
    )))]);
    assert!(matches!(
        store.current_policy(&cdn),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::ReleasePolicyInvalid,
            ..
        }))
    ));

    // Rolled-back minimum_manifest_nonce.
    let mut lower_nonce = base.clone();
    lower_nonce.minimum_manifest_nonce = base.minimum_manifest_nonce - 1;
    lower_nonce.valid_from_ms += 1_000;
    lower_nonce.expires_at_ms += 1_000;
    let cdn = MockCdn::new(vec![Ok(to_bytes(&sign(
        lower_nonce,
        &authorities.authority_set_id,
        &keys,
    )))]);
    assert!(matches!(
        store.current_policy(&cdn),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::ReleasePolicyInvalid,
            ..
        }))
    ));

    // Replayed older valid_from_ms with same epoch and nonce.
    let mut older_valid_from = base.clone();
    older_valid_from.valid_from_ms -= 1;
    older_valid_from.expires_at_ms -= 1;
    let cdn = MockCdn::new(vec![Ok(to_bytes(&sign(
        older_valid_from,
        &authorities.authority_set_id,
        &keys,
    )))]);
    assert!(matches!(
        store.current_policy(&cdn),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::ReleasePolicyInvalid,
            ..
        }))
    ));

    // Forged signature.
    let mut forged = sign(base.clone(), &authorities.authority_set_id, &keys);
    forged.signatures[0].signature[0] ^= 1;
    let cdn = MockCdn::new(vec![Ok(to_bytes(&forged))]);
    assert!(matches!(
        store.current_policy(&cdn),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::InvalidSignature,
            ..
        }))
    ));

    // Oversized > 64 KiB body.
    let oversized = vec![b' '; MAX_RELEASE_POLICY_BYTES + 1];
    let cdn = MockCdn::new(vec![Ok(oversized)]);
    assert!(matches!(
        store.current_policy(&cdn),
        Err(ClientError::ResponseTooLarge)
    ));

    // Redirect / non-200 status mapped by transport.
    let cdn = MockCdn::new(vec![Err(
        TvcError::new(ErrorCode::DiscoveryUntrusted).into()
    )]);
    assert!(matches!(
        store.current_policy(&cdn),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::DiscoveryUntrusted,
            ..
        }))
    ));
}

#[test]
fn reactive_refresh_updates_policy_once_and_respects_cooldown() {
    let PolicyFixture {
        policy: base,
        authorities,
        trust,
        keys,
    } = fixture(Network::Devnet);
    let initial = sign(base.clone(), &authorities.authority_set_id, &keys);

    let mut updated_policy = base.clone();
    updated_policy.allowed_qos_identity_pcrs = vec![pcrs(0x10), pcrs(0x20)];
    updated_policy.valid_from_ms += 1_000;
    updated_policy.expires_at_ms += 1_000;
    let updated = sign(updated_policy, &authorities.authority_set_id, &keys);

    let mut third_policy = base.clone();
    third_policy.allowed_qos_identity_pcrs = vec![pcrs(0x20)];
    third_policy.valid_from_ms += 20_000;
    third_policy.expires_at_ms += 20_000;
    let third = sign(third_policy, &authorities.authority_set_id, &keys);

    set_clock(base.valid_from_ms + 5_000);
    let store = PolicyStore::new(
        Network::Devnet,
        Some(initial),
        authorities,
        trust,
        Some(DynamicPolicyConfig {
            policy_url: "https://cdn.example/decryption-policy/devnet.json".into(),
            cache_ttl_ms: Some(300_000),
            refresh_cooldown_ms: Some(10_000),
        }),
        test_clock,
    )
    .unwrap();

    let cdn = MockCdn::new(vec![Ok(to_bytes(&updated)), Ok(to_bytes(&third))]);

    // First reactive refresh fetches and adopts the transition policy.
    let refreshed = store.try_reactive_refresh(&cdn).unwrap().map(|(p, _)| p);
    assert_eq!(refreshed, Some(updated));
    assert_eq!(cdn.gets.borrow().len(), 1);

    // Immediate second call within cooldown is rate-limited (no CDN fetch).
    set_clock(base.valid_from_ms + 5_000 + 9_999);
    assert_eq!(store.try_reactive_refresh(&cdn).unwrap(), None);
    assert_eq!(cdn.gets.borrow().len(), 1);

    // After cooldown expires, reactive refresh is allowed again.
    set_clock(base.valid_from_ms + 5_000 + 25_000);
    assert_eq!(
        store.try_reactive_refresh(&cdn).unwrap().map(|(p, _)| p),
        Some(third)
    );
    assert_eq!(cdn.gets.borrow().len(), 2);
}

#[test]
fn cdn_429_rate_limit_falls_back_to_unexpired_policy_and_fails_closed_at_expiry() {
    let PolicyFixture {
        policy: base,
        authorities,
        trust,
        keys,
    } = fixture(Network::Devnet);
    let fallback = sign(base.clone(), &authorities.authority_set_id, &keys);

    set_clock(base.valid_from_ms + 1_000);
    let store = PolicyStore::new(
        Network::Devnet,
        Some(fallback.clone()),
        authorities.clone(),
        trust.clone(),
        Some(DynamicPolicyConfig {
            policy_url: "https://cdn.example/decryption-policy/devnet.json".into(),
            cache_ttl_ms: Some(0),
            refresh_cooldown_ms: Some(0),
        }),
        test_clock,
    )
    .unwrap();

    // Unexpired fallback survives a transient CDN 429.
    let rate_limited = MockCdn::new(vec![
        Err(ClientError::RateLimited {
            retry_after_secs: Some(3),
        }),
        Err(ClientError::RateLimited {
            retry_after_secs: Some(3),
        }),
        Err(ClientError::RateLimited {
            retry_after_secs: Some(3),
        }),
    ]);
    assert_eq!(store.current_policy(&rate_limited).unwrap(), fallback);
    assert_eq!(store.try_reactive_refresh(&rate_limited).unwrap(), None);

    // Once expired, a CDN 429 fails closed with ExpiredRequest.
    set_clock(base.expires_at_ms + 1);
    assert!(matches!(
        store.current_policy(&rate_limited),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::ExpiredRequest,
            ..
        }))
    ));

    // Without any fallback policy, a CDN 429 propagates RateLimited.
    let cold_store = PolicyStore::new(
        Network::Devnet,
        None,
        authorities,
        trust,
        Some(DynamicPolicyConfig::new(
            "https://cdn.example/decryption-policy/devnet.json",
        )),
        test_clock,
    )
    .unwrap();
    let cold_429 = MockCdn::new(vec![Err(ClientError::RateLimited {
        retry_after_secs: Some(7),
    })]);
    assert!(matches!(
        cold_store.current_policy(&cold_429),
        Err(ClientError::RateLimited {
            retry_after_secs: Some(7),
        })
    ));
}

#[test]
fn dynamic_policy_for_network_uses_valid_canonical_cdn_urls() {
    for network in [Network::Devnet, Network::Mainnet] {
        let cfg = DynamicPolicyConfig::for_network(network);
        assert_eq!(
            cfg.policy_url,
            spr_decryption_wire::default_policy_url(network)
        );
        require_https_policy_url(&cfg.policy_url).unwrap();
    }
}
