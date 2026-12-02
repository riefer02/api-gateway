use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use crate::auth::store::{ApiKeyStore, AuditIntent, KeyPage, KeySummary, NewApiKey, StoreError};
use crate::auth::{AccountStatus, ApiKeyId, ClientId, Credential, SecretVerifier};

/// Postgres channel used to tell every replica that a key was revoked.
pub(crate) const REVOCATION_CHANNEL: &str = "api_key_revoked";

/// How long "this key id does not exist" is remembered. Short, because a key
/// created a moment ago must still work.
const NEGATIVE_TTL: Duration = Duration::from_secs(5);

/// Small sharded TTL cache.
///
/// Deliberately not a general-purpose cache: no eviction callbacks, no weight
/// accounting. Entries expire lazily on read and each shard is swept at most
/// once every 30 seconds, so a full shard never turns a request into a scan.
pub(crate) struct TtlCache<K, V> {
    shards: Vec<Mutex<Shard<K, V>>>,
    ttl: Duration,
    max_entries_per_shard: usize,
}

struct Shard<K, V> {
    entries: HashMap<K, Entry<V>>,
    last_swept: Instant,
}

struct Entry<V> {
    value: V,
    expires_at: Instant,
}

impl<K, V> TtlCache<K, V>
where
    K: Hash + Eq + Clone,
    V: Clone,
{
    /// A hard per-shard cap keeps a hostile client from growing the map at
    /// request rate between sweeps.
    pub(crate) fn with_capacity(ttl: Duration, max_entries: usize) -> Self {
        const SHARDS: usize = 16;

        Self {
            shards: (0..SHARDS)
                .map(|_| {
                    Mutex::new(Shard {
                        entries: HashMap::new(),
                        last_swept: Instant::now(),
                    })
                })
                .collect(),
            ttl,
            max_entries_per_shard: (max_entries / SHARDS).max(1),
        }
    }

    pub(crate) fn get(&self, key: &K) -> Option<V> {
        let now = Instant::now();
        let shard = self.shard(key);
        let mut shard = shard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        match shard.entries.get(key) {
            Some(entry) if entry.expires_at > now => Some(entry.value.clone()),
            Some(_) => {
                shard.entries.remove(key);
                None
            }
            None => None,
        }
    }

    pub(crate) fn insert(&self, key: K, value: V) {
        let now = Instant::now();
        let shard = self.shard(&key);
        let mut shard = shard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if now.saturating_duration_since(shard.last_swept) > Duration::from_secs(30) {
            shard
                .entries
                .retain(|_, entry| entry.expires_at > now);
            shard.last_swept = now;
        }

        // Hard cap: a hostile client must not grow the map between sweeps.
        // Re-inserting an existing key must not evict a different live entry,
        // and evicting the soonest-to-expire entry avoids churn.
        if shard.entries.len() >= self.max_entries_per_shard
            && !shard.entries.contains_key(&key)
            && let Some(oldest) = shard
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| key.clone())
        {
            shard.entries.remove(&oldest);
        }

        shard.entries.insert(
            key,
            Entry {
                value,
                expires_at: now + self.ttl,
            },
        );
    }

    pub(crate) fn invalidate(&self, key: &K) {
        self.shard(key)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .remove(key);
    }

    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entries
                .clear();
        }
    }

    pub(crate) fn retain<F>(&self, mut keep: F)
    where
        F: FnMut(&K, &V) -> bool,
    {
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entries
                .retain(|key, entry| keep(key, &entry.value));
        }
    }

    fn shard(&self, key: &K) -> &Mutex<Shard<K, V>> {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let index = (hasher.finish() as usize) % self.shards.len();

        &self.shards[index]
    }
}

/// Wraps a credential store with a short-lived read cache.
///
/// The cache bounds how long a revocation can go unnoticed *across processes*.
/// In-process revocations invalidate immediately, and remote ones arrive over
/// [`REVOCATION_CHANNEL`], so the TTL is only the fallback.
pub(crate) struct CachedApiKeyStore {
    inner: Arc<dyn ApiKeyStore>,
    cache: TtlCache<ApiKeyId, Credential>,
    /// Unknown keys are cached briefly so credential scanners cannot turn every
    /// request into a database round trip.
    negative: TtlCache<ApiKeyId, ()>,
    /// Per-account status, for OAuth callers that have no credential row.
    /// Keyed by `(tenant_id, client_id)`; unknown accounts are cached as active
    /// for the same TTL because the IdP may assert them before the operator
    /// creates a control-plane row.
    status: TtlCache<(String, String), AccountStatus>,
    /// Recently revoked ids. A lookup that raced a *local* revoke must not
    /// re-cache the pre-revocation row. Remote notifications are only hints:
    /// tombstoning them would let any database role deny a known key id for
    /// the tombstone lifetime.
    tombstones: TtlCache<ApiKeyId, ()>,
    /// Bumped on every invalidation. A lookup captures it before the store
    /// read and refuses to insert if it changed while the read was in flight.
    generation: AtomicU64,
}

impl CachedApiKeyStore {
    pub(crate) fn new(inner: Arc<dyn ApiKeyStore>, ttl: Duration) -> Self {
        // The tombstone must outlive the positive cache; otherwise a revoke
        // with a long TTL can be undone by a lookup that started before it.
        let tombstone_ttl = (ttl + Duration::from_secs(1)).max(Duration::from_secs(60));

        Self {
            inner,
            cache: TtlCache::with_capacity(ttl, 262_144),
            negative: TtlCache::with_capacity(NEGATIVE_TTL, 4_096),
            status: TtlCache::with_capacity(ttl, 4_096),
            tombstones: TtlCache::with_capacity(tombstone_ttl, 4_096),
            generation: AtomicU64::new(0),
        }
    }

    /// A local revoke is authoritative: drop the entry and block re-insertion
    /// until the database write is visible to every in-flight lookup.
    fn invalidate_local(&self, key_id: &ApiKeyId) {
        self.generation
            .fetch_add(1, Ordering::AcqRel);
        self.cache.invalidate(key_id);
        self.negative.invalidate(key_id);
        self.tombstones
            .insert(key_id.clone(), ());
    }

    /// A remote notification is only a hint. The next lookup re-reads the
    /// database; a forged payload cannot deny a key.
    fn invalidate_remote(&self, key_id: &ApiKeyId) {
        self.generation
            .fetch_add(1, Ordering::AcqRel);
        self.cache.invalidate(key_id);
        self.negative.invalidate(key_id);
    }
}

#[async_trait::async_trait]
impl ApiKeyStore for CachedApiKeyStore {
    async fn upgrade_verifier(
        &self,
        key_id: &ApiKeyId,
        verifier: SecretVerifier,
    ) -> Result<(), StoreError> {
        self.inner
            .upgrade_verifier(key_id, verifier)
            .await?;
        // A read that raced the upgrade must not put the old row back.
        self.generation
            .fetch_add(1, Ordering::AcqRel);
        self.cache.invalidate(key_id);

        Ok(())
    }

    async fn find_by_key_id(&self, key_id: &ApiKeyId) -> Result<Option<Credential>, StoreError> {
        if self.tombstones.get(key_id).is_some() {
            metrics::counter!(crate::metric_names::AUTH_CACHE_TOTAL, "result" => "revoked")
                .increment(1);
            return Ok(None);
        }

        if self.negative.get(key_id).is_some() {
            metrics::counter!(crate::metric_names::AUTH_CACHE_TOTAL, "result" => "negative")
                .increment(1);
            return Ok(None);
        }

        if let Some(credential) = self.cache.get(key_id) {
            metrics::counter!(crate::metric_names::AUTH_CACHE_TOTAL, "result" => "hit")
                .increment(1);
            return Ok(Some(credential));
        }

        metrics::counter!(crate::metric_names::AUTH_CACHE_TOTAL, "result" => "miss").increment(1);
        let generation = self.generation.load(Ordering::Acquire);

        let credential = self
            .inner
            .find_by_key_id(key_id)
            .await?;

        // A revoke that landed while the store read was in flight must win.
        if self.generation.load(Ordering::Acquire) == generation {
            match &credential {
                Some(credential) => self
                    .cache
                    .insert(key_id.clone(), credential.clone()),
                None => self.negative.insert(key_id.clone(), ()),
            }
        }

        Ok(credential)
    }

    async fn account_status(
        &self,
        tenant_id: &str,
        client_id: &str,
    ) -> Result<AccountStatus, StoreError> {
        let key = (tenant_id.to_owned(), client_id.to_owned());

        if let Some(status) = self.status.get(&key) {
            return Ok(status);
        }

        let generation = self.generation.load(Ordering::Acquire);
        let status = self
            .inner
            .account_status(tenant_id, client_id)
            .await?;

        // A status change that landed while the read was in flight must win.
        if self.generation.load(Ordering::Acquire) == generation {
            self.status.insert(key, status);
        }

        Ok(status)
    }

    #[cfg(test)]
    async fn revoke_by_key_id(&self, key_id: &ApiKeyId) -> Result<bool, StoreError> {
        // Invalidate first: a failed revoke is retried by the caller, and a
        // stale hit would keep a revoked key alive for the TTL.
        self.invalidate_local(key_id);

        self.inner
            .revoke_by_key_id(key_id)
            .await
    }

    async fn list_for_client(
        &self,
        client_id: &ClientId,
        page: KeyPage,
    ) -> Result<Vec<KeySummary>, StoreError> {
        // A control-plane read: never served from the credential cache, which
        // is keyed by id and holds no listing.
        self.inner
            .list_for_client(client_id, page)
            .await
    }

    #[cfg(test)]
    async fn insert_key(&self, key: NewApiKey) -> Result<(), StoreError> {
        // A negative entry for this id would hide the new key, so publish the
        // invalidation before writing.
        self.negative.invalidate(&key.key_id);
        self.tombstones.invalidate(&key.key_id);

        self.inner.insert_key(key).await
    }

    #[cfg(test)]
    async fn rotate_key(&self, old: &ApiKeyId, new: NewApiKey) -> Result<bool, StoreError> {
        // The old id must not be served after this call, whether it succeeds or
        // not. The new id is a live credential: clear a negative entry, but do
        // not tombstone it.
        self.invalidate_local(old);
        self.negative.invalidate(&new.key_id);
        self.tombstones.invalidate(&new.key_id);

        self.inner.rotate_key(old, new).await
    }

    #[cfg(test)]
    async fn replace_key(&self, new: NewApiKey) -> Result<(), StoreError> {
        // A positive entry for the old row would outlive the replacement.
        self.generation
            .fetch_add(1, Ordering::AcqRel);
        self.cache.invalidate(&new.key_id);
        self.negative.invalidate(&new.key_id);
        self.tombstones.invalidate(&new.key_id);

        self.inner.replace_key(new).await
    }

    fn invalidate_all(&self) {
        // Cached credentials embed the tenant and client status. A suspension
        // is a security action, so it cannot wait for the TTL.
        self.generation
            .fetch_add(1, Ordering::AcqRel);
        self.cache.clear();
        self.negative.clear();
        self.status.clear();
    }

    fn invalidate_account(&self, tenant_id: Option<&str>, client_id: Option<&str>) {
        self.generation
            .fetch_add(1, Ordering::AcqRel);

        self.cache.retain(|_, credential| {
            if tenant_id.is_some_and(|tenant| credential.tenant.id.as_str() == tenant) {
                return false;
            }

            if client_id.is_some_and(|client| credential.client.id.as_str() == client) {
                return false;
            }

            true
        });

        self.status
            .retain(|(tenant, client), _| {
                !tenant_id.is_some_and(|wanted| tenant == wanted)
                    && !client_id.is_some_and(|wanted| client == wanted)
            });

        // Negative entries carry only a key id, so they cannot be attributed
        // to an account. Clearing them costs a bounded re-read for scanners.
        self.negative.clear();
    }

    async fn insert_key_with_audit(
        &self,
        key: NewApiKey,
        audit: Option<AuditIntent>,
    ) -> Result<(), StoreError> {
        self.negative.invalidate(&key.key_id);
        self.tombstones.invalidate(&key.key_id);

        self.inner
            .insert_key_with_audit(key, audit)
            .await
    }

    async fn rotate_key_with_audit(
        &self,
        old: &ApiKeyId,
        new: NewApiKey,
        audit: Vec<AuditIntent>,
    ) -> Result<bool, StoreError> {
        self.invalidate_local(old);
        self.negative.invalidate(&new.key_id);
        self.tombstones.invalidate(&new.key_id);

        self.inner
            .rotate_key_with_audit(old, new, audit)
            .await
    }

    async fn revoke_by_key_id_with_audit(
        &self,
        key_id: &ApiKeyId,
        audit: Option<AuditIntent>,
    ) -> Result<bool, StoreError> {
        self.invalidate_local(key_id);

        self.inner
            .revoke_by_key_id_with_audit(key_id, audit)
            .await
    }

    async fn replace_key_with_audit(
        &self,
        new: NewApiKey,
        audit: Option<AuditIntent>,
    ) -> Result<(), StoreError> {
        self.generation
            .fetch_add(1, Ordering::AcqRel);
        self.cache.invalidate(&new.key_id);
        self.negative.invalidate(&new.key_id);
        self.tombstones.invalidate(&new.key_id);

        self.inner
            .replace_key_with_audit(new, audit)
            .await
    }
}

/// Keeps every replica's cache honest: a revoke anywhere is broadcast on a
/// Postgres channel, so no replica serves a revoked key past the write.
pub(crate) async fn listen_for_revocations(pool: sqlx::PgPool, store: Arc<CachedApiKeyStore>) {
    loop {
        let Ok(mut listener) = sqlx::postgres::PgListener::connect_with(&pool).await else {
            tracing::warn!("could not connect the revocation listener; retrying");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };

        if listener
            .listen(REVOCATION_CHANNEL)
            .await
            .is_err()
        {
            tracing::warn!("could not subscribe to revocation events; retrying");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }

        tracing::info!("listening for cross-replica revocation events");

        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let payload = notification.payload();

                    if payload == "*" {
                        // Fallback for an id too long to name in a notification.
                        store.invalidate_all();
                        tracing::debug!("credential cache cleared after an account status change");
                    } else if let Some(tenant) = payload.strip_prefix("tenant:") {
                        store.invalidate_account(Some(tenant), None);
                        tracing::debug!(tenant, "tenant credentials invalidated");
                    } else if let Some(client) = payload.strip_prefix("client:") {
                        store.invalidate_account(None, Some(client));
                        tracing::debug!(client, "client credentials invalidated");
                    } else {
                        store.invalidate_remote(&ApiKeyId(payload.to_owned()));
                        tracing::debug!(key_id = payload, "cache invalidated");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "revocation listener disconnected; reconnecting");
                    break;
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::auth::store::{InMemoryApiKeyStore, NewApiKey};
    use crate::auth::{ApiKeyId, ClientId};

    fn key(id: &str) -> NewApiKey {
        NewApiKey {
            key_id: ApiKeyId(id.to_owned()),
            client_id: ClientId("client".to_owned()),
            verifier: crate::auth::SecretVerifier([1_u8; 32]),
            verifier_version: 2,
            scopes: HashSet::new(),
            expires_at: None,
        }
    }

    fn store_with_key(ttl: Duration) -> (Arc<dyn ApiKeyStore>, CachedApiKeyStore) {
        let inner: Arc<dyn ApiKeyStore> = Arc::new(InMemoryApiKeyStore::default());
        let cached = CachedApiKeyStore::new(Arc::clone(&inner), ttl);

        (inner, cached)
    }

    #[tokio::test]
    async fn serves_the_second_read_from_cache() {
        let (inner, store) = store_with_key(Duration::from_secs(30));
        inner
            .insert_key(key("k1"))
            .await
            .expect("insert");

        assert!(
            store
                .find_by_key_id(&ApiKeyId("k1".to_owned()))
                .await
                .unwrap()
                .is_some()
        );

        inner
            .revoke_by_key_id(&ApiKeyId("k1".to_owned()))
            .await
            .unwrap();

        let cached = store
            .find_by_key_id(&ApiKeyId("k1".to_owned()))
            .await
            .unwrap()
            .unwrap();

        assert!(cached.key.revoked_at.is_none(), "served from cache");
    }

    #[tokio::test]
    async fn remote_invalidation_is_a_hint_not_a_tombstone() {
        let (inner, store) = store_with_key(Duration::from_secs(30));
        inner
            .insert_key(key("k1"))
            .await
            .expect("insert");

        assert!(
            store
                .find_by_key_id(&ApiKeyId("k1".to_owned()))
                .await
                .unwrap()
                .is_some()
        );

        // A forged pg_notify payload is untrusted. It may drop the cache entry,
        // but the next lookup must re-read Postgres rather than deny the key.
        store.invalidate_remote(&ApiKeyId("k1".to_owned()));

        assert!(
            store
                .find_by_key_id(&ApiKeyId("k1".to_owned()))
                .await
                .unwrap()
                .is_some(),
            "an unverified notification must not revoke an active key"
        );
    }

    #[tokio::test]
    async fn revoke_invalidates_the_cache() {
        let (inner, store) = store_with_key(Duration::from_secs(30));
        inner
            .insert_key(key("k1"))
            .await
            .expect("insert");

        store
            .find_by_key_id(&ApiKeyId("k1".to_owned()))
            .await
            .unwrap();
        assert!(
            store
                .revoke_by_key_id(&ApiKeyId("k1".to_owned()))
                .await
                .unwrap()
        );

        assert!(
            store
                .find_by_key_id(&ApiKeyId("k1".to_owned()))
                .await
                .unwrap()
                .is_none(),
            "a revoked key is never served, and the tombstone skips the database"
        );
    }

    #[tokio::test]
    async fn unknown_keys_are_negatively_cached() {
        let (_inner, store) = store_with_key(Duration::from_secs(30));

        assert!(
            store
                .find_by_key_id(&ApiKeyId("missing".to_owned()))
                .await
                .unwrap()
                .is_none()
        );

        // Creating the key must not stay hidden behind the negative entry.
        store
            .insert_key(key("missing"))
            .await
            .expect("insert");

        assert!(
            store
                .find_by_key_id(&ApiKeyId("missing".to_owned()))
                .await
                .unwrap()
                .is_some(),
            "insert clears the negative entry"
        );
    }

    #[tokio::test]
    async fn account_status_is_cached_until_the_account_is_invalidated() {
        let inner = Arc::new(crate::auth::store::InMemoryApiKeyStore::default());
        let cached = CachedApiKeyStore::new(
            Arc::clone(&inner) as Arc<dyn ApiKeyStore>,
            Duration::from_secs(60),
        );

        inner
            .insert_key(key("k1"))
            .await
            .expect("insert");

        assert_eq!(
            cached
                .account_status("tenant-in-memory", "client")
                .await
                .expect("status"),
            AccountStatus::Active
        );

        inner
            .set_statuses(AccountStatus::Suspended, AccountStatus::Active)
            .expect("suspend");

        assert_eq!(
            cached
                .account_status("tenant-in-memory", "client")
                .await
                .expect("cached status"),
            AccountStatus::Active,
            "a cached status must not hit the store again"
        );

        cached.invalidate_account(Some("tenant-in-memory"), None);

        assert_eq!(
            cached
                .account_status("tenant-in-memory", "client")
                .await
                .expect("reloaded status"),
            AccountStatus::Suspended,
            "invalidation must expose the suspension immediately"
        );
    }

    #[tokio::test]
    async fn entries_expire() {
        let (inner, store) = store_with_key(Duration::from_millis(50));
        inner
            .insert_key(key("k1"))
            .await
            .expect("insert");

        store
            .find_by_key_id(&ApiKeyId("k1".to_owned()))
            .await
            .unwrap();
        inner
            .revoke_by_key_id(&ApiKeyId("k1".to_owned()))
            .await
            .unwrap();

        std::thread::sleep(Duration::from_millis(60));

        let reloaded = store
            .find_by_key_id(&ApiKeyId("k1".to_owned()))
            .await
            .unwrap()
            .unwrap();

        assert!(reloaded.key.revoked_at.is_some(), "expired entry reloaded");
    }

    #[tokio::test]
    async fn rotation_invalidates_the_old_key_and_publishes_the_new_one() {
        let (_, store) = store_with_key(Duration::from_secs(60));

        store
            .insert_key(key("old"))
            .await
            .expect("insert old");

        // Warm the positive cache for the old id and the negative cache for the
        // replacement: rotation must defeat both.
        assert!(
            store
                .find_by_key_id(&ApiKeyId("old".to_owned()))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .find_by_key_id(&ApiKeyId("new".to_owned()))
                .await
                .unwrap()
                .is_none()
        );

        assert!(
            store
                .rotate_key(&ApiKeyId("old".to_owned()), key("new"))
                .await
                .expect("rotate")
        );

        assert!(
            store
                .find_by_key_id(&ApiKeyId("old".to_owned()))
                .await
                .unwrap()
                .is_none(),
            "the old id must not be served after a local rotation"
        );
        assert!(
            store
                .find_by_key_id(&ApiKeyId("new".to_owned()))
                .await
                .unwrap()
                .is_some(),
            "a cached miss must not hide the replacement"
        );
    }
}
