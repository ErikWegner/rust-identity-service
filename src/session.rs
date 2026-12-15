use time::Duration;

use anyhow::{Context, Result};
use cookie::Key;
use tower_sessions::{Expiry, Session, SessionManagerLayer, service::PrivateCookie};
use tower_sessions_redis_store::{RedisStore, fred::prelude::*};
use tracing::{debug, warn};

pub(crate) type RidserSessionLayer = SessionManagerLayer<RedisStore<Pool>, PrivateCookie>;

pub(crate) static SESSION_KEY_CSRF_TOKEN: &str = "ridser_csrf_token";
pub(crate) static SESSION_KEY_JWT: &str = "ridser_jwt";
pub(crate) static SESSION_KEY_USERID: &str = "ridser_userid";

#[derive(Debug, Clone)]
pub(crate) enum SameSiteSetting {
    None,
    Lax,
    Strict,
}

impl SameSiteSetting {
    pub(crate) fn from_env_string(value: Option<String>) -> Self {
        match value.as_deref().map(|s| s.to_lowercase()).as_deref() {
            Some("none") => SameSiteSetting::None,
            Some("lax") => SameSiteSetting::Lax,
            Some("strict") => SameSiteSetting::Strict,
            _ => SameSiteSetting::None, // Default to None if not set or invalid
        }
    }

    pub(crate) fn to_tower_sessions_same_site(&self) -> tower_sessions::cookie::SameSite {
        match self {
            SameSiteSetting::None => tower_sessions::cookie::SameSite::None,
            SameSiteSetting::Lax => tower_sessions::cookie::SameSite::Lax,
            SameSiteSetting::Strict => tower_sessions::cookie::SameSite::Strict,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SessionSetup {
    pub(crate) secret: String,
    pub(crate) cookie_name: String,
    pub(crate) cookie_path: String,
    pub(crate) cookie_domain: Option<String>,
    pub(crate) ttl: Option<Duration>,
    pub(crate) secure_cookie: bool,
    pub(crate) same_site: SameSiteSetting,
}

impl SessionSetup {
    pub(crate) fn get_session_layer(&self, store: RedisStore<Pool>) -> Result<RidserSessionLayer> {
        debug!("📦 Preparing session");
        let mut session_layer = SessionManagerLayer::new(store)
            .with_private(Key::from(self.secret.as_bytes()))
            .with_name(self.cookie_name.clone())
            .with_secure(self.secure_cookie)
            .with_path(self.cookie_path.clone())
            .with_same_site(self.same_site.to_tower_sessions_same_site())
            .with_expiry(Expiry::OnInactivity(
                self.ttl.unwrap_or_else(|| Duration::hours(1)),
            ));

        if let Some(ref domain) = self.cookie_domain {
            session_layer = session_layer.with_domain(domain.clone());
        }

        Ok(session_layer)
    }

    pub(crate) fn cookie_name(&self) -> &str {
        &self.cookie_name
    }
}

pub(crate) async fn redis_cons(connection_url: &str) -> Result<(RedisStore<Pool>, Pool)> {
    debug!(
        "📦 Establishing redis session connection to {}",
        connection_url
    );

    let pool = Pool::new(
        Config::from_url(connection_url).context("Invalid redis connection url")?,
        Some(PerformanceConfig {
            default_command_timeout: core::time::Duration::from_millis(300),
            ..Default::default()
        }),
        None,
        Some(ReconnectPolicy::new_constant(0, 5_000)),
        6,
    )
    .context("Redis setup")?;
    let _redis_conn = pool.connect();
    pool.wait_for_connect()
        .await
        .with_context(|| format!("Initial connection attempt to redis: {connection_url}"))?;

    let session_store = RedisStore::new(pool.clone());
    Ok((session_store, pool))
}

/// Remove the data associated with the session identifier from the store.
/// Create a new session
pub(crate) async fn purge_store_and_regenerate_session(session: &Session, client: &Client) {
    if let Some(key) = session.id() {
        let key = key.to_string();
        let _: Result<(), _> = client.del::<_, String>(key).await;
    }
    let _: Result<(), _> = session.flush().await;
    let _ = session.save().await;
}

pub(crate) const BACKCHANNEL_SID_INDEX_PREFIX: &str = "ridser:backchannel:sid:";
pub(crate) const BACKCHANNEL_SUB_INDEX_PREFIX: &str = "ridser:backchannel:sub:";

fn sid_index_key(sid: &str) -> String {
    format!("{BACKCHANNEL_SID_INDEX_PREFIX}{sid}")
}

fn sub_index_key(sub: &str) -> String {
    format!("{BACKCHANNEL_SUB_INDEX_PREFIX}{sub}")
}

/// Add a session id to the backchannel lookup indexes (by `sub`, and by `sid` when present).
/// Best-effort: each index is attempted independently, failures are logged at
/// `warn!` and ignored — indexing must never fail a login or refresh. (The
/// backchannel logout path itself propagates errors; see `session_ids_for_*`.)
pub(crate) async fn index_session(client: &Pool, session_id: &str, sub: &str, sid: Option<&str>) {
    let redis = client.next();
    let result: Result<i64, _> = redis.sadd(sub_index_key(sub), session_id).await;
    if let Err(e) = result {
        warn!("Failed to index session by sub: {e}");
    }
    if let Some(sid) = sid {
        let result: Result<i64, _> = redis.sadd(sid_index_key(sid), session_id).await;
        if let Err(e) = result {
            warn!("Failed to index session by sid: {e}");
        }
    }
}

/// Remove a session id from the backchannel lookup indexes.
pub(crate) async fn remove_session_from_indexes(
    client: &Pool,
    session_id: &str,
    sub: &str,
    sid: Option<&str>,
) {
    let redis = client.next();
    let result: Result<i64, _> = redis.srem(sub_index_key(sub), session_id).await;
    if let Err(e) = result {
        warn!("Failed to remove session from sub index: {e}");
    }
    if let Some(sid) = sid {
        let result: Result<i64, _> = redis.srem(sid_index_key(sid), session_id).await;
        if let Err(e) = result {
            warn!("Failed to remove session from sid index: {e}");
        }
    }
}

async fn session_ids_for_key(client: &Pool, key: &str) -> Result<Vec<String>> {
    let redis = client.next();
    let members: Vec<String> = redis
        .smembers(key.to_string())
        .await
        .with_context(|| format!("failed to read session index {key}"))?;

    let mut alive = Vec::new();
    for member in members {
        // An EXISTS error must not be treated as "session gone": pruning on
        // error would drop live index entries. Propagate instead.
        let exists: i64 = redis
            .exists(member.clone())
            .await
            .with_context(|| format!("failed to check session key {member}"))?;
        if exists > 0 {
            alive.push(member);
        } else {
            // Pruning a known-dead entry is best-effort cleanup; a failure
            // here leaves a stale member that the next lookup retries.
            let result: Result<i64, _> = redis.srem(key.to_string(), member.clone()).await;
            if let Err(e) = result {
                warn!("Failed to prune stale session index entry {member}: {e}");
            }
        }
    }
    Ok(alive)
}

pub(crate) async fn session_ids_for_sid(client: &Pool, sid: &str) -> Result<Vec<String>> {
    session_ids_for_key(client, &sid_index_key(sid)).await
}

pub(crate) async fn session_ids_for_sub(client: &Pool, sub: &str) -> Result<Vec<String>> {
    session_ids_for_key(client, &sub_index_key(sub)).await
}

/// Delete the given sessions from the store and remove them from the indexes
/// for the provided `sub`/`sid` (when given).
///
/// Returns `Err` if any session record could not be deleted (remaining ids
/// are still attempted). Index-removal failures after a successful delete are
/// logged at `warn!` only: the session record is authoritative, and a stale
/// index member is pruned by the next lookup's existence check.
pub(crate) async fn delete_sessions(
    client: &Pool,
    session_ids: &[String],
    sub: Option<&str>,
    sid: Option<&str>,
) -> Result<()> {
    let redis = client.next();
    let mut first_error: Option<anyhow::Error> = None;
    for session_id in session_ids {
        let result: Result<i64, _> = redis.del(session_id.clone()).await;
        if let Err(e) = result {
            warn!("Failed to delete session {session_id}: {e}");
            if first_error.is_none() {
                first_error = Some(anyhow::anyhow!(
                    "failed to delete session {session_id}: {e}"
                ));
            }
            continue;
        }
        if let Some(sub) = sub {
            let result: Result<i64, _> = redis.srem(sub_index_key(sub), session_id.clone()).await;
            if let Err(e) = result {
                warn!("Failed to remove session from sub index: {e}");
            }
        }
        if let Some(sid) = sid {
            let result: Result<i64, _> = redis.srem(sid_index_key(sid), session_id.clone()).await;
            if let Err(e) = result {
                warn!("Failed to remove session from sid index: {e}");
            }
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use tower_sessions_redis_store::fred::types::{Expiration, SetOptions};

    use super::*;

    async fn test_pool() -> Pool {
        let url = std::env::var("RIDSER_TEST_REDIS_URL")
            .unwrap_or_else(|_| "redis://127.0.0.1:6379/".to_string());
        let (_, pool) = redis_cons(&url).await.expect("redis connection");
        pool
    }

    fn unique(label: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        format!("{label}-{nanos}")
    }

    async fn create_dummy_session(pool: &Pool, session_id: &str) {
        let client = pool.next();
        let _: Option<String> = client
            .set(
                session_id.to_string(),
                "dummy-session-data",
                None::<Expiration>,
                None::<SetOptions>,
                false,
            )
            .await
            .expect("create dummy session key");
    }

    async fn session_key_exists(pool: &Pool, session_id: &str) -> bool {
        let client = pool.next();
        let count: i64 = client
            .exists(session_id.to_string())
            .await
            .expect("exists check");
        count > 0
    }

    #[tokio::test]
    async fn test_index_session_and_lookup_by_sid_and_sub() {
        // Arrange
        let pool = test_pool().await;
        let session_id = unique("sess-a");
        let sub = unique("user-1");
        let sid = unique("sid-1");
        create_dummy_session(&pool, &session_id).await;

        // Act
        index_session(&pool, &session_id, &sub, Some(&sid)).await;

        // Assert
        let by_sid = session_ids_for_sid(&pool, &sid)
            .await
            .expect("lookup by sid");
        assert_eq!(by_sid, vec![session_id.clone()]);
        let by_sub = session_ids_for_sub(&pool, &sub)
            .await
            .expect("lookup by sub");
        assert_eq!(by_sub, vec![session_id.clone()]);
        assert!(
            session_ids_for_sid(&pool, "sid-other")
                .await
                .expect("lookup unknown sid")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_lookup_prunes_stale_members() {
        // Arrange: index member without a backing session key
        let pool = test_pool().await;
        let sid = unique("sid-stale");
        let client = pool.next();
        let key = format!("{BACKCHANNEL_SID_INDEX_PREFIX}{sid}");
        let _: i64 = client
            .sadd(key.clone(), "no-such-session")
            .await
            .expect("sadd stale member");

        // Act
        let result = session_ids_for_sid(&pool, &sid)
            .await
            .expect("lookup stale sid");

        // Assert: empty result and set pruned
        assert!(result.is_empty());
        let members: Vec<String> = client.smembers(key).await.expect("smembers");
        assert!(
            members.is_empty(),
            "stale member should be pruned: {members:?}"
        );
    }

    #[tokio::test]
    async fn test_delete_sessions_removes_keys_and_memberships() {
        // Arrange
        let pool = test_pool().await;
        let sub = unique("user-del");
        let sid = unique("sid-del");
        let first = unique("sess-first");
        let second = unique("sess-second");
        create_dummy_session(&pool, &first).await;
        create_dummy_session(&pool, &second).await;
        index_session(&pool, &first, &sub, Some(&sid)).await;
        index_session(&pool, &second, &sub, Some(&sid)).await;

        // Act
        delete_sessions(&pool, std::slice::from_ref(&first), Some(&sub), Some(&sid))
            .await
            .expect("delete sessions");

        // Assert
        assert!(
            !session_key_exists(&pool, &first).await,
            "deleted session key should be gone"
        );
        assert!(session_key_exists(&pool, &second).await);
        assert_eq!(
            session_ids_for_sid(&pool, &sid)
                .await
                .expect("lookup by sid"),
            vec![second.clone()]
        );
        assert_eq!(
            session_ids_for_sub(&pool, &sub)
                .await
                .expect("lookup by sub"),
            vec![second]
        );
    }
}
