use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use anyhow::Result;
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_macros::debug_handler;
use tower_sessions::Session;
use tower_sessions_redis_store::fred::clients::Pool;
use tracing::debug;

use crate::{
    auth::SessionTokens,
    session::{SESSION_KEY_JWT, SESSION_KEY_USERID, index_session, remove_session_from_indexes},
};

use super::OIDCClient;

#[derive(Debug)]
pub(crate) struct RefreshLockManager {
    inner: RwLock<HashSet<String>>,
    remaining_secs_threshold: u64,
}

impl RefreshLockManager {
    pub(crate) fn new(remaining_secs_threshold: u64) -> Self {
        Self {
            inner: (RwLock::new(HashSet::new())),
            remaining_secs_threshold,
        }
    }

    fn user_is_refreshing(&self, userid: &String) -> bool {
        let refreshing_users = self.inner.read().unwrap();
        refreshing_users.contains(userid)
    }

    fn set_user_is_refreshing(&self, userid: &str) {
        let userid = userid.to_string();
        let mut refreshing_users = self.inner.write().unwrap();
        refreshing_users.insert(userid);
    }

    fn remove_user_is_refreshing(&self, userid: &str) {
        let mut refreshing_users = self.inner.write().unwrap();
        refreshing_users.remove(userid);
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RefreshState {
    pub(crate) refresh_lock: Arc<RefreshLockManager>,
    pub(crate) client: Arc<OIDCClient>,
    pub(crate) redis: Pool,
}

#[debug_handler]
pub(crate) async fn refresh(
    State(refresh_state): State<RefreshState>,
    session: Session,
) -> Result<Response, Response> {
    let userid = session
        .get::<String>(SESSION_KEY_USERID)
        .await
        .unwrap_or(None)
        .ok_or_else(|| {
            debug!("No user id in session");
            (StatusCode::UNAUTHORIZED, "Unauthorized").into_response()
        })?;

    if refresh_state.refresh_lock.user_is_refreshing(&userid) {
        return Err((StatusCode::CONFLICT, "Refresh pending...").into_response());
    }

    let session_tokens: SessionTokens = session
        .get(SESSION_KEY_JWT)
        .await
        .unwrap_or(None)
        .ok_or_else(|| {
            debug!("No tokens in session");
            (StatusCode::UNAUTHORIZED, "Unauthorized").into_response()
        })?;

    if session_tokens.ttl_gt(refresh_state.refresh_lock.remaining_secs_threshold) {
        return Err((StatusCode::BAD_REQUEST, "Refresh too early".to_string()).into_response());
    }

    let old_sid = session_tokens.sid().map(str::to_string);

    let refresh_token = session_tokens.refresh_token().ok_or_else(|| {
        debug!("No refresh token in session");
        (StatusCode::BAD_REQUEST, "Refresh token missing").into_response()
    })?;

    let response = tokio::spawn(async move {
        refresh_state.refresh_lock.set_user_is_refreshing(&userid);

        let jwt = refresh_state
            .client
            .refresh_token(refresh_token.as_str())
            .await;
        let response = match jwt {
            Ok(jwt) => {
                let new_sid = jwt.sid().map(str::to_string);
                if let Some(session_id) = session.id() {
                    let session_id = session_id.to_string();
                    if old_sid.is_some() && old_sid != new_sid {
                        remove_session_from_indexes(
                            &refresh_state.redis,
                            &session_id,
                            &userid,
                            old_sid.as_deref(),
                        )
                        .await;
                    }
                    index_session(
                        &refresh_state.redis,
                        &session_id,
                        &userid,
                        new_sid.as_deref(),
                    )
                    .await;
                }
                let _ = session.insert(SESSION_KEY_JWT, jwt).await;
                (StatusCode::OK, Json("Refresh successful")).into_response()
            }
            Err(e) => {
                debug!("Failed to refresh token: {}", e);
                (
                    StatusCode::BAD_REQUEST,
                    "Failed to refresh token".to_string(),
                )
                    .into_response()
            }
        };

        refresh_state
            .refresh_lock
            .remove_user_is_refreshing(&userid);
        response
    })
    .await
    .expect("Thread panicked");

    Ok(response)
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request, http::StatusCode, http::header::COOKIE};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::auth::tests::MockSetup;

    #[tokio::test]
    async fn test_refresh() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let session_cookie = m.setup_authenticated_state(&mut app).await;
        m.setup_refresh_token_response("refresh nonce").await;

        // Act
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/auth/refresh")
                    .header(COOKIE, session_cookie)
                    .method("POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .expect("collect")
                .to_bytes()
                .to_vec(),
        )
        .unwrap();

        // Assert
        assert_eq!(status, StatusCode::OK, "response should be ok, but {body}");
    }

    #[tokio::test]
    async fn test_refresh_reindexes_on_sid_change() {
        use tower_sessions_redis_store::fred::prelude::*;

        use crate::auth::random_alphanumeric_string;

        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let old_sid = format!("sid-old-{}", random_alphanumeric_string(12));
        let new_sid = format!("sid-new-{}", random_alphanumeric_string(12));
        let session_cookie = m
            .setup_authenticated_state_with_sid(&mut app, Some(&old_sid))
            .await;
        let pool = m.redis_pool();
        let client = pool.next();
        let by_old_sid: Vec<String> = client
            .smembers(format!("ridser:backchannel:sid:{old_sid}"))
            .await
            .expect("smembers old sid");
        assert_eq!(by_old_sid.len(), 1, "login should index session by old sid");
        let session_id = by_old_sid[0].clone();
        m.setup_refresh_token_response_with_sid(Some(&new_sid))
            .await;

        // Act
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/auth/refresh")
                    .header(COOKIE, session_cookie)
                    .method("POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Assert
        let by_old_sid_after: Vec<String> = client
            .smembers(format!("ridser:backchannel:sid:{old_sid}"))
            .await
            .expect("smembers old sid after refresh");
        assert!(
            !by_old_sid_after.contains(&session_id),
            "old sid index should no longer contain the session"
        );
        let by_new_sid: Vec<String> = client
            .smembers(format!("ridser:backchannel:sid:{new_sid}"))
            .await
            .expect("smembers new sid after refresh");
        assert!(
            by_new_sid.contains(&session_id),
            "new sid index should contain the session"
        );
    }
}
