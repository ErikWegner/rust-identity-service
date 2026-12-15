use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use axum::{
    Form, Json,
    extract::{State, rejection::FormRejection},
    http::{StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use axum_macros::debug_handler;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::{
    JsonWebKey, JsonWebKeySet,
    core::{CoreJsonWebKey, CoreJwsSigningAlgorithm},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_sessions_redis_store::fred::clients::Pool;
use tracing::{debug, warn};

use super::OIDCClient;
use crate::session::{delete_sessions, session_ids_for_sid, session_ids_for_sub};

pub(crate) const BACKCHANNEL_LOGOUT_EVENT: &str =
    "http://schemas.openid.net/event/backchannel-logout";

#[derive(Debug, Clone)]
pub(crate) struct LogoutTokenClaims {
    pub sub: Option<String>,
    pub sid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    kid: Option<String>,
}

/// Verify an OpenID Connect backchannel logout token per spec §2.6.
/// The JWKS is the discovery snapshot taken at startup (same staleness as ID
/// token verification; key rotation requires a restart).
pub(crate) fn verify_logout_token(
    token: &str,
    issuer: &str,
    client_id: &str,
    jwks: &JsonWebKeySet<CoreJsonWebKey>,
    allowed_algs: &[CoreJwsSigningAlgorithm],
) -> Result<LogoutTokenClaims> {
    let mut parts = token.split('.');
    let (header_b64, payload_b64, signature_b64) =
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(header), Some(payload), Some(signature), None) => (header, payload, signature),
            _ => bail!("logout token must have exactly three segments"),
        };

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .context("decode logout token header")?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).context("parse logout token header")?;

    if header.alg == "none" {
        bail!("logout token alg none is not allowed");
    }
    let alg: CoreJwsSigningAlgorithm = serde_json::from_value(Value::String(header.alg.clone()))
        .with_context(|| format!("unsupported logout token alg {}", header.alg))?;
    if !allowed_algs.contains(&alg) {
        bail!(
            "logout token alg {} is not allowed by this issuer",
            header.alg
        );
    }

    let kid = header
        .kid
        .ok_or_else(|| anyhow!("logout token header missing kid"))?;
    let key = jwks
        .keys()
        .iter()
        .find(|key| key.key_id().is_some_and(|id| **id == kid))
        .ok_or_else(|| anyhow!("no signing key found for kid {kid}"))?;

    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .context("decode logout token signature")?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    key.verify_signature(&alg, signing_input.as_bytes(), &signature)
        .map_err(|e| anyhow!("logout token signature verification failed: {e}"))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .context("decode logout token payload")?;
    let claims: Value =
        serde_json::from_slice(&payload_bytes).context("parse logout token payload")?;
    let object = claims
        .as_object()
        .ok_or_else(|| anyhow!("logout token payload is not a JSON object"))?;

    let iss = object
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("logout token missing iss"))?;
    if iss != issuer {
        bail!("logout token issuer {iss} does not match expected issuer");
    }

    let aud_matches = match object.get("aud") {
        Some(Value::String(aud)) => aud == client_id,
        Some(Value::Array(auds)) => auds.iter().any(|aud| aud.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_matches {
        bail!("logout token audience does not contain this client");
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let exp = object
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("logout token missing exp"))?;
    if exp <= now {
        bail!("logout token is expired");
    }
    if object.get("iat").and_then(Value::as_u64).is_none() {
        bail!("logout token missing iat");
    }
    if object.get("jti").and_then(Value::as_str).is_none() {
        bail!("logout token missing jti");
    }
    if object.contains_key("nonce") {
        bail!("logout token must not contain a nonce claim");
    }

    let events_ok = object
        .get("events")
        .and_then(Value::as_object)
        .and_then(|events| events.get(BACKCHANNEL_LOGOUT_EVENT))
        .is_some_and(|value| value.is_object());
    if !events_ok {
        bail!("logout token missing backchannel logout event");
    }

    let sub = object
        .get("sub")
        .and_then(Value::as_str)
        .map(str::to_string);
    let sid = object
        .get("sid")
        .and_then(Value::as_str)
        .map(str::to_string);
    if sub.is_none() && sid.is_none() {
        bail!("logout token contains neither sub nor sid");
    }

    Ok(LogoutTokenClaims { sub, sid })
}

#[derive(Clone)]
pub(crate) struct BackchannelState {
    pub oidc_client: Arc<OIDCClient>,
    pub client: Pool,
}

#[derive(Deserialize)]
pub(crate) struct LogoutTokenForm {
    logout_token: String,
}

fn error_response(status: StatusCode, description: &str) -> Response {
    (
        status,
        [(CACHE_CONTROL, "no-store")],
        Json(json!({
            "error": "invalid_request",
            "error_description": description,
        })),
    )
        .into_response()
}

/// Keycloak POSTs here server-to-server (no browser session cookie involved)
/// when an OP session ends. Deletes the ridser sessions identified by the
/// logout token: sid-scoped when a `sid` is present (intersected with `sub`
/// when both are present), falling back to all sessions for `sub`.
#[debug_handler]
pub(crate) async fn backchannel_logout(
    State(state): State<BackchannelState>,
    form: Result<Form<LogoutTokenForm>, FormRejection>,
) -> Response {
    let form = match form {
        Ok(form) => form,
        Err(rejection) => {
            let status = if rejection.status() == StatusCode::UNSUPPORTED_MEDIA_TYPE {
                StatusCode::UNSUPPORTED_MEDIA_TYPE
            } else {
                StatusCode::BAD_REQUEST
            };
            warn!("Rejected backchannel logout request: {rejection}");
            return error_response(status, &rejection.to_string());
        }
    };

    let claims = match state.oidc_client.verify_logout_token(&form.logout_token) {
        Ok(claims) => claims,
        Err(e) => {
            warn!("Rejected backchannel logout token: {e}");
            return error_response(StatusCode::BAD_REQUEST, &e.to_string());
        }
    };

    debug!(
        "Backchannel logout request: sub present={}, sid present={}",
        claims.sub.is_some(),
        claims.sid.is_some()
    );

    let pool = &state.client;
    // Redis errors are not "no sessions": per spec §2.8 a failed logout must
    // return 400 (not 200), so Keycloak does not treat it as succeeded.
    let mut targets: Vec<String> = Vec::new();
    if let Some(sid) = &claims.sid {
        let ids = match session_ids_for_sid(pool, sid).await {
            Ok(ids) => ids,
            Err(e) => {
                warn!("Backchannel logout session lookup by sid failed: {e}");
                return error_response(StatusCode::BAD_REQUEST, &e.to_string());
            }
        };
        targets = match &claims.sub {
            Some(sub) => match session_ids_for_sub(pool, sub).await {
                Ok(sub_ids) => ids.into_iter().filter(|id| sub_ids.contains(id)).collect(),
                Err(e) => {
                    warn!("Backchannel logout session lookup by sub failed: {e}");
                    return error_response(StatusCode::BAD_REQUEST, &e.to_string());
                }
            },
            None => ids,
        };
    }
    if targets.is_empty()
        && let Some(sub) = &claims.sub
    {
        targets = match session_ids_for_sub(pool, sub).await {
            Ok(ids) => ids,
            Err(e) => {
                warn!("Backchannel logout session lookup by sub failed: {e}");
                return error_response(StatusCode::BAD_REQUEST, &e.to_string());
            }
        };
    }

    if let Err(e) =
        delete_sessions(pool, &targets, claims.sub.as_deref(), claims.sid.as_deref()).await
    {
        warn!("Backchannel logout session deletion failed: {e}");
        return error_response(StatusCode::BAD_REQUEST, &e.to_string());
    }

    (StatusCode::OK, [(CACHE_CONTROL, "no-store")]).into_response()
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use openidconnect::{
        JsonWebKeyId, JsonWebKeySet, PrivateSigningKey,
        core::{
            CoreJsonWebKey, CoreJsonWebKeySet, CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey,
        },
    };
    use serde_json::{Value, json};

    use super::verify_logout_token;

    const TEST_ISSUER: &str = "https://issuer.example.test";
    const TEST_CLIENT_ID: &str = "test-client";
    const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default()
    }

    fn test_jwks(pem: &[u8]) -> JsonWebKeySet<CoreJsonWebKey> {
        let pem = String::from_utf8(pem.to_vec()).expect("pem utf8");
        CoreJsonWebKeySet::new(vec![
            CoreRsaPrivateSigningKey::from_pem(&pem, Some(JsonWebKeyId::new("key1".to_string())))
                .expect("private key from pem")
                .as_verification_key(),
        ])
    }

    fn allowed_algs() -> Vec<CoreJwsSigningAlgorithm> {
        vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]
    }

    fn verify(token: &str) -> anyhow::Result<super::LogoutTokenClaims> {
        verify_logout_token(
            token,
            TEST_ISSUER,
            TEST_CLIENT_ID,
            &test_jwks(include_bytes!("../../test.pem")),
            &allowed_algs(),
        )
    }

    fn base_payload() -> Value {
        let now = now_secs();
        json!({
            "iss": TEST_ISSUER,
            "aud": TEST_CLIENT_ID,
            "exp": now + 300,
            "iat": now,
            "jti": "jwt-id-1",
            "sub": "user-1",
            "sid": "sid-1",
            "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
        })
    }

    fn mint_with_key(payload: Value, header: Value, pem: &[u8], sign: bool) -> String {
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).expect("header json")),
            URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).expect("payload json")),
        );
        if !sign {
            return format!("{signing_input}.");
        }
        let pem = String::from_utf8(pem.to_vec()).expect("pem utf8");
        let key =
            CoreRsaPrivateSigningKey::from_pem(&pem, Some(JsonWebKeyId::new("key1".to_string())))
                .expect("private key from pem");
        let signature = key
            .sign(
                &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                signing_input.as_bytes(),
            )
            .expect("sign logout token");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn mint(payload: Value) -> String {
        mint_with_key(
            payload,
            json!({ "alg": "RS256", "kid": "key1", "typ": "JWT" }),
            include_bytes!("../../test.pem"),
            true,
        )
    }

    #[test]
    fn test_verify_valid_logout_token_with_sid_and_sub() {
        let claims = verify(&mint(base_payload())).expect("valid token should verify");
        assert_eq!(claims.sub.as_deref(), Some("user-1"));
        assert_eq!(claims.sid.as_deref(), Some("sid-1"));
    }

    #[test]
    fn test_verify_sid_only_token() {
        let mut payload = base_payload();
        payload.as_object_mut().expect("object").remove("sub");
        let claims = verify(&mint(payload)).expect("sid-only token should verify");
        assert!(claims.sub.is_none());
        assert_eq!(claims.sid.as_deref(), Some("sid-1"));
    }

    #[test]
    fn test_verify_accepts_audience_array_containing_client_id() {
        let mut payload = base_payload();
        payload
            .as_object_mut()
            .expect("object")
            .insert("aud".to_string(), json!(["other-client", TEST_CLIENT_ID]));
        let claims = verify(&mint(payload)).expect("aud array with client_id should verify");
        assert_eq!(claims.sid.as_deref(), Some("sid-1"));
    }

    #[test]
    fn test_verify_rejects_expired_token() {
        let mut payload = base_payload();
        payload
            .as_object_mut()
            .expect("object")
            .insert("exp".to_string(), json!(now_secs() - 10));
        assert!(verify(&mint(payload)).is_err());
    }

    #[test]
    fn test_verify_rejects_wrong_issuer() {
        let mut payload = base_payload();
        payload
            .as_object_mut()
            .expect("object")
            .insert("iss".to_string(), json!("https://other.example.test"));
        assert!(verify(&mint(payload)).is_err());
    }

    #[test]
    fn test_verify_rejects_wrong_audience() {
        let mut payload = base_payload();
        payload
            .as_object_mut()
            .expect("object")
            .insert("aud".to_string(), json!("other-client"));
        assert!(
            verify(&mint(payload)).is_err(),
            "string aud must be rejected"
        );

        let mut payload = base_payload();
        payload
            .as_object_mut()
            .expect("object")
            .insert("aud".to_string(), json!(["a", "b"]));
        assert!(
            verify(&mint(payload)).is_err(),
            "array aud without client must be rejected"
        );
    }

    #[test]
    fn test_verify_rejects_nonce_claim() {
        let mut payload = base_payload();
        payload
            .as_object_mut()
            .expect("object")
            .insert("nonce".to_string(), json!("some-nonce"));
        assert!(verify(&mint(payload)).is_err());
    }

    #[test]
    fn test_verify_rejects_missing_events_marker() {
        let mut payload = base_payload();
        payload
            .as_object_mut()
            .expect("object")
            .insert("events".to_string(), json!({}));
        assert!(
            verify(&mint(payload)).is_err(),
            "empty events must be rejected"
        );

        let mut payload = base_payload();
        payload.as_object_mut().expect("object").remove("events");
        assert!(
            verify(&mint(payload)).is_err(),
            "missing events must be rejected"
        );
    }

    #[test]
    fn test_verify_rejects_neither_sub_nor_sid() {
        let mut payload = base_payload();
        let object = payload.as_object_mut().expect("object");
        object.remove("sub");
        object.remove("sid");
        assert!(verify(&mint(payload)).is_err());
    }

    #[test]
    fn test_verify_rejects_unsigned_alg_none_token() {
        let token = mint_with_key(
            base_payload(),
            json!({ "alg": "none", "kid": "key1", "typ": "JWT" }),
            include_bytes!("../../test.pem"),
            false,
        );
        assert!(verify(&token).is_err());
    }

    #[test]
    fn test_verify_rejects_bad_signature() {
        let token = mint_with_key(
            base_payload(),
            json!({ "alg": "RS256", "kid": "key1", "typ": "JWT" }),
            include_bytes!("../../test2.pem"),
            true,
        );
        assert!(verify(&token).is_err());
    }

    #[test]
    fn test_verify_rejects_missing_exp() {
        let mut payload = base_payload();
        payload.as_object_mut().expect("object").remove("exp");
        assert!(verify(&mint(payload)).is_err());
    }

    // ---- Integration tests via MockSetup (real login flow + Redis) ----

    use axum::{
        Router,
        body::Body,
        http::{
            Request, StatusCode,
            header::{CACHE_CONTROL, COOKIE, SET_COOKIE},
        },
        response::Response,
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::auth::{random_alphanumeric_string, tests::MockSetup};

    fn unique(label: &str) -> String {
        format!("{label}-{}", random_alphanumeric_string(12))
    }

    fn logout_payload(issuer: &str, sub: Option<&str>, sid: Option<&str>) -> Value {
        let now = now_secs();
        let mut payload = json!({
            "iss": issuer,
            "aud": TEST_CLIENT_ID,
            "exp": now + 300,
            "iat": now,
            "jti": "jwt-id-1",
            "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
        });
        let object = payload.as_object_mut().expect("payload object");
        if let Some(sub) = sub {
            object.insert("sub".to_string(), json!(sub));
        }
        if let Some(sid) = sid {
            object.insert("sid".to_string(), json!(sid));
        }
        payload
    }

    async fn post_backchannel_raw(app: &mut Router, body: String, content_type: &str) -> Response {
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/backchannel-logout")
                .header("content-type", content_type)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    async fn post_backchannel(app: &mut Router, token: &str) -> Response {
        post_backchannel_raw(
            app,
            format!("logout_token={token}"),
            "application/x-www-form-urlencoded",
        )
        .await
    }

    async fn is_authenticated(app: &mut Router, cookie: &str) -> bool {
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/auth/status")
                    .header(COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.expect("status body");
        let value: Value = serde_json::from_slice(&body.to_bytes()).expect("status json");
        value
            .get("authenticated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    fn assert_no_store(response: &Response) {
        assert_eq!(
            response
                .headers()
                .get(CACHE_CONTROL)
                .map(|v| v.to_str().unwrap()),
            Some("no-store"),
            "response must carry Cache-Control: no-store"
        );
    }

    #[tokio::test]
    async fn test_backchannel_logout_by_sid_deletes_only_matching_session() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let sub = unique("user");
        let sid_a = unique("sid-a");
        let sid_b = unique("sid-b");
        let cookie_a = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&sid_a), Some(&sub.clone()))
            .await;
        let cookie_b = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&sid_b), Some(&sub))
            .await;
        let token = mint(logout_payload(m.issuer_url(), Some(&sub), Some(&sid_a)));

        // Act
        let response = post_backchannel(&mut app, &token).await;

        // Assert
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        assert!(
            response.headers().get(SET_COOKIE).is_none(),
            "backchannel endpoint must not mint a session cookie"
        );
        assert!(!is_authenticated(&mut app, &cookie_a).await);
        assert!(is_authenticated(&mut app, &cookie_b).await);
    }

    #[tokio::test]
    async fn test_backchannel_logout_by_sub_deletes_all_user_sessions() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let sub = unique("user");
        let cookie_a = m
            .setup_authenticated_state_with_sid_sub(
                &mut app,
                Some(&unique("sid-a")),
                Some(&sub.clone()),
            )
            .await;
        let cookie_b = m
            .setup_authenticated_state_with_sid_sub(
                &mut app,
                Some(&unique("sid-b")),
                Some(&sub.clone()),
            )
            .await;
        let token = mint(logout_payload(m.issuer_url(), Some(&sub), None));

        // Act
        let response = post_backchannel(&mut app, &token).await;

        // Assert
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        assert!(!is_authenticated(&mut app, &cookie_a).await);
        assert!(!is_authenticated(&mut app, &cookie_b).await);
    }

    #[tokio::test]
    async fn test_backchannel_logout_unknown_sid_falls_back_to_sub() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let sub = unique("user");
        let cookie = m
            .setup_authenticated_state_with_sid_sub(
                &mut app,
                Some(&unique("sid-real")),
                Some(&sub.clone()),
            )
            .await;
        let token = mint(logout_payload(
            m.issuer_url(),
            Some(&sub),
            Some(&unique("sid-unknown")),
        ));

        // Act
        let response = post_backchannel(&mut app, &token).await;

        // Assert
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!is_authenticated(&mut app, &cookie).await);
    }

    #[tokio::test]
    async fn test_backchannel_logout_cross_user_mismatch() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let sub_a = unique("user-a");
        let sub_b = unique("user-b");
        let sid_a = unique("sid-a");
        let sid_b = unique("sid-b");
        let cookie_a = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&sid_a), Some(&sub_a.clone()))
            .await;
        let cookie_b = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&sid_b), Some(&sub_b))
            .await;
        // Token claims user A's sub with user B's sid
        let token = mint(logout_payload(m.issuer_url(), Some(&sub_a), Some(&sid_b)));

        // Act
        let response = post_backchannel(&mut app, &token).await;

        // Assert: A deleted via sub fallback, B untouched
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!is_authenticated(&mut app, &cookie_a).await);
        assert!(is_authenticated(&mut app, &cookie_b).await);
    }

    #[tokio::test]
    async fn test_backchannel_logout_invalid_token_keeps_session() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let sub = unique("user");
        let sid = unique("sid-a");
        let cookie = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&sid), Some(&sub.clone()))
            .await;
        let token = mint_with_key(
            logout_payload(m.issuer_url(), Some(&sub), Some(&sid)),
            json!({ "alg": "RS256", "kid": "key1", "typ": "JWT" }),
            include_bytes!("../../test2.pem"),
            true,
        );

        // Act
        let response = post_backchannel(&mut app, &token).await;

        // Assert
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_store(&response);
        assert!(is_authenticated(&mut app, &cookie).await);
    }

    #[tokio::test]
    async fn test_backchannel_logout_replay_is_idempotent() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let sub = unique("user");
        let sid = unique("sid-a");
        let cookie = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&sid), Some(&sub.clone()))
            .await;
        let token = mint(logout_payload(m.issuer_url(), Some(&sub), Some(&sid)));

        // Act
        let first = post_backchannel(&mut app, &token).await;
        let second = post_backchannel(&mut app, &token).await;

        // Assert
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::OK);
        assert!(!is_authenticated(&mut app, &cookie).await);
    }

    #[tokio::test]
    async fn test_backchannel_logout_no_sessions_is_ok() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let token = mint(logout_payload(
            m.issuer_url(),
            Some(&unique("user")),
            Some(&unique("sid")),
        ));

        // Act
        let response = post_backchannel(&mut app, &token).await;

        // Assert
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
    }

    #[tokio::test]
    async fn test_backchannel_logout_redis_failure_returns_400() {
        use std::sync::Arc;

        use tower_sessions_redis_store::fred::{
            clients::Pool as FredPool,
            prelude::{Config, PerformanceConfig, ReconnectPolicy},
        };

        use crate::{
            auth::{
                AppConfigurationState, ForwardAuthState, LoginAppSettings, LogoutAppSettings,
                LogoutBehavior, RefreshLockManager, auth_routes, random_alphanumeric_string,
            },
            session::{SameSiteSetting, SessionSetup, redis_cons},
        };

        // Arrange: session store works (login succeeds), but the pool handed
        // to the backchannel handler is unreachable.
        let m = MockSetup::new().await;
        let broken_pool = FredPool::new(
            Config::from_url("redis://127.0.0.1:6399/").expect("parse broken redis url"),
            Some(PerformanceConfig {
                default_command_timeout: core::time::Duration::from_millis(300),
                ..Default::default()
            }),
            None,
            Some(ReconnectPolicy::new_constant(0, 5_000)),
            6,
        )
        .expect("create broken pool");
        let redis_url = std::env::var("RIDSER_TEST_REDIS_URL")
            .unwrap_or_else(|_| "redis://127.0.0.1:6379/".to_string());
        let (session_store, _working_pool) = redis_cons(&redis_url).await.expect("working redis");
        let session_setup = SessionSetup {
            secret: random_alphanumeric_string(64),
            cookie_name: m.cookie_name().to_string(),
            cookie_path: "/".to_string(),
            cookie_domain: None,
            ttl: Some(time::Duration::new(300, 0)),
            secure_cookie: true,
            same_site: SameSiteSetting::Strict,
        };
        let session_layer = session_setup
            .get_session_layer(session_store)
            .expect("session layer");
        let app_config = AppConfigurationState {
            login_app_settings: Arc::new(LoginAppSettings::new(vec![
                "http://example.com".to_string(),
            ])),
            logout_app_settings: Arc::new(LogoutAppSettings {
                client_id: "test-client".to_string(),
                logout_uri: "http://example.com/logout".to_string(),
                _behavior: LogoutBehavior::FrontChannelLogoutWithIdToken,
                allowed_app_uris_match: vec!["http://example.com".to_string()],
                same_site_setting: SameSiteSetting::None,
                cookie_path: "/auth".to_string(),
            }),
            oidc_client: m.oidc_client(),
            client: broken_pool,
            refresh_lock_manager: Arc::new(RefreshLockManager::new(60)),
            forward_auth_state: Arc::new(ForwardAuthState {
                cookie_name: m.cookie_name().to_string(),
            }),
        };
        let mut app = Router::new().nest("/auth", auth_routes(&session_layer, app_config));

        let sub = unique("user");
        let sid = unique("sid-a");
        let cookie = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&sid), Some(&sub.clone()))
            .await;
        let token = mint(logout_payload(m.issuer_url(), Some(&sub), Some(&sid)));

        // Act
        let response = post_backchannel(&mut app, &token).await;

        // Assert: logout failed (Redis down) -> 400 per spec §2.8, session intact
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_store(&response);
        assert!(is_authenticated(&mut app, &cookie).await);
    }

    #[tokio::test]
    async fn test_backchannel_logout_missing_param_and_wrong_content_type() {
        // Arrange
        let m = MockSetup::new().await;
        let mut app = m.router();
        let sub = unique("user");
        let cookie = m
            .setup_authenticated_state_with_sid_sub(&mut app, Some(&unique("sid-a")), Some(&sub))
            .await;

        // Act: missing logout_token field, then wrong content type
        let missing =
            post_backchannel_raw(&mut app, String::new(), "application/x-www-form-urlencoded")
                .await;
        let wrong_type = post_backchannel_raw(
            &mut app,
            json!({ "logout_token": "whatever" }).to_string(),
            "application/json",
        )
        .await;

        // Assert
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
        assert_eq!(wrong_type.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(is_authenticated(&mut app, &cookie).await);
    }
}
