use std::sync::Arc;
use std::time::SystemTime;

use axum::{
    Router,
    extract::{FromRef, Request},
    http::{HeaderValue, header::CACHE_CONTROL},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use constant_time_eq::constant_time_eq;
use openidconnect::{
    AccessToken, CsrfToken, Nonce, PkceCodeVerifier, RefreshToken, core::CoreIdToken, url::Url,
};
use rand::prelude::*;
use serde::{Deserialize, Serialize};
use tower_sessions_redis_store::fred::clients::Pool;

mod backchannel;
mod callback;
mod csrftoken;
mod forwardauth;
mod login;
mod logout;
mod oidcclient;
mod refresh;
mod status;

use crate::{
    auth::{callback::CallbackState, login::LoginState, refresh::RefreshState},
    session::RidserSessionLayer,
};
pub(crate) use forwardauth::{ForwardAuthState, forwardauth};
pub(crate) use login::LoginAppSettings;
pub(crate) use logout::LogoutAppSettings;
pub(crate) use oidcclient::OIDCClient;
pub(crate) use refresh::RefreshLockManager;

use self::backchannel::BackchannelState;
use self::logout::logout_callback;
use self::{
    backchannel::backchannel_logout, callback::callback, csrftoken::csrftoken, login::login,
    logout::logout, refresh::refresh, status::status,
};

#[derive(Debug, Clone)]
pub(crate) struct AuthorizeData {
    auth_url: String,
    csrf_token: String,
    nonce: String,
    pkce_verifier: String,
}

impl AuthorizeData {
    pub(crate) fn new(
        auth_url: Url,
        csrf_token: CsrfToken,
        nonce: Nonce,
        pkce_verifier: PkceCodeVerifier,
    ) -> Self {
        Self {
            auth_url: auth_url.to_string(),
            csrf_token: csrf_token.secret().clone(),
            nonce: nonce.secret().clone(),
            pkce_verifier: pkce_verifier.secret().to_string(),
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum ExpireCheckResult {
    Expired,
    Valid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SessionTokens {
    access_token: String,
    refresh_token: Option<String>,
    id_token: String,
    /// Unix time stamp when the token is expired.
    expires_at: SystemTime,
    refresh_expires_at: SystemTime,
    /// Keycloak (OP) session id from the ID token `sid` claim, used for
    /// backchannel logout matching. Absent for tokens issued without it.
    #[serde(default)]
    sid: Option<String>,
}

impl SessionTokens {
    pub(crate) fn new(
        access_token: &AccessToken,
        refresh_token: Option<&RefreshToken>,
        id_token: &CoreIdToken,
        expires_at: SystemTime,
        refresh_expires_at: SystemTime,
        sid: Option<String>,
    ) -> Self {
        Self {
            access_token: access_token.secret().to_string(),
            refresh_token: refresh_token.map(|r| r.secret().to_string()),
            id_token: id_token.to_string(),
            expires_at,
            refresh_expires_at,
            sid,
            // expires_at: now + Duration::from_secs(expires_in as u64),
            // refresh_expires_at: now + Duration::from_secs(refresh_expires_in as u64),
        }
    }

    pub(crate) fn access_token(&self) -> &str {
        &self.access_token
    }

    pub(crate) fn sid(&self) -> Option<&str> {
        self.sid.as_deref()
    }

    pub(crate) fn refresh_token(&self) -> Option<String> {
        self.refresh_token.as_ref().cloned()
    }

    /// Checks if expires_at is greater than the given threshold
    pub(crate) fn ttl_gt(&self, threshold: u64) -> bool {
        let now = SystemTime::now();
        self.expires_at
            .duration_since(now)
            .map(|st| st.as_secs())
            .unwrap_or_default()
            > threshold
    }

    /// Checks if the access_token is expired.
    pub(crate) fn access_token_expire_check(&self) -> ExpireCheckResult {
        let now = SystemTime::now();
        if self.expires_at > now {
            ExpireCheckResult::Valid
        } else {
            ExpireCheckResult::Expired
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LoginCallbackSessionParameters {
    app_uri: String,
    nonce: String,
    csrf_token: String,
    pkce_verifier: String,
    redirect_uri: String,
    scopes: String,
}

#[derive(Clone)]
pub(crate) struct AppConfigurationState {
    pub(crate) login_app_settings: Arc<LoginAppSettings>,
    pub(crate) logout_app_settings: Arc<LogoutAppSettings>,
    pub(crate) oidc_client: Arc<OIDCClient>,
    pub(crate) client: Pool,
    pub(crate) refresh_lock_manager: Arc<RefreshLockManager>,
    pub(crate) forward_auth_state: Arc<ForwardAuthState>,
}

impl FromRef<AppConfigurationState> for Arc<LoginAppSettings> {
    fn from_ref(app_state: &AppConfigurationState) -> Self {
        app_state.login_app_settings.clone()
    }
}

impl FromRef<AppConfigurationState> for Arc<LogoutAppSettings> {
    fn from_ref(app_state: &AppConfigurationState) -> Self {
        app_state.logout_app_settings.clone()
    }
}

impl FromRef<AppConfigurationState> for LoginState {
    fn from_ref(app_state: &AppConfigurationState) -> Self {
        Self {
            login_app_settings: app_state.login_app_settings.clone(),
            oidc_client: app_state.oidc_client.clone(),
            client: app_state.client.clone(),
        }
    }
}

impl FromRef<AppConfigurationState> for CallbackState {
    fn from_ref(app_state: &AppConfigurationState) -> Self {
        Self {
            oidc_client: app_state.oidc_client.clone(),
            client: app_state.client.clone(),
        }
    }
}

impl FromRef<AppConfigurationState> for BackchannelState {
    fn from_ref(app_state: &AppConfigurationState) -> Self {
        Self {
            oidc_client: app_state.oidc_client.clone(),
            client: app_state.client.clone(),
        }
    }
}

impl FromRef<AppConfigurationState> for RefreshState {
    fn from_ref(app_state: &AppConfigurationState) -> Self {
        Self {
            refresh_lock: app_state.refresh_lock_manager.clone(),
            client: app_state.oidc_client.clone(),
            redis: app_state.client.clone(),
        }
    }
}

impl FromRef<AppConfigurationState> for Arc<ForwardAuthState> {
    fn from_ref(app_state: &AppConfigurationState) -> Self {
        app_state.forward_auth_state.clone()
    }
}
async fn no_cache(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .entry(CACHE_CONTROL)
        .or_insert(HeaderValue::from_static(
            "no-cache,no-store,must-revalidate",
        ));
    response
}

pub(crate) fn auth_routes(
    session_layer: &RidserSessionLayer,
    app_config: AppConfigurationState,
) -> Router {
    Router::new()
        .route("/login", get(login))
        .route("/callback", get(callback))
        .route("/refresh", post(refresh))
        .route("/csrftoken", post(csrftoken))
        .route("/status", get(status))
        .route("/logout", get(logout))
        .route("/logoutcallback", get(logout_callback))
        // Only routes registered above this line get the session layer:
        // backchannel logout comes from Keycloak without a session cookie.
        .route_layer(session_layer.clone())
        .route("/backchannel-logout", post(backchannel_logout))
        .layer(middleware::from_fn(no_cache))
        .with_state(app_config)
}

pub(crate) fn random_alphanumeric_string(length: usize) -> String {
    rand::rng()
        .sample_iter(rand::distr::Alphanumeric)
        .take(length)
        .map(char::from)
        .collect::<String>()
}

pub(crate) fn token_match(
    request_csrf_token: Option<&HeaderValue>,
    session_csrf_token: Option<&String>,
) -> bool {
    let Some(request_csrf_token) = request_csrf_token else {
        return false;
    };
    let Some(session_csrf_token) = session_csrf_token else {
        return false;
    };
    constant_time_eq(request_csrf_token.as_bytes(), session_csrf_token.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{Router, body::Body, http::HeaderValue};
    use base64::prelude::*;
    use chrono::Utc;
    use http_body_util::BodyExt;
    use hyper::{
        Request,
        header::{CACHE_CONTROL, COOKIE, LOCATION, SET_COOKIE},
    };
    use oauth2::url::Url;
    use once_cell::sync::Lazy;
    use openidconnect::{
        AccessToken, Audience, AuthUrl, EmptyAdditionalClaims, EmptyAdditionalProviderMetadata,
        EmptyExtraTokenFields, EndUserEmail, IdToken, IssuerUrl, JsonWebKeyId, JsonWebKeySetUrl,
        Nonce, PrivateSigningKey, RefreshToken, ResponseTypes, Scope, StandardClaims,
        SubjectIdentifier, TokenUrl, UserInfoUrl,
        core::{
            CoreClaimName, CoreIdToken, CoreIdTokenClaims, CoreIdTokenFields, CoreJsonWebKeySet,
            CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreResponseType,
            CoreRsaPrivateSigningKey, CoreSubjectIdentifierType, CoreTokenResponse, CoreTokenType,
        },
    };
    use serde_json::json;
    use tower::{Service, ServiceExt};
    use tower_sessions_redis_store::fred::clients::Pool;
    use tracing_log::LogTracer;
    use tracing_subscriber::filter::EnvFilter;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use crate::{
        auth::{
            ForwardAuthState, auth_routes, csrftoken::CsrfTokenResponse,
            refresh::RefreshLockManager, token_match,
        },
        http::non_public_router,
        session::{RidserSessionLayer, SessionSetup, redis_cons},
    };

    use super::{
        AppConfigurationState, LoginAppSettings, OIDCClient, logout::LogoutAppSettings,
        random_alphanumeric_string,
    };

    static GLOBAL_LOGGER_SETUP: Lazy<Arc<bool>> = Lazy::new(|| {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::builder()
                    .with_default_directive("ridser=debug".parse().expect("Directive should parse"))
                    .from_env_lossy(),
            )
            .init();
        let _ = LogTracer::init();
        Arc::new(true)
    });

    fn oidc_body(issuer: &str) -> String {
        let provider_metadata = CoreProviderMetadata::new(
            // Parameters required by the OpenID Connect Discovery spec.
            IssuerUrl::new(issuer.to_string()).expect("Invalid issuer URL"),
            AuthUrl::new(format!("{issuer}/authorize")).expect("Auth URL is invalid"),
            // Use the JsonWebKeySet struct to serve the JWK Set at this URL.
            JsonWebKeySetUrl::new(format!("{issuer}/.well-known/jwks.json"))
                .expect("JWK Set URL is invalid"),
            // Supported response types (flows).
            vec![
                // Recommended: support the code flow.
                ResponseTypes::new(vec![CoreResponseType::Code]),
                // Optional: support the implicit flow.
                //ResponseTypes::new(vec![CoreResponseType::Token, CoreResponseType::IdToken]), // Other flows including hybrid flows may also be specified here.
            ],
            // For user privacy, the Pairwise subject identifier type is preferred. This prevents
            // distinct relying parties (clients) from knowing whether their users represent the same
            // real identities. This identifier type is only useful for relying parties that don't
            // receive the 'email', 'profile' or other personally-identifying scopes.
            // The Public subject identifier type is also supported.
            vec![CoreSubjectIdentifierType::Pairwise],
            // Support the RS256 signature algorithm.
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            // OpenID Connect Providers may supply custom metadata by providing a struct that
            // implements the AdditionalProviderMetadata trait. This requires manually using the
            // generic ProviderMetadata struct rather than the CoreProviderMetadata type alias,
            // however.
            EmptyAdditionalProviderMetadata {},
        )
        // Specify the token endpoint (required for the code flow).
        .set_token_endpoint(Some(
            TokenUrl::new(format!("{issuer}/token")).expect("Invalid token URL"),
        ))
        // Recommended: support the UserInfo endpoint.
        .set_userinfo_endpoint(Some(
            UserInfoUrl::new(format!("{issuer}/userinfo")).expect("userinfo endpoint is invalid"),
        ))
        // Recommended: specify the supported scopes.
        .set_scopes_supported(Some(vec![
            Scope::new("openid".to_string()),
            Scope::new("email".to_string()),
            Scope::new("profile".to_string()),
        ]))
        // Recommended: specify the supported ID token claims.
        .set_claims_supported(Some(vec![
            // Providers may also define an enum instead of using CoreClaimName.
            CoreClaimName::new("sub".to_string()),
            CoreClaimName::new("aud".to_string()),
            CoreClaimName::new("email".to_string()),
            CoreClaimName::new("email_verified".to_string()),
            CoreClaimName::new("exp".to_string()),
            CoreClaimName::new("iat".to_string()),
            CoreClaimName::new("iss".to_string()),
            CoreClaimName::new("name".to_string()),
            CoreClaimName::new("given_name".to_string()),
            CoreClaimName::new("family_name".to_string()),
            CoreClaimName::new("picture".to_string()),
            CoreClaimName::new("locale".to_string()),
        ]));

        serde_json::to_string(&provider_metadata).expect("Serialize ProviderMetadata")
    }

    fn oidc_keys() -> String {
        let rsa_pem = include_bytes!("../../test.pem");
        let rsa_pem: String = String::from_utf8(rsa_pem.to_vec()).expect("Read test.pem");
        let jwks = CoreJsonWebKeySet::new(vec![
            // RSA keys may also be constructed directly using CoreJsonWebKey::new_rsa(). Providers
            // aiming to support other key types may provide their own implementation of the
            // JsonWebKey trait or submit a PR to add the desired support to this crate.
            CoreRsaPrivateSigningKey::from_pem(
                &rsa_pem,
                Some(JsonWebKeyId::new("key1".to_string())),
            )
            .expect("Invalid RSA private key")
            .as_verification_key(),
        ]);

        serde_json::to_string(&jwks).expect("Serialize JSON Web Key Set")
    }

    fn id_token(
        issuer: &str,
        client_id: &str,
        nonce: &str,
        access_token: &AccessToken,
    ) -> IdToken<
        EmptyAdditionalClaims,
        openidconnect::core::CoreGenderClaim,
        openidconnect::core::CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    > {
        let rsa_pem = include_bytes!("../../test.pem");
        let rsa_pem: String = String::from_utf8(rsa_pem.to_vec()).expect("Read test.pem");
        CoreIdToken::new(
            CoreIdTokenClaims::new(
                // Specify the issuer URL for the OpenID Connect Provider.
                IssuerUrl::new(issuer.to_string()).expect("Invalid issuer URL"),
                // The audience is usually a single entry with the client ID of the client for whom
                // the ID token is intended. This is a required claim.
                vec![Audience::new(client_id.to_string())],
                // The ID token expiration is usually much shorter than that of the access or refresh
                // tokens issued to clients.
                Utc::now() + chrono::Duration::seconds(300),
                // The issue time is usually the current time.
                Utc::now(),
                // Set the standard claims defined by the OpenID Connect Core spec.
                StandardClaims::new(
                    // Stable subject identifiers are recommended in place of e-mail addresses or other
                    // potentially unstable identifiers. This is the only required claim.
                    SubjectIdentifier::new("5f83e0ca-2b8e-4e8c-ba0a-f80fe9bc3632".to_string()),
                )
                // Optional: specify the user's e-mail address. This should only be provided if the
                // client has been granted the 'profile' or 'email' scopes.
                .set_email(Some(EndUserEmail::new("bob@example.com".to_string())))
                // Optional: specify whether the provider has verified the user's e-mail address.
                .set_email_verified(Some(true)),
                // OpenID Connect Providers may supply custom claims by providing a struct that
                // implements the AdditionalClaims trait. This requires manually using the
                // generic IdTokenClaims struct rather than the CoreIdTokenClaims type alias,
                // however.
                EmptyAdditionalClaims {},
            )
            .set_nonce(Some(Nonce::new(nonce.to_string()))),
            // The private key used for signing the ID token. For confidential clients (those able
            // to maintain a client secret), a CoreHmacKey can also be used, in conjunction
            // with one of the CoreJwsSigningAlgorithm::HmacSha* signing algorithms. When using an
            // HMAC-based signing algorithm, the UTF-8 representation of the client secret should
            // be used as the HMAC key.
            &CoreRsaPrivateSigningKey::from_pem(
                &rsa_pem,
                Some(JsonWebKeyId::new("key1".to_string())),
            )
            .expect("Invalid RSA private key"),
            // Uses the RS256 signature algorithm. This crate supports any RS*, PS*, or HS*
            // signature algorithm.
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            // When returning the ID token alongside an access token (e.g., in the Authorization Code
            // flow), it is recommended to pass the access token here to set the `at_hash` claim
            // automatically.
            Some(access_token),
            // When returning the ID token alongside an authorization code (e.g., in the implicit
            // flow), it is recommended to pass the authorization code here to set the `c_hash` claim
            // automatically.
            None,
        )
        .expect("Invalid ID token")
    }

    fn oidc_token(issuer: &str, client_id: &str, nonce: &str) -> String {
        let opaque_access_token = random_alphanumeric_string(32);
        let access_token = AccessToken::new(opaque_access_token);

        let id_token = id_token(issuer, client_id, nonce, &access_token);

        let mut token_response = CoreTokenResponse::new(
            access_token,
            CoreTokenType::Bearer,
            CoreIdTokenFields::new(Some(id_token), EmptyExtraTokenFields {}),
        );
        let exp = Utc::now() + chrono::Duration::seconds(600);
        let exp_timestamp = exp.timestamp();
        let refresh_token = json!({"exp": exp_timestamp}).to_string();
        let refresh_token = format!("A.{}.S", BASE64_STANDARD.encode(refresh_token));
        let refresh_token = RefreshToken::new(refresh_token);
        let d = core::time::Duration::from_secs(13);
        token_response.set_expires_in(Some(&d));
        token_response.set_refresh_token(Some(refresh_token));
        serde_json::to_string(&token_response).expect("Serialize token response")
    }

    fn resign_jwt_with_extra_claims(
        jwt: &str,
        extra_claims: serde_json::Map<String, serde_json::Value>,
    ) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let mut parts = jwt.split('.');
        let header = parts.next().expect("jwt header");
        let payload_b64 = parts.next().expect("jwt payload");
        let payload = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("decode jwt payload");
        let mut claims: serde_json::Value =
            serde_json::from_slice(&payload).expect("jwt payload json");
        claims
            .as_object_mut()
            .expect("jwt payload object")
            .extend(extra_claims);

        let signing_input = format!(
            "{header}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_string(&claims).expect("serialize claims"))
        );
        let rsa_pem = include_bytes!("../../test.pem");
        let rsa_pem: String = String::from_utf8(rsa_pem.to_vec()).expect("Read test.pem");
        let signing_key = CoreRsaPrivateSigningKey::from_pem(
            &rsa_pem,
            Some(JsonWebKeyId::new("key1".to_string())),
        )
        .expect("Invalid RSA private key");
        let signature = signing_key
            .sign(
                &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                signing_input.as_bytes(),
            )
            .expect("sign jwt");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn oidc_token_with_sid(
        issuer: &str,
        client_id: &str,
        nonce: &str,
        sid: Option<&str>,
    ) -> String {
        oidc_token_with_sid_sub(issuer, client_id, nonce, sid, None)
    }

    fn oidc_token_with_sid_sub(
        issuer: &str,
        client_id: &str,
        nonce: &str,
        sid: Option<&str>,
        sub: Option<&str>,
    ) -> String {
        let body = oidc_token(issuer, client_id, nonce);
        if sid.is_none() && sub.is_none() {
            return body;
        }
        let mut extra_claims = serde_json::Map::new();
        if let Some(sid) = sid {
            extra_claims.insert("sid".to_string(), json!(sid));
        }
        if let Some(sub) = sub {
            extra_claims.insert("sub".to_string(), json!(sub));
        }
        let mut response: serde_json::Value =
            serde_json::from_str(&body).expect("token response json");
        let id_token = response
            .get("id_token")
            .and_then(|t| t.as_str())
            .expect("id_token field")
            .to_string();
        let new_id_token = resign_jwt_with_extra_claims(&id_token, extra_claims);
        response
            .as_object_mut()
            .expect("token response object")
            .insert(
                "id_token".to_string(),
                serde_json::Value::String(new_id_token),
            );
        serde_json::to_string(&response).expect("Serialize token response")
    }

    pub struct MockSetup {
        client_id: String,
        cookie_name: String,
        issuer_url: String,
        mock_server: MockServer,
        oidc_client: Arc<OIDCClient>,
        redis_pool: Pool,
        session_layer: RidserSessionLayer,
    }

    impl MockSetup {
        pub(crate) fn redis_pool(&self) -> Pool {
            self.redis_pool.clone()
        }

        pub(crate) fn issuer_url(&self) -> &str {
            &self.issuer_url
        }

        pub(crate) fn oidc_client(&self) -> Arc<OIDCClient> {
            self.oidc_client.clone()
        }

        pub(crate) fn cookie_name(&self) -> &str {
            &self.cookie_name
        }

        pub(crate) async fn new() -> Self {
            let _b = GLOBAL_LOGGER_SETUP.clone();
            let mock_server = MockServer::start().await;
            let issuer_url = format!("{}/testing-issuer", mock_server.uri());
            let cookie_name = format!("{}.sid", random_alphanumeric_string(8));
            let client_id = "test-client".to_string();
            let client_secret: String = random_alphanumeric_string(20);
            Mock::given(method("GET"))
                .and(path("/testing-issuer/.well-known/openid-configuration"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_raw(oidc_body(&issuer_url), "application/json"),
                )
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/testing-issuer/.well-known/jwks.json"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_raw(oidc_keys(), "application/json"),
                )
                .mount(&mock_server)
                .await;
            let auth_url = format!("{}/authorize", mock_server.uri());
            let oidc_client = Arc::new(
                OIDCClient::build(&issuer_url, &client_id, &client_secret, Some(auth_url))
                    .await
                    .expect("OIDCClient creation failed"),
            );

            let session_secret: String = random_alphanumeric_string(64);
            let (session_store, redis_pool) = redis_cons(
                std::env::var("RIDSER_TEST_REDIS_URL")
                    .unwrap_or_else(|_| "redis://redis:6379/".to_string())
                    .as_ref(),
            )
            .await
            .expect("Redis setup failed");
            let session_setup = SessionSetup {
                secret: session_secret.clone(),
                cookie_name: cookie_name.clone(),
                cookie_path: "/".to_string(),
                cookie_domain: None,
                ttl: Some(time::Duration::new(300, 0)),
                secure_cookie: true,
                same_site: crate::SameSiteSetting::Strict,
            };
            let session_layer = session_setup
                .get_session_layer(session_store.clone())
                .expect("Session setup failed");

            Self {
                cookie_name,
                client_id,
                issuer_url,
                mock_server,
                redis_pool,
                oidc_client,
                session_layer,
            }
        }

        fn mock_app_config(&self) -> AppConfigurationState {
            let redis_pool = self.redis_pool.clone();
            AppConfigurationState {
                login_app_settings: Arc::new(LoginAppSettings::new(vec![
                    "http://example.com".to_string(),
                    "http://example.org/my/app/*".to_string(),
                ])),
                logout_app_settings: Arc::new(LogoutAppSettings {
                    client_id: self.client_id.clone(),
                    logout_uri: Url::parse(format!("{}/logout", self.mock_server.uri()).as_ref())
                        .expect("mock_app_config logout_uri"),
                    allowed_app_uris_match: vec![
                        "http://logout.example.com".to_string(),
                        "http://example.org/it/index".to_string(),
                        "http://final.example.com/index.html?action=logout&state=success"
                            .to_string(),
                    ],
                    same_site_setting: crate::session::SameSiteSetting::None,
                    cookie_path: "/auth".to_string(),
                }),
                oidc_client: self.oidc_client.clone(),
                client: redis_pool.clone(),
                refresh_lock_manager: Arc::new(RefreshLockManager::new(600)),
                forward_auth_state: Arc::new(ForwardAuthState {
                    cookie_name: self.cookie_name.clone(),
                }),
            }
        }
        pub fn router(&self) -> Router {
            let app_config = self.mock_app_config();
            Router::new().nest("/auth", auth_routes(&self.session_layer, app_config))
        }

        pub fn non_public_router(&self) -> Router {
            let redis_pool = self.redis_pool.clone();
            let app_config = self.mock_app_config();
            non_public_router(redis_pool, &self.session_layer, app_config)
                .expect("Routes setup correctly")
        }

        pub async fn setup_id_token_nonce(&self, header: &HeaderValue) {
            let nonce: String = header
                .to_str()
                .unwrap()
                .split('&')
                .find(|s| s.starts_with("nonce"))
                .expect("Redirect uri should have nonce")
                .split('=')
                .skip(1)
                .take(1)
                .collect();
            Mock::given(method("POST"))
                .and(path("/testing-issuer/token"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(
                    oidc_token(&self.issuer_url, &self.client_id, &nonce),
                    "application/json",
                ))
                .mount(&self.mock_server)
                .await;
        }

        pub async fn setup_refresh_token_response(&self, nonce: &str) {
            Mock::given(method("POST"))
                .and(path("/testing-issuer/token"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(
                    oidc_token(&self.issuer_url, &self.client_id, nonce),
                    "application/json",
                ))
                .mount(&self.mock_server)
                .await;
        }

        pub async fn setup_refresh_token_response_with_sid(&self, sid: Option<&str>) {
            // Wiremock serves the first-mounted matching mock; reset so this
            // token response wins over the login-flow one mounted earlier.
            // Discovery/JWKS mocks are no longer needed (snapshotted at build).
            self.mock_server.reset().await;
            Mock::given(method("POST"))
                .and(path("/testing-issuer/token"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(
                    oidc_token_with_sid(&self.issuer_url, &self.client_id, "refresh nonce", sid),
                    "application/json",
                ))
                .mount(&self.mock_server)
                .await;
        }

        pub async fn setup_authenticated_state(&self, app: &mut Router) -> String {
            self.setup_authenticated_state_with_sid(app, None).await
        }

        pub async fn setup_authenticated_state_with_sid(
            &self,
            app: &mut Router,
            sid: Option<&str>,
        ) -> String {
            self.setup_authenticated_state_with_sid_sub(app, sid, None)
                .await
        }

        pub async fn setup_authenticated_state_with_sid_sub(
            &self,
            app: &mut Router,
            sid: Option<&str>,
            sub: Option<&str>,
        ) -> String {
            // Call login to create a session
            let login_request = Request::builder()
                .uri("/auth/login?app_uri=http%3A%2F%2Fexample.com&redirect_uri=http%3A%2F%2Fexample.org%2F&scope=openid")
                .body(Body::empty())
                .unwrap();
            let login_response = ServiceExt::<Request<Body>>::ready(app)
                .await
                .unwrap()
                .call(login_request)
                .await
                .unwrap();
            // Assert redirect
            assert_eq!(
                303,
                login_response.status().as_u16(),
                "No redirect: {}",
                String::from_utf8(
                    login_response
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .to_vec()
                )
                .unwrap_or_else(|e| format!("utf8 error: {e}"))
            );
            let location = login_response
                .headers()
                .get(LOCATION)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            // Extract state from redirect uri
            let state: String = location
                .split('&')
                .find(|s| s.starts_with("state"))
                .expect("Redirect uri should have nonce")
                .split('=')
                .skip(1)
                .take(1)
                .collect();
            // Extract nonce from redirect uri
            let nonce: String = location
                .split('&')
                .find(|s| s.starts_with("nonce"))
                .expect("Redirect uri should have nonce")
                .split('=')
                .skip(1)
                .take(1)
                .collect();

            // Extract session cookie
            let session_cookie = login_response
                .headers()
                .get(SET_COOKIE)
                .expect("Login response should have a session cookie")
                .to_str()
                .expect("Session cookie should be a string")
                .split(';')
                .find(|s| s.starts_with(&self.cookie_name))
                .expect("Login response should have a session cookie");

            // prepare mock server for token exchange
            // Wiremock serves the first-mounted matching mock; reset so this
            // token response wins over any mounted by a previous login.
            // Discovery/JWKS mocks are no longer needed (snapshotted at build).
            self.mock_server.reset().await;
            let code = random_alphanumeric_string(32);
            Mock::given(method("POST"))
                .and(path("/testing-issuer/token"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(
                    oidc_token_with_sid_sub(&self.issuer_url, &self.client_id, &nonce, sid, sub),
                    "application/json",
                ))
                .mount(&self.mock_server)
                .await;

            // Run callback request
            let callback_request = Request::builder()
                .uri(format!("/auth/callback?code={code}&state={state}",))
                .header(COOKIE, session_cookie)
                .body(Body::empty())
                .unwrap();
            let callback_response = ServiceExt::<Request<Body>>::ready(app)
                .await
                .unwrap()
                .call(callback_request)
                .await
                .unwrap();
            // Extract session cookie for authenticated state
            let authenticated_cookie = login_response
                .headers()
                .get(SET_COOKIE)
                .expect("Callback response should have a session cookie")
                .to_str()
                .expect("Session cookie should be a string")
                .split(';')
                .find(|s| s.starts_with(&self.cookie_name))
                .expect("Callback response should have a session cookie");

            assert_eq!(
                callback_response.status(),
                303,
                "Response not ok: {}",
                String::from_utf8(
                    callback_response
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .to_vec()
                )
                .unwrap_or_else(|e| format!("utf8 error: {e}"))
            );

            authenticated_cookie.to_string()
        }

        pub async fn get_csrf_token(&self, app: &mut Router, session_cookie: &str) -> String {
            let csrf_token_request = Request::builder()
                .method("POST")
                .uri("/auth/csrftoken")
                .header(COOKIE, session_cookie)
                .body(Body::empty())
                .unwrap();
            let response = ServiceExt::<Request<Body>>::ready(app)
                .await
                .unwrap()
                .call(csrf_token_request)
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
            assert_eq!(status, 200, "get_csrf_token: {body}");
            assert_ne!(body.len(), 0, "Empty get_csrf_token");
            let t: CsrfTokenResponse =
                serde_json::from_str(body.as_str()).expect("CsrfTokenResponse deserialize");
            t.token().to_string()
        }
    }

    #[tokio::test]
    async fn test_public_auth_routes_set_cache_control_no_cache() {
        // Arrange
        let m = MockSetup::new().await;
        let app = m.router();
        let requests = [
            ("GET", "/auth/status"),
            ("POST", "/auth/csrftoken"),
            (
                "GET",
                "/auth/login?app_uri=http%3A%2F%2Fexample.com&redirect_uri=http%3A%2F%2Fexample.org%2F&scope=openid",
            ),
            ("GET", "/auth/callback"),
            ("POST", "/auth/refresh"),
            ("GET", "/auth/logout"),
            ("GET", "/auth/logoutcallback"),
        ];

        for (method, uri) in requests {
            // Act
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            // Assert
            assert_eq!(
                response
                    .headers()
                    .get(CACHE_CONTROL)
                    .map(|value| value.to_str().unwrap()),
                Some("no-cache,no-store,must-revalidate"),
                "{method} {uri} should set Cache-Control: no-cache,no-store,must-revalidate"
            );
        }
    }

    #[test]
    fn test_match_works_eq() {
        let v = random_alphanumeric_string(12);
        let request_csrf_token = Some(HeaderValue::from_str(&v).expect("Header value"));
        let session_csrf_token = Some(v);
        let r = token_match(request_csrf_token.as_ref(), session_csrf_token.as_ref());

        assert_eq!(r, true);
    }

    #[test]
    fn test_match_works_ne() {
        let v = random_alphanumeric_string(12);
        let request_csrf_token = Some(HeaderValue::from_str(&v).expect("Header value"));
        let session_csrf_token = Some(v + "abc");
        let r = token_match(request_csrf_token.as_ref(), session_csrf_token.as_ref());

        assert_eq!(r, false);
    }

    #[test]
    fn test_match_request_value_is_none() {
        let request_csrf_token = None;
        let session_csrf_token = Some(random_alphanumeric_string(12));
        let r = token_match(request_csrf_token, session_csrf_token.as_ref());

        assert_eq!(r, false);
    }

    #[test]
    fn test_match_session_value_is_none() {
        let v = random_alphanumeric_string(12);
        let request_csrf_token = Some(HeaderValue::from_str(&v).expect("Header value"));
        let session_csrf_token = None;
        let r = token_match(request_csrf_token.as_ref(), session_csrf_token.as_ref());

        assert_eq!(r, false);
    }
}
