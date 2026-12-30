use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use axum::{
    Extension, Router,
    body::Body,
    extract::State,
    http::{
        HeaderValue, Method, StatusCode, Uri,
        header::{AUTHORIZATION, COOKIE, HOST},
    },
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use axum_extra::extract::CookieJar;
use axum_macros::debug_handler;
use hyper_rustls::HttpsConnector;
use tower::ServiceBuilder;
use tower_http::services::{ServeDir, ServeFile};
use tower_sessions::Session;
use tower_sessions_redis_store::fred::clients::Pool;
use tracing::{debug, error, warn};

use crate::{
    auth::{
        AppConfigurationState, ExpireCheckResult, SessionTokens, auth_routes, forwardauth,
        token_match,
    },
    monitoring::health_routes,
    session::{RidserSessionLayer, SESSION_KEY_CSRF_TOKEN, SESSION_KEY_JWT},
};

pub(crate) static HEADER_KEY_CSRF_TOKEN: &str = "x-csrf-token";

pub(crate) type ProxyClient = hyper_util::client::legacy::Client<
    HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Body,
>;

#[derive(Debug, Clone)]
pub(crate) struct ExtraProxyRoute {
    path: String,
    target: String,
}

fn build_tls_config_from_native_roots() -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let cert_result = rustls_native_certs::load_native_certs();

    for cert in cert_result.certs {
        roots.add(cert)?;
    }

    if roots.is_empty() {
        bail!("No root certificates found.")
    }

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(config)
}

#[derive(Debug, Clone)]
pub(crate) struct ProxyConfig {
    base_url: String,
    pub(crate) cookie_name: String,
    extra_routes: Vec<ExtraProxyRoute>,
    client_config: rustls::ClientConfig,
}

impl ProxyConfig {
    fn rewrite_uri(&self, uri: &str) -> String {
        self.extra_routes
            .iter()
            .find_map(|x| {
                if uri.starts_with(x.path.as_str()) {
                    let striplen = x.path.len();
                    let path = &uri.to_string()[striplen..];
                    Some(format!("{}{}", x.target.as_str(), path))
                } else {
                    None
                }
            })
            .unwrap_or(format!("{}{}", self.base_url, uri))
    }

    pub(crate) fn try_init(
        base_url: String,
        cookie_name: &str,
        extra_routes: Vec<String>,
    ) -> Result<Self> {
        let uri = Uri::from_str(base_url.as_str())?;
        let host = uri.host();
        if host.is_none() {
            return Err(anyhow!("Missing host"));
        }
        let extra_routes = extra_routes
            .into_iter()
            .filter_map(|s| {
                s.split_once("=>").map(|(path, target)| ExtraProxyRoute {
                    path: path.to_string(),
                    target: target.to_string(),
                })
            })
            .collect();
        let client_config = build_tls_config_from_native_roots()?;
        Ok(Self {
            base_url,
            client_config,
            cookie_name: cookie_name.to_string(),
            extra_routes,
        })
    }
}

#[derive(Debug)]
pub(crate) enum Endpoint {
    Public,
    Nonpublic,
}

impl Endpoint {
    /// Provide the name of the environment variable for the port.
    fn port_varname(&self) -> &'static str {
        match self {
            Endpoint::Public => "RIDSER_BIND_PORT",
            Endpoint::Nonpublic => "RIDSER_NONPUBLIC_BIND_PORT",
        }
    }

    /// Provide the name of the environment variable for the interface address.
    fn address_varname(&self) -> &'static str {
        match self {
            Endpoint::Public => "RIDSER_BIND_ADDRESS",
            Endpoint::Nonpublic => "RIDSER_NONPUBLIC_BIND_ADDRESS",
        }
    }

    /// Provide a fallback string if no port is configured.
    fn default_port(&self) -> &'static str {
        match self {
            Endpoint::Public => "3000",
            Endpoint::Nonpublic => "3009",
        }
    }
}

pub(crate) async fn port_listener(endpoint: Endpoint) -> Result<tokio::net::TcpListener> {
    let port_varname = endpoint.port_varname();
    let port_str =
        dotenvy::var(port_varname).unwrap_or_else(|_| String::from(endpoint.default_port()));
    let port_parsed = port_str
        .parse::<u16>()
        .with_context(|| format!("{port_varname} must be a number between 0 and 65535"))?;

    let address_varname = endpoint.address_varname();
    let address_str = dotenvy::var(address_varname).ok().filter(|s| !s.is_empty());

    match address_str {
        // When an address is given, use its value
        Some(address) => tokio::net::TcpListener::bind(SocketAddr::new(
            IpAddr::from_str(&address).with_context(|| {
                format!("Failed to parse {address_varname} as an interface address")
            })?,
            port_parsed,
        ))
        .await
        .with_context(|| {
            format!("Failed to bind to the specified address {address} and port {port_parsed}")
        }),

        None => match endpoint {
            // Without an address, bind to all interfaces for the public routes
            Endpoint::Public => {
                // Try to bind to a IPv6 address if available, falling back to IPv4
                let listener = tokio::net::TcpListener::bind(SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    port_parsed,
                ))
                .await;

                if let Ok(listener) = listener {
                    return Ok(listener);
                }

                tokio::net::TcpListener::bind(SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    port_parsed,
                ))
                .await
                .with_context(|| {
                    format!("Failed to bind to the specified address and port {port_parsed}")
                })
            }
            // Without an address, deny configuration for the nonpublic routes
            Endpoint::Nonpublic => {
                bail!("Nonpublic bind address must be set as {address_varname}")
            }
        },
    }
}

fn walk_dir(path: &str) -> Result<Vec<PathBuf>> {
    let files = std::fs::read_dir(path).context("Reading `files` directory")?;
    let mut paths = Vec::new();
    for entry in files {
        match entry {
            Ok(entry) => {
                if entry.file_type()?.is_dir() {
                    let mut subresult = walk_dir(&entry.path().to_string_lossy())?;
                    paths.append(&mut subresult);
                }

                if entry.file_name() == "index.html" {
                    paths.push(
                        entry
                            .path()
                            .parent()
                            .expect("Parent path is accessible")
                            .to_owned(),
                    );
                }
            }
            Err(e) => warn!("File system error: {:?}", e),
        }
    }

    Ok(paths)
}

fn api_proxy(
    session_layer: &RidserSessionLayer,
    proxy_config: Arc<ProxyConfig>,
) -> anyhow::Result<Router> {
    proxy_config.extra_routes.iter().for_each(|er| {
        debug!("Adding extra route: {:?}", er);
    });
    let proxy_client_https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(proxy_config.client_config.clone())
        .https_or_http()
        .enable_http1()
        .build();
    let proxy_client: ProxyClient =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(proxy_client_https);
    Ok(Router::new()
        .route(
            "/{*path}",
            delete(proxy)
                .get(proxy)
                .options(proxy)
                .patch(proxy)
                .post(proxy)
                .put(proxy),
        )
        .with_state(proxy_config)
        .layer(
            ServiceBuilder::new()
                .layer(session_layer.clone())
                .layer(Extension(proxy_client)),
        ))
}

#[debug_handler]
async fn proxy(
    State(proxy_config): State<Arc<ProxyConfig>>,
    Extension(client): Extension<ProxyClient>,
    session: Session,
    jar: CookieJar,
    mut req: axum::extract::Request,
) -> Result<Response, Response> {
    if req.method() != Method::GET {
        // Check CSRF token
        let request_csrf_token = req.headers().get(HEADER_KEY_CSRF_TOKEN);
        let session_csrf_token: Option<String> =
            session.get(SESSION_KEY_CSRF_TOKEN).await.unwrap_or(None);
        if request_csrf_token.is_none()
            || session_csrf_token.is_none()
            || !token_match(request_csrf_token, session_csrf_token.as_ref())
        {
            return Err((StatusCode::FORBIDDEN, "Missing or invalid CSRF token").into_response());
        }
    }

    let path_query = req
        .uri()
        .path_and_query()
        .map(|v| v.as_str())
        .unwrap_or_else(|| req.uri().path());

    let uri = proxy_config.rewrite_uri(path_query);
    debug!("Proxy {} request to new uri `{}`", req.method(), uri);
    let proxy_uri = Uri::try_from(uri.as_str()).map_err(|e| {
        debug!("Invalid proxy uri {:?}", e);
        (StatusCode::BAD_REQUEST, "Invalid proxy uri").into_response()
    })?;
    let proxy_host = proxy_uri.host().unwrap();
    *req.uri_mut() = proxy_uri.clone();
    req.headers_mut()
        .insert(HOST, HeaderValue::from_str(proxy_host).unwrap());

    let needle = proxy_config.cookie_name.as_str();
    let remaining_cookies = jar
        .iter()
        // Filter out cookies that are not valid for the proxy
        .filter(|h| !h.name().starts_with(needle))
        .cloned()
        .collect::<Vec<_>>();
    req.headers_mut().remove(COOKIE);
    if !remaining_cookies.is_empty() {
        let new_cookie_value = remaining_cookies
            .iter()
            .map(|c| c.encoded().to_string())
            .collect::<Vec<String>>()
            .join("; ");
        req.headers_mut().insert(
            COOKIE,
            HeaderValue::from_str(new_cookie_value.as_str()).map_err(|e| {
                debug!("Invalid cookie {:?}", e);
                (StatusCode::BAD_REQUEST, "Invalid cookie").into_response()
            })?,
        );
    }

    req.headers_mut().remove(AUTHORIZATION);
    let jwt: Option<SessionTokens> = session.get(SESSION_KEY_JWT).await.unwrap_or(None);
    if let Some(session_tokens) = jwt
        && session_tokens.access_token_expire_check() == ExpireCheckResult::Valid
    {
        req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_bytes(format!("Bearer {}", session_tokens.access_token()).as_bytes())
                .map_err(|e| {
                    error!("Failed to set authorization header: {:?}", e);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Cannot proxy authentication".to_string(),
                    )
                        .into_response()
                })?,
        );
    }
    req.headers_mut().remove(HEADER_KEY_CSRF_TOKEN);

    Ok(client
        .request(req)
        .await
        .map_err(|e| {
            error!("Failed to proxy request: {:?}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Cannot proxy request".to_string(),
            )
                .into_response()
        })?
        .into_response())
}

pub(crate) fn non_public_router(
    client: Pool,
    session_layer: &RidserSessionLayer,
    app_config: AppConfigurationState,
) -> Result<Router> {
    let app_health = health_routes(client.clone());
    Ok(Router::new().nest("/app", app_health).nest(
        "/auth",
        Router::new()
            .route("/", get(forwardauth))
            .route_layer(session_layer.clone())
            .with_state(app_config),
    ))
}

pub(crate) fn public_router(
    session_layer: &RidserSessionLayer,
    proxy_config: Arc<ProxyConfig>,
    app_config: AppConfigurationState,
) -> Result<Router> {
    let spa_apps = walk_dir("files")?;

    let mut app = Router::new()
        .nest("/api", api_proxy(session_layer, proxy_config.clone())?)
        .nest("/auth", auth_routes(session_layer, app_config));

    for spa_app in spa_apps {
        let components: Vec<_> = spa_app
            .components()
            .skip(1) // first component is `/files` folder
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect();
        let uri_path = if components.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", components.join("/"))
        };
        let fs_path = spa_app.as_path();
        debug!("Serving route {uri_path} from folder {:?}", fs_path);
        let mut fallback = spa_app.clone();
        fallback.push("index.html");
        let serve_dir = ServeDir::new(fs_path).not_found_service(ServeFile::new(fallback));

        if uri_path == "/" {
            app = app.fallback_service(serve_dir);
        } else {
            app = app.nest_service(&uri_path, serve_dir);
        }
    }

    Ok(app)
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::SystemTime};

    use axum::{
        Router,
        body::Body,
        http::{
            Request, StatusCode,
            header::{AUTHORIZATION, COOKIE, SET_COOKIE},
        },
        routing::get,
    };
    use tower::ServiceExt;
    use tower_sessions::Session;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    use crate::{
        auth::SessionTokens,
        http::{ProxyConfig, api_proxy},
        session::{RidserSessionLayer, SESSION_KEY_JWT, SameSiteSetting, SessionSetup, redis_cons},
    };

    const SESSION_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const COOKIE_NAME: &str = "ridser.test.sid";

    async fn test_session_layer() -> RidserSessionLayer {
        let redis_url = std::env::var("RIDSER_TEST_REDIS_URL")
            .unwrap_or_else(|_| "redis://redis:6379".to_string());
        let (store, _pool) = redis_cons(&redis_url).await.expect("redis connection");
        let setup = SessionSetup {
            secret: SESSION_SECRET.to_string(),
            cookie_name: COOKIE_NAME.to_string(),
            cookie_path: "/".to_string(),
            cookie_domain: None,
            ttl: Some(time::Duration::new(300, 0)),
            secure_cookie: true,
            same_site: SameSiteSetting::None,
        };
        setup.get_session_layer(store).expect("session layer")
    }

    async fn session_cookie_with_expired_jwt(session_layer: &RidserSessionLayer) -> String {
        async fn set_expired_jwt(session: Session) {
            let expired_tokens = serde_json::json!({
                "access_token": "expired-access-token",
                "refresh_token": null,
                "id_token": "expired-id-token",
                "expires_at": serde_json::to_value(SystemTime::UNIX_EPOCH)
                    .expect("serialize expired timestamp"),
                "refresh_expires_at": serde_json::to_value(SystemTime::UNIX_EPOCH)
                    .expect("serialize expired refresh timestamp"),
            });
            let tokens: SessionTokens =
                serde_json::from_value(expired_tokens).expect("deserialize expired session tokens");
            session
                .insert(SESSION_KEY_JWT, tokens)
                .await
                .expect("insert expired jwt");
            session.save().await.expect("save session");
        }

        let session_app = Router::new()
            .route("/session", get(set_expired_jwt))
            .layer(session_layer.clone());
        let response = session_app
            .oneshot(
                Request::builder()
                    .uri("/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("session request");
        assert_eq!(response.status(), StatusCode::OK);

        let set_cookie = response
            .headers()
            .get(SET_COOKIE)
            .expect("session response should set a cookie")
            .to_str()
            .expect("set-cookie should be valid utf-8");
        set_cookie
            .split(';')
            .next()
            .expect("set-cookie should contain a cookie pair")
            .to_string()
    }

    /// Case 1: the session contains no JWT at all.
    #[tokio::test]
    async fn test_does_not_proxy_authentication_header_no_jwt() {
        // Arrange: a proxy target that records the headers it receives.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&mock_server)
            .await;

        let session_layer = test_session_layer().await;
        let proxy_config = ProxyConfig::try_init(mock_server.uri(), COOKIE_NAME, vec![])
            .expect("proxy config should initialize");
        let app = api_proxy(&session_layer, Arc::new(proxy_config))
            .expect("proxy router should initialize");

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/test")
                    .header(AUTHORIZATION, "Bearer incoming-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("proxy request should complete");
        assert_eq!(response.status(), StatusCode::OK);

        // Assert: the incoming authorization header must not reach the proxy
        // when there is no valid session token to replace it.
        let received_requests = mock_server
            .received_requests()
            .await
            .expect("request recording should be enabled");
        assert_eq!(
            received_requests.len(),
            1,
            "proxy target should have received the request"
        );
        let forwarded_auth_headers = received_requests
            .iter()
            .enumerate()
            .filter_map(|(index, received)| {
                received
                    .headers
                    .get(AUTHORIZATION)
                    .map(|header| (index + 1, header.clone()))
            })
            .collect::<Vec<_>>();
        assert!(
            forwarded_auth_headers.is_empty(),
            "incoming authorization header was forwarded without a valid session jwt: {:?}",
            forwarded_auth_headers
        );
    }

    // Case 2: the session contains an expired JWT.
    #[tokio::test]
    async fn test_does_not_proxy_authentication_header_expired_jwt() {
        // Arrange: a proxy target that records the headers it receives.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&mock_server)
            .await;

        let session_layer = test_session_layer().await;
        let proxy_config = ProxyConfig::try_init(mock_server.uri(), COOKIE_NAME, vec![])
            .expect("proxy config should initialize");
        let app = api_proxy(&session_layer, Arc::new(proxy_config))
            .expect("proxy router should initialize");

        let expired_session_cookie = session_cookie_with_expired_jwt(&session_layer).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/test")
                    .header(COOKIE, expired_session_cookie)
                    .header(AUTHORIZATION, "Bearer incoming-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("proxy request should complete");
        assert_eq!(response.status(), StatusCode::OK);

        // Assert: the incoming authorization header must not reach the proxy
        // when there is no valid session token to replace it.
        let received_requests = mock_server
            .received_requests()
            .await
            .expect("request recording should be enabled");
        assert_eq!(
            received_requests.len(),
            1,
            "proxy target should have received the request"
        );
        let forwarded_auth_headers = received_requests
            .iter()
            .enumerate()
            .filter_map(|(index, received)| {
                received
                    .headers
                    .get(AUTHORIZATION)
                    .map(|header| (index + 1, header.clone()))
            })
            .collect::<Vec<_>>();
        assert!(
            forwarded_auth_headers.is_empty(),
            "incoming authorization header was forwarded without a valid session jwt: {:?}",
            forwarded_auth_headers
        );
    }
}
