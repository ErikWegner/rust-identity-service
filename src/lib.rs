use std::{env, sync::Arc};

use anyhow::{Context, Result};
use oauth2::url::Url;
use session::{SameSiteSetting, SessionSetup};
use tokio::{signal, sync::broadcast};
use tracing::{debug, warn};

use crate::{
    auth::{
        AppConfigurationState, ForwardAuthState, LoginAppSettings, LogoutAppSettings, OIDCClient,
        RefreshLockManager,
    },
    http::{ProxyConfig, non_public_router, public_router},
    session::redis_cons,
};

mod auth;
mod http;
mod monitoring;
mod session;

fn prepare() -> broadcast::Sender<()> {
    let (tx, _) = broadcast::channel::<()>(3);
    let tx2 = tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = tx2.send(());
    });

    tx
}

async fn await_signal(mut rx: broadcast::Receiver<()>) {
    loop {
        match rx.recv().await {
            Ok(_) => break,
            Err(broadcast::error::RecvError::Closed) => break,
            Err(broadcast::error::RecvError::Lagged(_)) => {}
        }
    }
}
async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install shutdown handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    debug!("⏹️ signal received, starting graceful shutdown");
}

fn oidc_client_from_env() -> Result<String> {
    env::var("RIDSER_OIDC_CLIENT_ID").context("missing RIDSER_OIDC_CLIENT_ID")
}

async fn init_oidc_client(client_id: &str) -> Result<OIDCClient> {
    let issuer_url =
        env::var("RIDSER_OIDC_ISSUER_URL").context("missing RIDSER_OIDC_ISSUER_URL")?;
    let client_secret =
        env::var("RIDSER_OIDC_CLIENT_SECRET").context("missing RIDSER_OIDC_CLIENT_SECRET")?;
    let auth_url = env::var("RIDSER_OIDC_AUTH_URL").ok();
    OIDCClient::build(&issuer_url, client_id, &client_secret, auth_url).await
}

fn init_session_vars() -> Result<SessionSetup> {
    let secure_cookie = env::var("RIDSER_SESSION_SECURE_COOKIE_DISABLED")
        .unwrap_or_else(|_| String::new())
        .to_lowercase()
        != "true";
    if !secure_cookie {
        warn!("Disabling secure cookies is not recommended in production.");
    }

    let same_site =
        SameSiteSetting::from_env_string(env::var("RIDSER_SESSION_COOKIE_SAMESITE").ok());

    let cookie_domain = env::var("RIDSER_SESSION_COOKIE_DOMAIN").ok();

    Ok(SessionSetup {
        cookie_name: env::var("RIDSER_SESSION_COOKIE_NAME")
            .unwrap_or_else(|_| "ridser.sid".to_string()),
        cookie_path: env::var("RIDSER_SESSION_COOKIE_PATH").unwrap_or_else(|_| "/".to_string()),
        cookie_domain,
        secret: env::var("RIDSER_SESSION_SECRET").context("missing RIDSER_SESSION_SECRET")?,
        ttl: None,
        secure_cookie,
        same_site,
    })
}

pub async fn run_ridser() -> Result<(), Box<dyn std::error::Error>> {
    let connection_url = env::var("RIDSER_REDIS_URL").context("missing RIDSER_REDIS_URL")?;
    let (store, client) = redis_cons(&connection_url).await?;
    let session_setup = init_session_vars()?;
    let session_layer = session_setup.get_session_layer(store)?;
    let client_id = oidc_client_from_env()?;
    let oidc_client = Arc::new(init_oidc_client(&client_id).await?);
    let proxy_rules: Vec<_> = dotenvy::vars()
        .filter_map(|(key, value)| {
            if key.starts_with("RIDSER_PROXY_TARGET_RULE_") && value.contains("=>") {
                Some(value)
            } else {
                None
            }
        })
        .collect();
    let proxy_config: ProxyConfig = ProxyConfig::try_init(
        env::var("RIDSER_PROXY_TARGET").context("missing RIDSER_PROXY_TARGET")?,
        &session_setup.cookie_name,
        proxy_rules,
    )?;
    let remaining_secs_threshold = env::var("RIDSER_SESSION_REFRESH_THRESHOLD")
        .context("Missing RIDSER_SESSION_REFRESH_THRESHOLD")?
        .parse::<_>()
        .context("Cannot parse RIDSER_SESSION_REFRESH_THRESHOLD")?;

    let app_config = AppConfigurationState {
        login_app_settings: Arc::new(LoginAppSettings::new(
            env::var("RIDSER_LOGIN_REDIRECT_APP_URIS")
                .context("missing RIDSER_LOGIN_REDIRECT_APP_URIS")?
                .split(',')
                .map(|s| s.trim().to_string())
                .collect(),
        )),
        logout_app_settings: Arc::new(LogoutAppSettings {
            client_id,
            logout_uri: Url::parse(
                &env::var("RIDSER_LOGOUT_SSO_URI").context("Missing RIDSER_LOGOUT_SSO_URI")?,
            )
            .context("Invalid RIDSER_LOGOUT_SSO_URI")?,
            allowed_app_uris_match: env::var("RIDSER_LOGOUT_REDIRECT_APP_URIS")
                .context("Missing RIDSER_LOGOUT_REDIRECT_APP_URIS")?
                .split(',')
                .map(|s| s.trim().to_string())
                .collect(),
            same_site_setting: session_setup.same_site.clone(),
            cookie_path: session_setup.cookie_path.clone(),
        }),
        oidc_client: oidc_client.clone(),
        client: client.clone(),
        refresh_lock_manager: Arc::new(RefreshLockManager::new(remaining_secs_threshold)),
        forward_auth_state: Arc::new(ForwardAuthState {
            cookie_name: session_setup.cookie_name().to_string(),
        }),
    };

    let public_routes = public_router(&session_layer, Arc::new(proxy_config), app_config.clone());
    let non_public_routes = non_public_router(client, &session_layer, app_config)?;

    let public_routes_listener = http::port_listener(http::Endpoint::Public).await?;
    let public_routes_bind_addr = public_routes_listener
        .local_addr()
        .context("Retrieve public routes listening address")?;

    let nonpublic_routes_listener = http::port_listener(http::Endpoint::Nonpublic).await?;
    let nonpublic_routes_bind_addr = nonpublic_routes_listener
        .local_addr()
        .context("Retrieve nonpublic routes listening address")?;

    let t = prepare();
    let app_service = public_routes?.into_make_service();

    let public_shutdown_signal = await_signal(t.subscribe());
    let nonpublic_shutdown_signal = await_signal(t.subscribe());

    let nonpublic_routes_handle = tokio::spawn(async move {
        tracing::info!(
            "💈 Nonpublic endpoints available at http://{}",
            &nonpublic_routes_bind_addr
        );
        axum::serve(nonpublic_routes_listener, non_public_routes)
            .with_graceful_shutdown(nonpublic_shutdown_signal)
            .await
            .context("error running nonpublic routes server")
    });
    let public_routes_handle = tokio::spawn(async move {
        tracing::info!(
            "💈 Public endpoints available at http://{}",
            &public_routes_bind_addr
        );
        axum::serve(public_routes_listener, app_service)
            .with_graceful_shutdown(public_shutdown_signal)
            .await
            .context("error running server")
    });
    let _ = nonpublic_routes_handle.await?;
    let _ = public_routes_handle.await?;
    Ok(())
}
