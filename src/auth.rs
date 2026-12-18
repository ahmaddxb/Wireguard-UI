use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_http::cors::CorsLayer;

const SESSION_COOKIE_NAME: &str = "wgui_session";
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Clone)]
pub struct AuthConfig {
    password: Option<String>,
    proxy_header: Option<String>,
    sessions: Arc<Mutex<HashMap<String, Instant>>>,
}

impl AuthConfig {
    pub fn from_env() -> Self {
        let password = std::env::var("AUTH_PASSWORD")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let proxy_header = std::env::var("AUTH_PROXY_HEADER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            password,
            proxy_header,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(test)]
    pub fn with_password(password: Option<&str>, proxy_header: Option<&str>) -> Self {
        Self {
            password: password.map(|s| s.to_string()),
            proxy_header: proxy_header.map(|s| s.to_string()),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.password.is_some() || self.proxy_header.is_some()
    }

    pub fn verify_password(&self, candidate: &str) -> bool {
        match &self.password {
            Some(expected) => constant_time_eq(expected.as_bytes(), candidate.as_bytes()),
            None => false,
        }
    }

    pub fn create_session(&self) -> String {
        let mut bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut bytes);
        let token = URL_SAFE_NO_PAD.encode(bytes);

        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        guard.retain(|_, created| now.duration_since(*created) < SESSION_TTL);
        guard.insert(token.clone(), now);
        token
    }

    pub fn validate_session(&self, token: &str) -> bool {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        guard.retain(|_, created| now.duration_since(*created) < SESSION_TTL);
        guard.contains_key(token)
    }

    pub fn remove_session(&self, token: &str) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(token);
    }

    pub fn authenticated_user(&self, headers: &HeaderMap) -> Option<String> {
        if let Some(ref hdr_name) = self.proxy_header {
            if let Some(val) = headers.get(hdr_name.as_str()).and_then(|v| v.to_str().ok()) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }

        if let Some(auth_val) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            if let Some(token) = auth_val.strip_prefix("Bearer ") {
                if self.verify_password(token.trim()) {
                    return Some("bearer-token".to_string());
                }
            }
        }

        if let Some(cookie_token) = extract_session_cookie(headers) {
            if self.validate_session(&cookie_token) {
                return Some("admin".to_string());
            }
        }

        None
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let left = *a.get(i).unwrap_or(&0);
        let right = *b.get(i).unwrap_or(&0);
        diff |= (left ^ right) as usize;
    }
    diff == 0
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = val.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == SESSION_COOKIE_NAME && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub async fn auth_middleware(State(auth): State<AuthConfig>, req: Request, next: Next) -> Response {
    if !auth.is_enabled() {
        return next.run(req).await;
    }

    let path = req.uri().path();
    if matches!(
        path,
        "/api/auth/status" | "/api/auth/login" | "/api/auth/logout"
    ) {
        return next.run(req).await;
    }

    if auth.authenticated_user(req.headers()).is_some() {
        return next.run(req).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "Authentication required" })),
    )
        .into_response()
}

pub async fn auth_status_handler(
    State(auth): State<AuthConfig>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let auth_enabled = auth.is_enabled();
    let user = if auth_enabled {
        auth.authenticated_user(&headers)
    } else {
        None
    };
    let authenticated = !auth_enabled || user.is_some();

    Json(serde_json::json!({
        "auth_enabled": auth_enabled,
        "authenticated": authenticated,
        "user": user,
        "password_login_enabled": auth.password.is_some()
    }))
}

#[derive(Deserialize)]
pub struct LoginPayload {
    pub password: String,
}

pub async fn auth_login_handler(
    State(auth): State<AuthConfig>,
    Json(payload): Json<LoginPayload>,
) -> Response {
    if !auth.is_enabled() {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "authenticated": true })),
        )
            .into_response();
    }

    if !auth.verify_password(&payload.password) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid password" })),
        )
            .into_response();
    }

    let token = auth.create_session();
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        SESSION_COOKIE_NAME,
        token,
        SESSION_TTL.as_secs()
    );

    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({ "authenticated": true })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn auth_logout_handler(
    State(auth): State<AuthConfig>,
    headers: HeaderMap,
) -> Response {
    if let Some(token) = extract_session_cookie(&headers) {
        auth.remove_session(&token);
    }

    let clear_cookie = format!(
        "{}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
        SESSION_COOKIE_NAME
    );
    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({ "authenticated": false })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

/// Build a restrictive CORS layer. Only echoes explicit origins from `CORS_ALLOWED_ORIGINS`;
/// when unset, same-origin requests work naturally without wildcard `*` exposure.
pub fn build_cors_layer() -> CorsLayer {
    let origins: Vec<HeaderValue> = std::env::var("CORS_ALLOWED_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| HeaderValue::from_str(s).ok())
        .collect();

    if origins.is_empty() {
        CorsLayer::new()
    } else {
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
            .allow_credentials(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_and_session_lifecycle() {
        let auth = AuthConfig::with_password(Some("s3cr3t-pass"), None);
        assert!(auth.is_enabled());
        assert!(auth.verify_password("s3cr3t-pass"));
        assert!(!auth.verify_password("wrong"));
        assert!(!auth.verify_password("s3cr3t-pas"));

        let token = auth.create_session();
        assert!(auth.validate_session(&token));

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("foo=bar; wgui_session={}", token)).unwrap(),
        );
        assert_eq!(auth.authenticated_user(&headers).as_deref(), Some("admin"));

        auth.remove_session(&token);
        assert!(!auth.validate_session(&token));
        assert!(auth.authenticated_user(&headers).is_none());
    }

    #[test]
    fn proxy_header_and_bearer_auth() {
        let auth = AuthConfig::with_password(Some("api-pass"), Some("Remote-User"));

        let mut bearer_headers = HeaderMap::new();
        bearer_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer api-pass"),
        );
        assert_eq!(
            auth.authenticated_user(&bearer_headers).as_deref(),
            Some("bearer-token")
        );

        let mut proxy_headers = HeaderMap::new();
        proxy_headers.insert("Remote-User", HeaderValue::from_static("ahmad"));
        assert_eq!(
            auth.authenticated_user(&proxy_headers).as_deref(),
            Some("ahmad")
        );
    }
}
