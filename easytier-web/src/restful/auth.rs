use axum::{
    Router,
    http::{HeaderMap, StatusCode, header},
    routing::{get, post, put},
};
use axum_login::login_required;
use axum_messages::Message;
use serde::{Deserialize, Serialize};

use crate::restful::users::Backend;

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use crate::FeatureFlags;

use super::{
    AppStateInner,
    users::{AuthSession, Credentials},
};

#[derive(Debug, Deserialize, Serialize)]
pub struct LoginResult {
    messages: Vec<Message>,
}

pub fn router() -> Router<AppStateInner> {
    let r = Router::new()
        .route(
            "/api/v1/auth/2fa",
            get(super::mfa::status).post(super::mfa::change),
        )
        .route("/api/v1/auth/password", put(self::put::change_password))
        .route(
            "/api/v1/auth/check_login_status",
            get(self::get::check_login_status),
        )
        .route_layer(login_required!(Backend));
    Router::new()
        .merge(r)
        .route("/api/v1/auth/login", post(self::post::login))
        .route("/api/v1/auth/logout", get(self::get::logout))
        .route("/api/v1/auth/captcha", get(self::get::get_captcha))
        .route("/api/v1/auth/register", post(self::post::register))
}

fn home_address(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if matches!(v4.octets(), [192, 168, 1, _] | [10, 10, 10, _]))
}

// Only the loopback reverse proxy may supply a client address. It must
// overwrite X-Forwarded-For with one address, never append to a chain.
fn login_client(peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = peer.to_canonical();
    if !peer.is_loopback() {
        return Some(peer);
    }
    let forwarded = headers.get_all("x-forwarded-for");
    let mut values = forwarded.iter();
    let Some(first) = values.next() else {
        return Some(peer);
    };
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()?.parse().ok()
}

// Private HTTP is a login-only exception. Enrollment and MQTT writes
// continue to use the stricter secure-origin policy.
fn login_origin_allowed(peer: IpAddr, headers: &HeaderMap) -> bool {
    if headers.get_all(header::ORIGIN).iter().count() != 1
        || headers.get_all(header::HOST).iter().count() != 1
    {
        return false;
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    if url.origin().ascii_serialization() != origin
        || &url[url::Position::BeforeHost..url::Position::AfterPort] != host
    {
        return false;
    }
    if url.scheme() == "https" {
        return true;
    }
    let Some(client) = login_client(peer, headers) else {
        return false;
    };
    url.scheme() == "http"
        && match url.host() {
            Some(url::Host::Ipv4(ip)) if home_address(ip.into()) => home_address(client),
            _ => client.is_loopback() && super::mqtt::allowed_origin(headers),
        }
}

mod put {
    use axum::Json;
    use axum_login::AuthUser;
    use easytier::proto::common::Void;

    use crate::restful::{HttpHandleError, other_error, users::ChangePassword};

    use super::*;

    pub async fn change_password(
        mut auth_session: AuthSession,
        Json(req): Json<ChangePassword>,
    ) -> Result<Json<Void>, HttpHandleError> {
        if let Err(e) = auth_session
            .backend
            .change_password(auth_session.user.as_ref().unwrap().id(), &req)
            .await
        {
            tracing::error!("Failed to change password: {:?}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json::from(other_error(format!("{:?}", e))),
            ));
        }

        let _ = auth_session.logout().await;

        Ok(Void::default().into())
    }
}

mod post {
    use axum::{Json, extract::Extension};
    use easytier::proto::common::Void;

    use crate::restful::{
        HttpHandleError,
        captcha::extension::{CaptchaUtil, axum_tower_sessions::CaptchaAxumTowerSessionStaticExt},
        other_error,
        users::RegisterNewUser,
    };

    use super::*;

    #[derive(serde::Deserialize)]
    pub struct Login {
        #[serde(flatten)]
        credentials: Credentials,
        #[serde(default)]
        otp: String,
    }

    pub async fn login(
        mut auth_session: AuthSession,
        axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
        headers: HeaderMap,
        Json(login): Json<Login>,
    ) -> Result<Json<Void>, HttpHandleError> {
        let user = match auth_session.authenticate(login.credentials).await {
            Ok(Some(user)) => user,
            Ok(None) => {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json::from(other_error("Invalid credentials")),
                ));
            }
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json::from(other_error(format!("{:?}", e))),
                ));
            }
        };

        let db = auth_session.backend.db();
        let id = user.db_user.id;
        if crate::restful::mfa::enabled(db, id)
            .await
            .map_err(|s| (s, Json(other_error("Login unavailable"))))?
        {
            if !login_origin_allowed(peer.ip(), &headers) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(other_error("Login origin not permitted")),
                ));
            }
            if login.otp.is_empty() {
                return Err((
                    StatusCode::PRECONDITION_REQUIRED,
                    Json(other_error("Two-factor code required")),
                ));
            }
            crate::restful::mfa::verify(db, id, login.otp.trim())
                .await
                .map_err(|s| (s, Json(other_error("Two-factor verification failed"))))?;
        }
        if let Err(e) = auth_session.login(&user).await {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json::from(other_error(format!("{:?}", e))),
            ));
        }

        Ok(Void::default().into())
    }

    pub async fn register(
        Extension(feature_flags): Extension<Arc<FeatureFlags>>,
        auth_session: AuthSession,
        captcha_session: tower_sessions::Session,
        Json(req): Json<RegisterNewUser>,
    ) -> Result<Json<Void>, HttpHandleError> {
        // Check if registration is disabled
        if feature_flags.disable_registration {
            tracing::warn!("Registration attempt blocked: registration is disabled");
            return Err((
                StatusCode::FORBIDDEN,
                other_error("Registration is disabled").into(),
            ));
        }

        // 调用CaptchaUtil的静态方法验证验证码是否正确
        if !CaptchaUtil::ver(&req.captcha, &captcha_session).await {
            return Err((
                StatusCode::BAD_REQUEST,
                other_error(format!("captcha verify error, input: {}", req.captcha)).into(),
            ));
        }

        if let Err(e) = auth_session.backend.register_new_user(&req).await {
            tracing::error!("Failed to register new user: {:?}", e);
            return Err((
                StatusCode::BAD_REQUEST,
                other_error(format!("{:?}", e)).into(),
            ));
        }

        Ok(Void::default().into())
    }
}

mod get {
    use crate::restful::{
        HttpHandleError,
        captcha::{
            NewCaptcha as _,
            builder::spec::SpecCaptcha,
            extension::{CaptchaUtil, axum_tower_sessions::CaptchaAxumTowerSessionExt as _},
        },
        other_error,
    };
    use axum::{Json, response::Response};
    use easytier::proto::common::Void;
    use tower_sessions::Session;

    use super::*;

    pub async fn logout(mut auth_session: AuthSession) -> Result<Json<Void>, HttpHandleError> {
        match auth_session.logout().await {
            Ok(_) => Ok(Json(Void::default())),
            Err(e) => {
                tracing::error!("Failed to logout: {:?}", e);
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json::from(other_error(format!("{:?}", e))),
                ))
            }
        }
    }

    pub async fn get_captcha(session: Session) -> Result<Response, HttpHandleError> {
        let mut captcha: CaptchaUtil<SpecCaptcha> = CaptchaUtil::with_size_and_len(127, 48, 4);
        match captcha.out(&session).await {
            Ok(response) => Ok(response),
            Err(e) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json::from(other_error(format!("{:?}", e))),
            )),
        }
    }

    pub async fn check_login_status(
        auth_session: AuthSession,
    ) -> Result<Json<Void>, HttpHandleError> {
        if auth_session.user.is_some() {
            Ok(Json(Void::default()))
        } else {
            Err((
                StatusCode::UNAUTHORIZED,
                Json::from(other_error("Not logged in")),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(host: &str, origin: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, host.parse().unwrap());
        h.insert(header::ORIGIN, origin.parse().unwrap());
        h
    }

    #[test]
    fn private_http_is_for_login_only() {
        for (host, client) in [
            ("192.168.1.163:11211", "192.168.1.239"),
            ("10.10.10.1:11211", "10.10.10.199"),
        ] {
            let mut h = request(host, &format!("http://{host}"));
            assert!(login_origin_allowed(client.parse().unwrap(), &h));
            assert!(!super::super::mqtt::allowed_origin(&h));
            h.insert("x-forwarded-for", client.parse().unwrap());
            assert!(login_origin_allowed("127.0.0.1".parse().unwrap(), &h));
            assert!(!login_origin_allowed("203.0.113.1".parse().unwrap(), &h));
        }
    }

    #[test]
    fn reject_untrusted_http_and_mismatched_origins() {
        let client = "192.168.1.239".parse().unwrap();
        let host = "192.168.1.163:11211";
        for origin in [
            "http://10.10.10.1:11211",
            "http://192.168.1.163:80",
            "http://192.168.1.163:11211/path",
            "http://user@192.168.1.163:11211",
            "null",
        ] {
            assert!(!login_origin_allowed(client, &request(host, origin)));
        }
        for other in ["example.org", "203.0.113.6", "10.10.11.1", "192.168.2.1"] {
            let h = request(other, &format!("http://{other}"));
            assert!(!login_origin_allowed(client, &h));
        }
        let mut h = request(host, &format!("http://{host}"));
        h.append(header::ORIGIN, "http://other.invalid".parse().unwrap());
        assert!(!login_origin_allowed(client, &h));
    }

    #[test]
    fn require_one_client_address_at_loopback_proxy() {
        let peer = "127.0.0.1".parse().unwrap();
        let mut h = request("10.10.10.1:11211", "http://10.10.10.1:11211");
        assert!(!login_origin_allowed(peer, &h));
        for value in ["127.0.0.1", "203.0.113.7", "10.10.10.8, 203.0.113.7", "bad"] {
            h.insert("x-forwarded-for", value.parse().unwrap());
            assert!(!login_origin_allowed(peer, &h));
        }
        h.insert("x-forwarded-for", "10.10.10.8".parse().unwrap());
        h.append("x-forwarded-for", "10.10.10.9".parse().unwrap());
        assert!(!login_origin_allowed(peer, &h));
    }

    #[test]
    fn retain_https_and_loopback_logins() {
        let local = "127.0.0.1".parse().unwrap();
        let remote = "203.0.113.7".parse().unwrap();
        let h = request("example.org", "https://example.org");
        assert!(login_origin_allowed(remote, &h));
        let h = request("localhost:18111", "http://localhost:18111");
        assert!(login_origin_allowed(local, &h));
        assert!(!login_origin_allowed(remote, &h));
    }
}
