//! Local TOTP is opt-in. Do not establish an authenticated session until
//! both factors have been verified. A fresh password hash on activation or
//! removal invalidates all pre-change sessions in axum-login.
use super::{AuthSession, AuthUser, StatusCode, mqtt::allowed_origin};
use crate::db::Db;
use axum::{Json, http::HeaderMap};
use data_encoding::{BASE32_NOPAD, BASE64};
use qrcode::{QrCode, render::svg};
use rand::{RngCore, rngs::OsRng};
use ring::{digest, hmac};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;

const INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
const INVALID: StatusCode = StatusCode::UNAUTHORIZED;

pub(crate) async fn init(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS web_totp (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        secret BLOB NOT NULL, last_step INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL DEFAULT 0)",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS web_recovery (
        user_id INTEGER NOT NULL REFERENCES web_totp(user_id) ON DELETE CASCADE,
        digest BLOB NOT NULL, PRIMARY KEY(user_id,digest))",
    )
    .execute(pool)
    .await?;
    Ok(())
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn code(key: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let offset = (tag.as_ref()[19] & 0xf) as usize;
    let n = u32::from_be_bytes(tag.as_ref()[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", n % 1_000_000)
}

fn matching_step(key: &[u8], otp: &str, at: i64) -> Option<i64> {
    let current = at / 30;
    (current - 1..=current + 1)
        .rev()
        .find(|step| bool::from(code(key, *step).as_bytes().ct_eq(otp.as_bytes())))
}

fn recovery_hash(otp: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, otp.trim().to_ascii_uppercase().as_bytes())
        .as_ref()
        .to_vec()
}

pub(crate) async fn enabled(db: &Db, id: i32) -> Result<bool, StatusCode> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM web_totp WHERE user_id=?)")
        .bind(id)
        .fetch_one(&db.inner())
        .await
        .map_err(|_| INTERNAL)
}

pub(super) async fn status(auth: AuthSession) -> Result<Json<Value>, StatusCode> {
    let id = auth.user.ok_or(INVALID)?.id();
    Ok(Json(
        json!({"enabled":enabled(auth.backend.db(),id).await?}),
    ))
}

// Reserve a try atomically before checking. Neither concurrent requests
// nor a service restart can reset the limit or reuse a successful code.
pub(super) async fn verify(db: &Db, id: i32, otp: &str) -> Result<(), StatusCode> {
    let pool = db.inner();
    let at = now();
    let row: Option<Vec<u8>> = sqlx::query_scalar(
        "UPDATE web_totp SET
        attempts=CASE WHEN window_start<=? THEN 1 ELSE attempts+1 END,
        window_start=CASE WHEN window_start<=? THEN ? ELSE window_start END
        WHERE user_id=? AND (window_start<=? OR attempts<5) RETURNING secret",
    )
    .bind(at - 300)
    .bind(at - 300)
    .bind(at)
    .bind(id)
    .bind(at - 300)
    .fetch_optional(&pool)
    .await
    .map_err(|_| INTERNAL)?;
    let sealed = row.ok_or(StatusCode::TOO_MANY_REQUESTS)?;
    let mut tx = pool.begin().await.map_err(|_| INTERNAL)?;
    let changed = if otp.len() == 6 {
        let secret = db
            .vault
            .as_ref()
            .and_then(|v| v.open("totp", id, sealed.clone()))
            .ok_or(INTERNAL)?;
        let step = matching_step(&secret, otp, at).ok_or(INVALID)?;
        sqlx::query("UPDATE web_totp SET last_step=? WHERE user_id=? AND last_step<? AND secret=?")
            .bind(step)
            .bind(id)
            .bind(step)
            .bind(&sealed)
            .execute(&mut *tx)
            .await
    } else {
        sqlx::query("DELETE FROM web_recovery WHERE user_id=? AND digest=?")
            .bind(id)
            .bind(recovery_hash(otp))
            .execute(&mut *tx)
            .await
    }
    .map_err(|_| INTERNAL)?;
    if changed.rows_affected() != 1 {
        return Err(INVALID);
    }
    sqlx::query("UPDATE web_totp SET attempts=0, window_start=0 WHERE user_id=?")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|_| INTERNAL)?;
    tx.commit().await.map_err(|_| INTERNAL)
}

#[derive(Deserialize)]
pub(super) struct Change {
    action: String,
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    ticket: String,
}

pub(super) async fn change(
    mut auth: AuthSession,
    headers: HeaderMap,
    Json(req): Json<Change>,
) -> Result<Json<Value>, StatusCode> {
    if !allowed_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let user = auth.user.as_ref().ok_or(INVALID)?;
    let id = user.id();
    let db = auth.backend.db();
    let old = user.db_user.password.clone();
    let current = old.clone();
    let pw = req.password;
    let replacement = tokio::task::spawn_blocking(move || {
        password_auth::verify_password(&pw, &current).ok()?;
        Some(password_auth::generate_hash(&pw))
    })
    .await
    .map_err(|_| INTERNAL)?
    .ok_or(INVALID)?;
    let active = enabled(db, id).await?;
    let pool = db.inner();
    let mut codes = Vec::new();
    let mut enrollment = None;
    match req.action.as_str() {
        "begin" if !active => {
            let vault = db.vault.as_ref().ok_or(INTERNAL)?;
            let mut key = [0; 20];
            OsRng.fill_bytes(&mut key);
            let secret = BASE32_NOPAD.encode(&key);
            let name: String =
                url::form_urlencoded::byte_serialize(user.db_user.username.as_bytes()).collect();
            let uri = format!(
                "otpauth://totp/EasyTier:{name}?secret={secret}&issuer=EasyTier&algorithm=SHA1&digits=6&period=30"
            );
            let image = QrCode::new(uri.as_bytes())
                .map_err(|_| INTERNAL)?
                .render::<svg::Color>()
                .min_dimensions(252, 252)
                .build();
            let pending = [now().to_be_bytes().as_slice(), key.as_slice()].concat();
            let ticket = BASE64.encode(
                &vault
                    .seal(&format!("setup/{old}"), id, &pending)
                    .ok_or(INTERNAL)?,
            );
            return Ok(Json(
                json!({"ticket":ticket,"secret":secret,"image":format!("data:image/svg+xml;base64,{}",BASE64.encode(image.as_bytes()))}),
            ));
        }
        "enable" if !active => {
            let vault = db.vault.as_ref().ok_or(INTERNAL)?;
            let pending = vault
                .open(
                    &format!("setup/{old}"),
                    id,
                    BASE64.decode(req.ticket.as_bytes()).map_err(|_| INVALID)?,
                )
                .ok_or(INVALID)?;
            if pending.len() != 28 {
                return Err(INVALID);
            }
            let issued = i64::from_be_bytes(pending[..8].try_into().unwrap());
            if !(0..=600).contains(&(now() - issued)) {
                return Err(INVALID);
            }
            let key = &pending[8..];
            let step = matching_step(key, &req.code, now()).ok_or(INVALID)?;
            enrollment = Some((vault.seal("totp", id, key).ok_or(INTERNAL)?, step));
        }
        "disable" if active => {
            verify(db, id, &req.code).await?;
        }
        _ => return Err(StatusCode::CONFLICT),
    }
    let mut tx = pool.begin().await.map_err(|_| INTERNAL)?;
    let count = sqlx::query("UPDATE users SET password=? WHERE id=? AND password=?")
        .bind(replacement)
        .bind(id)
        .bind(old)
        .execute(&mut *tx)
        .await
        .map_err(|_| INTERNAL)?
        .rows_affected();
    if count != 1 {
        return Err(StatusCode::CONFLICT);
    }
    sqlx::query("DELETE FROM web_recovery WHERE user_id=?")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|_| INTERNAL)?;
    if let Some((sealed, step)) = enrollment {
        sqlx::query("INSERT INTO web_totp (user_id,secret,last_step) VALUES (?,?,?)")
            .bind(id)
            .bind(sealed)
            .bind(step)
            .execute(&mut *tx)
            .await
            .map_err(|_| INTERNAL)?;
        for _ in 0..8 {
            let mut bytes = [0; 10];
            OsRng.fill_bytes(&mut bytes);
            let token = BASE32_NOPAD.encode(&bytes);
            sqlx::query("INSERT INTO web_recovery VALUES (?,?)")
                .bind(id)
                .bind(recovery_hash(&token))
                .execute(&mut *tx)
                .await
                .map_err(|_| INTERNAL)?;
            codes.push(token);
        }
    } else {
        sqlx::query("DELETE FROM web_totp WHERE user_id=?")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|_| INTERNAL)?;
    }
    tx.commit().await.map_err(|_| INTERNAL)?;
    let _ = auth.logout().await;
    Ok(Json(json!({"recovery":codes})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_sha1_six_digits() {
        let key = b"12345678901234567890";
        assert_eq!(code(key, 59 / 30), "287082");
        assert_eq!(code(key, 1111111109 / 30), "081804");
        assert!(matching_step(key, "287082", 60).is_some());
        assert!(matching_step(key, "287082", 91).is_none());
    }
    #[tokio::test]
    async fn single_use_and_attempt_limit() {
        let db = Db::memory_db().await;
        let id = db.auto_create_user("mfa-test").await.unwrap().id;
        let vault = db.vault.as_ref().unwrap();
        let key = [42; 20];
        let sealed = vault.seal("totp", id, &key).unwrap();
        assert!(vault.open("mqtt", id, sealed.clone()).is_none());
        assert!(vault.open("totp", id + 1, sealed.clone()).is_none());
        sqlx::query("INSERT INTO web_totp(user_id,secret,last_step) VALUES (?,?,-1)")
            .bind(id)
            .bind(sealed)
            .execute(&db.inner())
            .await
            .unwrap();
        let otp = code(&key, now() / 30);
        let (a, b) = tokio::join!(verify(&db, id, &otp), verify(&db, id, &otp));
        assert_ne!(a.is_ok(), b.is_ok());
        let recovery = BASE32_NOPAD.encode(&[7; 10]);
        assert_eq!(recovery.len(), 16);
        sqlx::query("INSERT INTO web_recovery VALUES (?,?)")
            .bind(id)
            .bind(recovery_hash(&recovery))
            .execute(&db.inner())
            .await
            .unwrap();
        assert!(verify(&db, id, &recovery).await.is_ok());
        for _ in 0..5 {
            assert_eq!(verify(&db, id, &recovery).await, Err(INVALID));
        }
        assert_eq!(
            verify(&db, id, &recovery).await,
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
    }
}
