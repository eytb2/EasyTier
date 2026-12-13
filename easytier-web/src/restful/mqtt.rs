use super::{AppState, AuthSession, AuthUser, Json, State, StatusCode};
use crate::{client_manager::ClientManager, db::UserIdInDb};
use axum::http::{HeaderMap, header};
use easytier::mqtt_map::{Config, managed::revision};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Deserialize, Serialize, Clone, Ord, PartialOrd, Eq, PartialEq)]
pub(super) struct Target {
    machine: Uuid,
    public_key: String,
}

#[derive(Serialize, Default)]
pub(super) struct Device {
    hostname: Option<String>,
    verified: bool,
    trusted: bool,
    enabled: bool,
    description: Option<Value>,
    applied: bool,
    subscribed: bool,
    fresh_map: bool,
}

#[derive(Serialize)]
pub(super) struct Row {
    target: Target,
    #[serde(flatten)]
    device: Device,
}

type Devices = BTreeMap<Target, Device>;
const INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

async fn devices(manager: &ClientManager, user: UserIdInDb) -> Result<Devices, StatusCode> {
    let mut map = Devices::new();
    let mut revisions = BTreeMap::new();
    let rows: Vec<(String, String, bool, String, String)> = sqlx::query_as(
        "SELECT machine, public_key, enabled, description, envelope FROM mqtt_profiles WHERE user_id=?"
    ).bind(user).fetch_all(&manager.db().inner()).await.map_err(|_| INTERNAL)?;
    for (mid, public_key, enabled, text, blob) in rows {
        let target = Target {
            machine: mid.parse().map_err(|_| INTERNAL)?,
            public_key,
        };
        revisions.insert(target.clone(), revision(&blob));
        map.insert(
            target,
            Device {
                enabled,
                description: Some(serde_json::from_str(&text).map_err(|_| INTERNAL)?),
                ..Default::default()
            },
        );
    }
    let trusted: Vec<(String, String)> =
        sqlx::query_as("SELECT machine, public_key FROM mqtt_trust WHERE user_id=?")
            .bind(user)
            .fetch_all(&manager.db().inner())
            .await
            .map_err(|_| INTERNAL)?;
    for (mid, public_key) in trusted {
        let target = Target {
            machine: mid.parse().map_err(|_| INTERNAL)?,
            public_key,
        };
        map.entry(target).or_default().trusted = true;
    }
    for url in manager.list_machine_by_user_id(user).await {
        let Some(req) = manager.get_heartbeat_requests(&url).await else {
            continue;
        };
        let (Some(mid), Some(report)) = (req.machine_id, req.mqtt) else {
            continue;
        };
        let target = Target {
            machine: mid.into(),
            public_key: report.public_key,
        };
        let applied = revisions.get(&target) == Some(&report.revision);
        let device = map.entry(target).or_default();
        device.hostname = Some(req.hostname);
        device.verified = report.verified;
        device.applied = applied;
        device.subscribed = report.subscribed;
        device.fresh_map = report.fresh_map;
    }
    Ok(map)
}

pub(super) async fn list(
    auth: AuthSession,
    State(manager): AppState,
) -> Result<Json<Vec<Row>>, StatusCode> {
    let user = auth.user.ok_or(StatusCode::UNAUTHORIZED)?.id();
    Ok(Json(
        devices(&manager, user)
            .await?
            .into_iter()
            .map(|(target, device)| Row { target, device })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Trust,
    Install,
    Enable,
    Disable,
    Remove,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Update {
    targets: Vec<Target>,
    action: Action,
    config: Option<Config>,
}

// The dashboard can normally connect cross-origin. Do not permit forwarding
// MQTT credentials through a different origin or public HTTP page.
pub(super) fn allowed_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    let expected = &url[url::Position::BeforeHost..url::Position::AfterPort];
    headers.get(header::HOST).and_then(|s| s.to_str().ok()) == Some(expected)
        && (url.scheme() == "https"
            || (url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
}

pub(super) async fn update(
    auth: AuthSession,
    State(manager): AppState,
    headers: HeaderMap,
    Json(update): Json<Update>,
) -> Result<StatusCode, StatusCode> {
    let user = auth.user.ok_or(StatusCode::UNAUTHORIZED)?.id();
    if !allowed_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    if update.targets.is_empty() || update.targets.len() > 256 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut known = devices(&manager, user).await?;
    let pool = manager.db().inner();
    let mut tx = pool.begin().await.map_err(|_| INTERNAL)?;
    let template = if matches!(update.action, Action::Trust) {
        let sealed: Vec<u8> =
            sqlx::query_scalar("SELECT sealed FROM mqtt_defaults WHERE user_id=?")
                .bind(user)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| INTERNAL)?
                .ok_or(StatusCode::CONFLICT)?;
        let clear = manager
            .db()
            .vault
            .as_ref()
            .and_then(|v| v.open("mqtt", user, sealed))
            .ok_or(INTERNAL)?;
        Some(serde_json::from_slice::<Config>(&clear).map_err(|_| INTERNAL)?)
    } else {
        None
    };
    for target in update.targets {
        // Never resolve by machine ID alone. An offline device can be updated
        // only if this exact public key has previously been approved.
        let device = known.remove(&target).ok_or(StatusCode::CONFLICT)?;
        let machine = target.machine.to_string();
        let key = target.public_key;
        let statement = match update.action {
            Action::Install | Action::Trust => {
                let cfg = if let Some(template) = &template {
                    if !device.verified || device.trusted {
                        return Err(StatusCode::CONFLICT);
                    }
                    sqlx::query(
                        "INSERT INTO mqtt_trust(user_id,machine,public_key) VALUES (?,?,?)",
                    )
                    .bind(user)
                    .bind(&machine)
                    .bind(&key)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| StatusCode::CONFLICT)?;
                    template
                } else {
                    if device.trusted {
                        return Err(StatusCode::CONFLICT);
                    }
                    update.config.as_ref().ok_or(StatusCode::BAD_REQUEST)?
                };
                let blob = cfg.seal_for(&key).ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
                sqlx::query("INSERT INTO mqtt_profiles (enabled, description, envelope, user_id, machine, public_key)
                    VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT(user_id, machine, public_key)
                    DO UPDATE SET description=excluded.description, envelope=excluded.envelope, enabled=1")
                    .bind(cfg.description().to_string()).bind(blob)
            }
            _ if device.description.is_none() => return Err(StatusCode::CONFLICT),
            Action::Enable => sqlx::query(
                "UPDATE mqtt_profiles SET enabled=1 WHERE user_id=? AND machine=? AND public_key=?",
            ),
            Action::Disable => sqlx::query(
                "UPDATE mqtt_profiles SET enabled=0 WHERE user_id=? AND machine=? AND public_key=?",
            ),
            Action::Remove => {
                sqlx::query(
                    "DELETE FROM mqtt_trust WHERE user_id=? AND machine=? AND public_key=?",
                )
                .bind(user)
                .bind(&machine)
                .bind(&key)
                .execute(&mut *tx)
                .await
                .map_err(|_| INTERNAL)?;
                sqlx::query(
                    "DELETE FROM mqtt_profiles WHERE user_id=? AND machine=? AND public_key=?",
                )
            }
        };
        statement
            .bind(user)
            .bind(machine)
            .bind(key)
            .execute(&mut *tx)
            .await
            .map_err(|_| INTERNAL)?;
    }
    tx.commit().await.map_err(|_| INTERNAL)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn defaults(
    auth: AuthSession,
    State(manager): AppState,
) -> Result<Json<Option<Value>>, StatusCode> {
    let user = auth.user.ok_or(StatusCode::UNAUTHORIZED)?.id();
    let row: Option<String> =
        sqlx::query_scalar("SELECT description FROM mqtt_defaults WHERE user_id=?")
            .bind(user)
            .fetch_optional(&manager.db().inner())
            .await
            .map_err(|_| INTERNAL)?;
    Ok(Json(
        row.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(|_| INTERNAL)?,
    ))
}

pub(super) async fn save_defaults(
    auth: AuthSession,
    State(manager): AppState,
    headers: HeaderMap,
    Json(config): Json<Config>,
) -> Result<StatusCode, StatusCode> {
    let user = auth.user.ok_or(StatusCode::UNAUTHORIZED)?.id();
    if !allowed_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    // Validate even when the first device has not connected yet.
    config
        .seal_for(&easytier::mqtt_map::managed::proof_key())
        .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
    let vault = manager.db().vault.as_ref().ok_or(INTERNAL)?;
    let sealed = vault
        .seal(
            "mqtt",
            user,
            &serde_json::to_vec(&config).map_err(|_| INTERNAL)?,
        )
        .ok_or(INTERNAL)?;
    let description = config.description().to_string();
    let pool = manager.db().inner();
    let mut tx = pool.begin().await.map_err(|_| INTERNAL)?;
    sqlx::query(
        "INSERT INTO mqtt_defaults(user_id,description,sealed) VALUES (?,?,?)
        ON CONFLICT(user_id) DO UPDATE SET description=excluded.description,sealed=excluded.sealed",
    )
    .bind(user)
    .bind(&description)
    .bind(sealed)
    .execute(&mut *tx)
    .await
    .map_err(|_| INTERNAL)?;
    let trusted: Vec<(String, String)> =
        sqlx::query_as("SELECT machine,public_key FROM mqtt_trust WHERE user_id=?")
            .bind(user)
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| INTERNAL)?;
    for (machine, key) in trusted {
        let blob = config
            .seal_for(&key)
            .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        // Disabled devices stay disabled and receive the new version when resumed.
        sqlx::query("UPDATE mqtt_profiles SET description=?,envelope=? WHERE user_id=? AND machine=? AND public_key=?")
            .bind(&description).bind(blob).bind(user).bind(machine).bind(key)
            .execute(&mut *tx).await.map_err(|_| INTERNAL)?;
    }
    tx.commit().await.map_err(|_| INTERNAL)?;
    Ok(StatusCode::NO_CONTENT)
}
