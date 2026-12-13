use crate::db::{Db, UserIdInDb};
use easytier::{
    mqtt_map::managed::{revision, signed_response, valid_recipient},
    proto::web::{HeartbeatResponse, MqttReport},
};
use sqlx::SqlitePool;
use uuid::Uuid;

pub async fn init(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS mqtt_signer (
        id INTEGER PRIMARY KEY CHECK(id = 1), seed BLOB NOT NULL)",
    )
    .execute(pool)
    .await?;
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    sqlx::query("INSERT OR IGNORE INTO mqtt_signer VALUES (1, ?)")
        .bind(seed.as_slice())
        .execute(pool)
        .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS mqtt_profiles (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        machine TEXT NOT NULL, public_key TEXT NOT NULL,
        enabled BOOLEAN NOT NULL, description TEXT NOT NULL, envelope TEXT NOT NULL,
        PRIMARY KEY (user_id, machine, public_key))",
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub fn valid(report: &MqttReport) -> bool {
    report.public_key.len() == 44
        && valid_recipient(&report.public_key)
        && report.revision.len() <= 44
        && Uuid::parse_str(&report.challenge).is_ok()
}

pub async fn deliver(
    db: &Db,
    user: UserIdInDb,
    machine: Uuid,
    report: &MqttReport,
) -> Option<HeartbeatResponse> {
    let pool = db.inner();
    let envelope: Option<String> = sqlx::query_scalar(
        "SELECT envelope FROM mqtt_profiles WHERE user_id=? AND machine=? AND public_key=? AND enabled=1"
    ).bind(user).bind(machine.to_string()).bind(&report.public_key)
        .fetch_optional(&pool).await.ok()?;
    let change = match envelope {
        Some(blob) if revision(&blob) != report.revision => Some(blob),
        None if !report.revision.is_empty() => Some(String::new()),
        _ if report.pinned => return None,
        _ => None,
    };
    let seed: Vec<u8> = sqlx::query_scalar("SELECT seed FROM mqtt_signer WHERE id=1")
        .fetch_one(&pool)
        .await
        .ok()?;
    signed_response(&seed, report, change)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_approved_identity_receives_updates() {
        let db = Db::memory_db().await;
        let id = db.auto_create_user("mqtt-test").await.unwrap().id;
        let mid = Uuid::new_v4();
        sqlx::query("INSERT INTO mqtt_profiles VALUES (?, ?, 'key', 1, '{}', 'blob')")
            .bind(id)
            .bind(mid.to_string())
            .execute(&db.inner())
            .await
            .unwrap();
        let mut r = MqttReport {
            public_key: "key".into(),
            pinned: true,
            ..Default::default()
        };
        assert!(deliver(&db, id + 1, mid, &r).await.is_none());
        assert!(deliver(&db, id, Uuid::new_v4(), &r).await.is_none());
        assert_eq!(
            deliver(&db, id, mid, &r)
                .await
                .unwrap()
                .mqtt_envelope
                .as_deref(),
            Some("blob")
        );
        r.revision = revision("blob");
        assert!(deliver(&db, id, mid, &r).await.is_none());
        r.public_key = "unknown".into();
        assert_eq!(
            deliver(&db, id, mid, &r)
                .await
                .unwrap()
                .mqtt_envelope
                .as_deref(),
            Some("")
        );
    }
}
