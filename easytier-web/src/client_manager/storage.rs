use std::sync::{Arc, Weak};

use dashmap::DashMap;

use crate::db::{Db, UserIdInDb};

// use this to maintain Storage
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StorageToken {
    pub token: String,
    pub client_url: url::Url,
    pub machine_id: uuid::Uuid,
    pub user_id: UserIdInDb,
}

#[derive(Debug, Clone)]
struct ClientInfo {
    storage_token: StorageToken,
    report_time: i64,
    session_epoch: u64,
}

#[derive(Debug, Default)]
struct SessionFence {
    latest: u64,
    heartbeat: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug)]
pub struct StorageInner {
    user_clients_map: DashMap<UserIdInDb, DashMap<uuid::Uuid, ClientInfo>>,
    session_fences: DashMap<(UserIdInDb, uuid::Uuid), SessionFence>,
    pub db: Db,
}

impl StorageInner {
    pub(super) fn owns_session(&self, stoken: &StorageToken, session_epoch: u64) -> bool {
        self.user_clients_map
            .get(&stoken.user_id)
            .and_then(|info_map| {
                info_map.get(&stoken.machine_id).map(|info| {
                    info.storage_token.client_url == stoken.client_url
                        && info.session_epoch == session_epoch
                })
            })
            .unwrap_or(false)
    }

    pub(super) fn is_session_superseded(&self, stoken: &StorageToken, session_epoch: u64) -> bool {
        // This epoch is established after authentication and survives disconnects.
        // A newer session need not still be online for an older one to be retired.
        self.session_fences
            .get(&(stoken.user_id, stoken.machine_id))
            .is_some_and(|current| current.latest > session_epoch)
    }
}

#[derive(Debug, Clone)]
pub struct Storage(Arc<StorageInner>);
pub type WeakRefStorage = Weak<StorageInner>;

impl TryFrom<WeakRefStorage> for Storage {
    type Error = ();

    fn try_from(weak: Weak<StorageInner>) -> Result<Self, Self::Error> {
        weak.upgrade().map(Storage).ok_or(())
    }
}

impl Storage {
    pub fn new(db: Db) -> Self {
        Storage(Arc::new(StorageInner {
            user_clients_map: DashMap::new(),
            session_fences: DashMap::new(),
            db,
        }))
    }

    fn remove_client_info_map(
        map: &DashMap<uuid::Uuid, ClientInfo>,
        stoken: &StorageToken,
        session_epoch: u64,
    ) -> bool {
        map.remove_if(&stoken.machine_id, |_, v| {
            v.storage_token.client_url == stoken.client_url
                && v.storage_token.user_id == stoken.user_id
                && v.session_epoch == session_epoch
        })
        .is_some()
    }

    fn update_client_info_map(map: &DashMap<uuid::Uuid, ClientInfo>, client_info: &ClientInfo) {
        map.entry(client_info.storage_token.machine_id)
            .and_modify(|e| {
                let should_replace = if e.session_epoch != client_info.session_epoch {
                    e.session_epoch < client_info.session_epoch
                } else {
                    e.report_time < client_info.report_time
                };
                if should_replace {
                    assert_eq!(
                        e.storage_token.machine_id,
                        client_info.storage_token.machine_id
                    );
                    *e = client_info.clone();
                }
            })
            .or_insert(client_info.clone());
    }

    pub fn update_client(&self, stoken: StorageToken, report_time: i64) {
        self.update_session_client(stoken, report_time, 0);
    }

    // Serialize authenticated heartbeat effects per identity, never holding a
    // DashMap shard across an await. Different devices can proceed concurrently.
    pub(super) async fn heartbeat_guard(
        &self,
        token: &StorageToken,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self.0.session_fences
            .entry((token.user_id, token.machine_id))
            .or_default()
            .heartbeat.clone();
        lock.lock_owned().await
    }

    pub(super) fn update_session_client(
        &self,
        stoken: StorageToken,
        report_time: i64,
        session_epoch: u64,
    ) -> bool {
        // Retain the high-water mark even after the active route is removed.
        // Keep the fence locked through insertion so a late writer cannot
        // repopulate an empty map after a newer session disconnects.
        let mut fence = self.0.session_fences
            .entry((stoken.user_id, stoken.machine_id))
            .or_default();
        if session_epoch < fence.latest {
            return false;
        }
        if session_epoch != 0 && session_epoch == fence.latest
            && !self.owns_session(&stoken, session_epoch)
        {
            return false;
        }
        let inner = self.0.user_clients_map.entry(stoken.user_id).or_default();
        let client_info = ClientInfo {
            storage_token: stoken,
            report_time,
            session_epoch,
        };
        Self::update_client_info_map(&inner, &client_info);
        fence.latest = session_epoch;
        true
    }

    pub(super) fn is_session_superseded(&self, stoken: &StorageToken, session_epoch: u64) -> bool {
        self.0.is_session_superseded(stoken, session_epoch)
    }

    pub(super) fn owns_session(&self, stoken: &StorageToken, session_epoch: u64) -> bool {
        self.0.owns_session(stoken, session_epoch)
    }

    pub fn remove_client(&self, stoken: &StorageToken) {
        self.remove_session_client(stoken, 0);
    }

    pub(super) fn remove_session_client(&self, stoken: &StorageToken, session_epoch: u64) -> bool {
        let mut removed = false;
        self.0
            .user_clients_map
            .remove_if(&stoken.user_id, |_, set| {
                removed = Self::remove_client_info_map(set, stoken, session_epoch);
                set.is_empty()
            });
        removed
    }

    pub fn weak_ref(&self) -> WeakRefStorage {
        Arc::downgrade(&self.0)
    }

    pub fn get_client_url_by_machine_id(
        &self,
        user_id: UserIdInDb,
        machine_id: &uuid::Uuid,
    ) -> Option<url::Url> {
        self.0.user_clients_map.get(&user_id).and_then(|info_map| {
            info_map
                .get(machine_id)
                .map(|info| info.storage_token.client_url.clone())
        })
    }

    pub fn list_user_clients(&self, user_id: UserIdInDb) -> Vec<url::Url> {
        self.0
            .user_clients_map
            .get(&user_id)
            .map(|info_map| {
                info_map
                    .iter()
                    .map(|info| info.value().storage_token.client_url.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// List client sessions that belong to a single user only.
    pub fn list_user_client_tokens(&self, user_id: UserIdInDb) -> Vec<StorageToken> {
        self.0
            .user_clients_map
            .get(&user_id)
            .map(|info_map| {
                info_map
                    .iter()
                    .map(|info| info.value().storage_token.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn db(&self) -> &Db {
        &self.0.db
    }

    pub async fn auto_create_user(&self, username: &str) -> anyhow::Result<UserIdInDb> {
        let new_user = self.db().auto_create_user(username).await?;
        tracing::info!("Auto-created user '{}' with id {}", username, new_user.id);
        Ok(new_user.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_storage_token(
        user_id: UserIdInDb,
        machine_id: uuid::Uuid,
        client_url: &str,
    ) -> StorageToken {
        StorageToken {
            token: format!("token-{machine_id}"),
            client_url: client_url.parse().unwrap(),
            machine_id,
            user_id,
        }
    }

    #[tokio::test]
    async fn machine_id_is_scoped_within_each_user() {
        let storage = Storage::new(Db::memory_db().await);
        let machine_id = uuid::Uuid::new_v4();

        let user1_token = make_storage_token(1, machine_id, "tcp://127.0.0.1:1001");
        let user2_token = make_storage_token(2, machine_id, "tcp://127.0.0.1:1002");

        storage.update_client(user1_token.clone(), 10);
        storage.update_client(user2_token.clone(), 20);

        assert_eq!(
            storage.get_client_url_by_machine_id(1, &machine_id),
            Some(user1_token.client_url.clone())
        );
        assert_eq!(
            storage.get_client_url_by_machine_id(2, &machine_id),
            Some(user2_token.client_url.clone())
        );

        storage.remove_client(&user1_token);

        assert_eq!(storage.get_client_url_by_machine_id(1, &machine_id), None);
        assert_eq!(
            storage.get_client_url_by_machine_id(2, &machine_id),
            Some(user2_token.client_url.clone())
        );

        storage.remove_client(&user2_token);

        assert_eq!(storage.get_client_url_by_machine_id(2, &machine_id), None);
    }

    #[tokio::test]
    async fn list_user_client_tokens_is_scoped_to_user() {
        let storage = Storage::new(Db::memory_db().await);
        let user1_token = make_storage_token(1, uuid::Uuid::new_v4(), "tcp://127.0.0.1:1001");
        let user2_token = make_storage_token(2, uuid::Uuid::new_v4(), "tcp://127.0.0.1:1002");

        storage.update_client(user1_token.clone(), 10);
        storage.update_client(user2_token.clone(), 20);

        let user1_sessions = storage.list_user_client_tokens(1);
        assert_eq!(user1_sessions.len(), 1);
        assert_eq!(user1_sessions[0].token, user1_token.token);
        assert_eq!(user1_sessions[0].user_id, 1);

        let user2_sessions = storage.list_user_client_tokens(2);
        assert_eq!(user2_sessions.len(), 1);
        assert_eq!(user2_sessions[0].token, user2_token.token);
        assert_eq!(user2_sessions[0].user_id, 2);

        assert!(storage.list_user_client_tokens(999).is_empty());
    }

    #[tokio::test]
    async fn late_session_cannot_reclaim_a_disconnected_route() {
        let storage = Storage::new(Db::memory_db().await);
        let machine = uuid::Uuid::new_v4();
        let old = make_storage_token(1, machine, "tcp://127.0.0.1:1001");
        let new = make_storage_token(1, machine, "tcp://127.0.0.1:1002");
        assert!(storage.update_session_client(old.clone(), 1, 1));
        assert!(storage.update_session_client(new.clone(), 2, 2));
        assert!(storage.remove_session_client(&new, 2));
        assert!(!storage.update_session_client(old.clone(), 999, 1));
        assert!(!storage.update_session_client(new.clone(), 999, 2));
        storage.update_client(old.clone(), 999);
        assert!(storage.get_client_url_by_machine_id(1, &machine).is_none());
        let other = make_storage_token(2, machine, "tcp://127.0.0.1:1003");
        assert!(storage.update_session_client(other.clone(), 1, 1));
        assert!(storage.update_session_client(old.clone(), 1, 3));
        assert!(storage.owns_session(&old, 3));
        assert!(storage.owns_session(&other, 1));
    }

    #[tokio::test]
    async fn newer_session_epoch_owns_route_until_it_is_removed() {
        let storage = Storage::new(Db::memory_db().await);
        let machine_id = uuid::Uuid::new_v4();
        let old = make_storage_token(1, machine_id, "tcp://127.0.0.1:1001");
        let current = make_storage_token(1, machine_id, "tcp://127.0.0.1:1002");

        storage.update_session_client(old.clone(), 20, 1);
        storage.update_session_client(current.clone(), 20, 2);
        storage.update_session_client(old.clone(), 30, 1);

        assert_eq!(
            storage.get_client_url_by_machine_id(1, &machine_id),
            Some(current.client_url.clone())
        );

        assert!(!storage.remove_session_client(&old, 1));
        assert_eq!(
            storage.get_client_url_by_machine_id(1, &machine_id),
            Some(current.client_url.clone())
        );
        assert!(storage.remove_session_client(&current, 2));
        assert_eq!(storage.get_client_url_by_machine_id(1, &machine_id), None);
    }
}
