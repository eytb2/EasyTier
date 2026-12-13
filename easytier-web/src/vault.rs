//! Protect Web-only credentials separately from the SQLite database.
use rand::{RngCore, rngs::OsRng};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use std::{fs, io::Write};

pub struct Vault(LessSafeKey);

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault([redacted])")
    }
}

impl Vault {
    pub async fn load(pool: &sqlx::SqlitePool) -> anyhow::Result<Self> {
        let (_, _, file): (i64, String, String) = sqlx::query_as("PRAGMA database_list")
            .fetch_one(pool)
            .await?;
        let mut bytes = [0u8; 32];
        if file.is_empty() {
            OsRng.fill_bytes(&mut bytes);
        } else {
            let path = format!("{file}.web-key");
            match fs::symlink_metadata(&path) {
                Ok(m) => {
                    anyhow::ensure!(m.is_file() && m.len() == 32);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        anyhow::ensure!(m.permissions().mode() & 0o077 == 0);
                    }
                    bytes = fs::read(&path)?
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid key length"))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let saved: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM web_totp) OR EXISTS(SELECT 1 FROM mqtt_defaults)").fetch_one(pool).await?;
                    anyhow::ensure!(saved == 0, "restore existing Web key");
                    OsRng.fill_bytes(&mut bytes);
                    let mut opts = fs::OpenOptions::new();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut f = opts.write(true).create_new(true).open(&path)?;
                    f.write_all(&bytes)?;
                    f.sync_all()?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| anyhow::anyhow!("Web key error"))?,
        )))
    }

    pub fn seal(&self, purpose: &str, user: i32, plain: &[u8]) -> Option<Vec<u8>> {
        let mut iv = [0u8; 12];
        OsRng.fill_bytes(&mut iv);
        let mut body = plain.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(format!("EasyTier-Web-v1/{purpose}/{user}").as_bytes()),
                &mut body,
            )
            .ok()?;
        Some([iv.as_slice(), body.as_slice()].concat())
    }

    pub fn open(&self, purpose: &str, user: i32, mut sealed: Vec<u8>) -> Option<Vec<u8>> {
        if sealed.len() < 28 {
            return None;
        }
        let (iv, body) = sealed.split_at_mut(12);
        Some(
            self.0
                .open_in_place(
                    Nonce::try_assume_unique_for_key(iv).ok()?,
                    Aad::from(format!("EasyTier-Web-v1/{purpose}/{user}").as_bytes()),
                    body,
                )
                .ok()?
                .to_vec(),
        )
    }
}
