use std::time::Duration;

use rand::Rng;

use crate::tunnel::{Tunnel, TunnelConnector, TunnelError};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const RETRY_MS: [u64; 7] = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 60_000];

#[derive(Default)]
pub(super) struct Backoff {
    attempts: u32,
}

impl Backoff {
    pub(super) fn attempts(&self) -> u32 {
        self.attempts
    }

    pub(super) fn next_delay(&mut self, stable: bool) -> Duration {
        if stable {
            self.attempts = 0;
        }
        let base = RETRY_MS[(self.attempts as usize).min(RETRY_MS.len() - 1)];
        self.attempts = self.attempts.saturating_add(1);

        // Jitter even at the cap so clients stay spread out during long outages.
        let min = (base - base / 4).max(RETRY_MS[0]);
        let max = (base + base / 4).min(RETRY_MS[RETRY_MS.len() - 1]);
        Duration::from_millis(rand::thread_rng().gen_range(min..=max))
    }
}

// Avoid logging connector URLs or error strings that can contain access tokens.
pub(super) async fn connect(
    connector: &mut dyn TunnelConnector,
) -> Result<Box<dyn Tunnel>, &'static str> {
    match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect()).await {
        Ok(Ok(conn)) => Ok(conn),
        Err(_) | Ok(Err(TunnelError::Timeout(_))) => Err("connect timed out"),
        Ok(Err(TunnelError::NoDnsRecordFound(_))) => Err("DNS lookup failed"),
        Ok(Err(TunnelError::IOError(e))) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            Err("connection refused")
        }
        Ok(Err(_)) => Err("connect failed"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::{sync::mpsc, time::Instant};

    use super::*;
    use crate::{instance_manager::NetworkInstanceManager, web_client::WebClient};

    #[test]
    fn delays_grow_then_stay_capped_until_a_stable_session() {
        let mut backoff = Backoff::default();
        for (i, (min, max)) in [
            (1000, 1250),
            (1500, 2500),
            (3000, 5000),
            (6000, 10000),
            (12000, 20000),
            (22500, 37500),
            (45000, 60000),
            (45000, 60000),
        ]
        .into_iter()
        .enumerate()
        {
            let delay = backoff.next_delay(false);
            assert!((min..=max).contains(&delay.as_millis()));
            assert_eq!(backoff.attempts(), i as u32 + 1);
        }
        assert!((1000..=1250).contains(&backoff.next_delay(true).as_millis()));
        assert_eq!(backoff.attempts(), 1);
        assert!((1500..=2500).contains(&backoff.next_delay(false).as_millis()));
    }

    struct FailingConnector {
        calls: mpsc::UnboundedSender<Instant>,
        hang: bool,
    }

    #[async_trait::async_trait]
    impl TunnelConnector for FailingConnector {
        async fn connect(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
            self.calls.send(Instant::now()).unwrap();
            if self.hang {
                std::future::pending().await
            } else {
                Err(TunnelError::Shutdown)
            }
        }

        fn remote_url(&self) -> url::Url {
            "ring://retry-test".parse().unwrap()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hung_connect_is_bounded() {
        let (calls, _rx) = mpsc::unbounded_channel();
        let mut connector = FailingConnector { calls, hang: true };
        let start = Instant::now();
        assert_eq!(
            connect(&mut connector).await.unwrap_err(),
            "connect timed out"
        );
        assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn client_retries_serially_and_drop_cancels_sleep() {
        let (calls, mut rx) = mpsc::unbounded_channel();
        let client = WebClient::new(
            FailingConnector { calls, hang: false },
            "fixture",
            uuid::Uuid::new_v4(),
            "retry-test",
            true,
            Arc::new(NetworkInstanceManager::new()),
            None,
        );
        let start = Instant::now();
        let mut last = rx.recv().await.unwrap();
        assert_eq!(last, start);
        for (min, max) in [(1000u128, 1250u128), (1500, 2500), (3000, 5000), (6000, 10000)] {
            let now = rx.recv().await.unwrap();
            // Tokio may round a timer up by one millisecond.
            assert!((min..=max + 1).contains(&(now - last).as_millis()));
            last = now;
        }
        assert!(!client.is_connected());
        drop(client);
        assert!(rx.recv().await.is_none());
    }
}
