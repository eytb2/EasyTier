use std::time::Duration;

use rand::Rng;

const RETRY_MS: [u64; 7] = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 60_000];

#[derive(Default)]
pub(crate) struct Backoff {
    attempts: u32,
}

impl Backoff {
    pub(crate) fn attempts(&self) -> u32 {
        self.attempts
    }

    pub(crate) fn reset(&mut self) {
        self.attempts = 0;
    }

    pub(crate) fn next_delay(&mut self, limit: Duration) -> Duration {
        let cap = limit.as_millis().clamp(1_000, 60_000) as u64;
        let base = RETRY_MS[(self.attempts as usize).min(RETRY_MS.len() - 1)].min(cap);
        self.attempts = self.attempts.saturating_add(1);

        // Jitter even at the cap so clients stay spread out during long outages.
        let min = (base - base / 4).max(RETRY_MS[0]);
        let max = (base + base / 4).min(cap);
        Duration::from_millis(rand::thread_rng().gen_range(min..=max))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_grow_then_stay_capped_until_a_stable_session() {
        let limit = Duration::from_secs(60);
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
            let delay = backoff.next_delay(limit);
            assert!((min..=max).contains(&delay.as_millis()));
            assert_eq!(backoff.attempts(), i as u32 + 1);
        }
        backoff.reset();
        assert!((1000..=1250).contains(&backoff.next_delay(limit).as_millis()));
        assert_eq!(backoff.attempts(), 1);
        assert!((1500..=2500).contains(&backoff.next_delay(limit).as_millis()));
    }
}
