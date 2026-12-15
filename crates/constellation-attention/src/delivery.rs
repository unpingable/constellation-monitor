//! Retry and escalation policy shared by route attempts and the daily digest.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::registry::{RESEND_INTERVAL_SECONDS, RETRY_CAP_SECONDS};

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Retry {
    /// First attempt of this transition on this route, independent of retries.
    pub since: Option<i64>,
    /// New event identities after the original, starting at the cap for v8.
    pub retries: u32,
}

impl Retry {
    const CAPPED_STEP: u32 = 5;

    /// v8 persisted only the latest attempt. Use its timestamp as the
    /// earliest known failure and assume the backoff has already reached its cap.
    pub(crate) fn legacy() -> Self {
        Self {
            since: None,
            retries: Self::CAPPED_STEP,
        }
    }

    pub(crate) fn advance(&mut self, previous_at: i64, new_event: bool) {
        self.since.get_or_insert(previous_at);
        if new_event {
            self.retries = self.retries.saturating_add(1);
        }
    }

    /// Stable jitter per attempt, so a new pass or restart cannot redraw the deadline.
    pub(crate) fn delay(&self, event: &str, route: &str) -> i64 {
        let nominal = RESEND_INTERVAL_SECONDS << self.retries.min(Self::CAPPED_STEP);
        let (min, max) = if nominal >= RETRY_CAP_SECONDS {
            (RETRY_CAP_SECONDS * 9 / 10, RETRY_CAP_SECONDS)
        } else {
            (nominal, nominal + nominal / 4)
        };
        let hash = Sha256::digest(format!("{event}:{route}"));
        let seed = u16::from_be_bytes([hash[0], hash[1]]);
        min + i64::from(seed) % (max - min + 1)
    }
}

pub(crate) fn unresolved(outcome: &str, network: bool) -> bool {
    // A refusal is expected, not unresolved, while network delivery is disabled.
    outcome != "accepted" && (outcome != "refused" || network)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_is_stable_jittered_and_bounded() {
        let mut retry = Retry::default();
        for (min, max) in [
            (120, 150),
            (240, 300),
            (480, 600),
            (960, 1200),
            (1920, 2400),
            (3240, 3600),
        ] {
            let delay = retry.delay("event", "page");
            assert!((min..=max).contains(&delay));
            assert_eq!(delay, retry.delay("event", "page"));
            assert!((0..10).any(|i| retry.delay("event", &i.to_string()) != delay));
            retry.advance(123, true);
        }
        retry.retries = u32::MAX;
        retry.advance(456, true);
        assert_eq!(retry.since, Some(123));
        assert!((3240..=3600).contains(&retry.delay("event", "page")));
    }
}
