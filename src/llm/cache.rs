//! State shared by every triage: TTL cache, request spacing, hourly budget.

use anyhow::{Result, bail};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct TtlCache<V> {
    map: Mutex<HashMap<String, (Instant, V)>>,
    max: usize,
}

impl<V: Clone> TtlCache<V> {
    pub fn new(max: usize) -> Self {
        TtlCache { map: Mutex::new(HashMap::new()), max }
    }

    pub fn get(&self, key: &str) -> Option<V> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(key) {
            Some((deadline, v)) if *deadline > Instant::now() => Some(v.clone()),
            Some(_) => {
                map.remove(key);
                None
            }
            None => None,
        }
    }

    pub fn put(&self, key: String, v: V, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max {
            let now = Instant::now();
            map.retain(|_, (d, _)| *d > now);
            if map.len() >= self.max
                && let Some(oldest) = map.iter().min_by_key(|(_, (d, _))| *d).map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(key, (Instant::now() + ttl, v));
    }
}

/// Spaces requests at least `gap` apart; a caller that would wait longer than `max_wait` gets an error instead.
pub struct Limiter {
    gap: Duration,
    next: tokio::sync::Mutex<Instant>,
}

impl Limiter {
    pub fn per_minute(n: u32) -> Limiter {
        Limiter { gap: Duration::from_secs_f64(60.0 / f64::from(n.max(1))), next: tokio::sync::Mutex::new(Instant::now()) }
    }

    pub async fn wait(&self, max_wait: Duration) -> Result<()> {
        let slot = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            let slot = (*next).max(now);
            if slot - now > max_wait {
                bail!("rate limit reached for this service, try again later or without it");
            }
            *next = slot + self.gap;
            slot
        };
        tokio::time::sleep_until(slot.into()).await;
        Ok(())
    }
}

/// At most `max` triages per rolling hour; `max == 0` is unlimited.
pub struct Hourly {
    max: usize,
    stamps: Mutex<VecDeque<Instant>>,
}

impl Hourly {
    pub fn new(max: usize) -> Hourly {
        Hourly { max, stamps: Mutex::new(VecDeque::new()) }
    }

    /// Tests: as if the hour had passed.
    #[cfg(test)]
    pub fn reset_for_tests(&self) {
        self.stamps.lock().unwrap().clear();
    }

    pub fn take(&self) -> bool {
        if self.max == 0 {
            return true;
        }
        let mut s = self.stamps.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while s.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(3600)) {
            s.pop_front();
        }
        if s.len() >= self.max {
            return false;
        }
        s.push_back(now);
        true
    }

    /// Whether at least half of the hour's budget is still free: what triages done again later may use, so the new
    /// alerts are not left without one.
    pub fn half_free(&self) -> bool {
        if self.max == 0 {
            return true;
        }
        let s = self.stamps.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let used = s.iter().filter(|t| now.duration_since(**t) < Duration::from_secs(3600)).count();
        used * 2 < self.max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_expires_and_evicts() {
        let c = TtlCache::new(2);
        c.put("a".into(), 1, Duration::from_secs(60));
        c.put("b".into(), 2, Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!((c.get("a"), c.get("b")), (Some(1), None));
        c.put("c".into(), 3, Duration::from_secs(120));
        c.put("d".into(), 4, Duration::from_secs(180)); // full: the soonest to expire (a) goes
        assert_eq!((c.get("a"), c.get("c"), c.get("d")), (None, Some(3), Some(4)));
        c.put("z".into(), 9, Duration::ZERO);
        assert_eq!(c.get("z"), None);
    }

    #[test]
    fn hourly_budget() {
        let h = Hourly::new(2);
        assert!(h.take() && h.take() && !h.take());
        assert!(Hourly::new(0).take());
    }

    #[tokio::test]
    async fn limiter_refuses_long_waits() {
        let l = Limiter::per_minute(1);
        l.wait(Duration::from_secs(1)).await.unwrap(); // first slot is free
        assert!(l.wait(Duration::from_secs(1)).await.is_err()); // next one is 60 s away
    }
}
