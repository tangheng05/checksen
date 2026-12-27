//! What VirusTotal and MalwareBazaar said about a file, so the same file isn't looked up again.
//! Kept in memory only. ClamAV isn't remembered: it costs nothing and learns new viruses daily.

use std::time::{Duration, Instant};

use checksen::analyzers::file::VirusTotal;
use moka::Expiry;
use moka::sync::Cache;

const VIRUS_KEPT: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// A new virus looks clean until the lists learn about it.
const OTHER_KEPT: Duration = Duration::from_secs(60 * 60);
/// More than the daily limits of both lists allow in a week, so no flood pushes a virus out.
const MAX_FILES: u64 = 50_000;

/// What one list says about a file.
pub trait Answer: Copy + Send + Sync + 'static {
    fn is_virus(&self) -> bool;
}

impl Answer for VirusTotal {
    fn is_virus(&self) -> bool {
        self.confirmed()
    }
}

/// Whether MalwareBazaar knows the file.
impl Answer for bool {
    fn is_virus(&self) -> bool {
        *self
    }
}

struct ByAnswer;

impl<A: Answer> Expiry<u64, A> for ByAnswer {
    fn expire_after_create(&self, _: &u64, answer: &A, _: Instant) -> Option<Duration> {
        Some(match answer.is_virus() {
            true => VIRUS_KEPT,
            false => OTHER_KEPT,
        })
    }

    // Otherwise a new answer would keep the old one's time.
    fn expire_after_update(
        &self,
        key: &u64,
        answer: &A,
        now: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.expire_after_create(key, answer, now)
    }
}

pub struct Remembered<A: Answer>(Cache<u64, A>);

impl<A: Answer> Default for Remembered<A> {
    fn default() -> Self {
        let files = Cache::builder().max_capacity(MAX_FILES);
        Self(files.expire_after(ByAnswer).build())
    }
}

impl<A: Answer> Remembered<A> {
    /// Someone who didn't ask for a check hears only of viruses.
    pub fn get(&self, file: u64, asked: bool) -> Option<A> {
        self.0
            .get(&file)
            .filter(|answer| asked || answer.is_virus())
    }

    pub fn keep(&self, file: u64, answer: A) {
        self.0.insert(file, answer);
    }
}

#[derive(Default)]
pub struct Lists {
    pub virustotal: Remembered<VirusTotal>,
    pub malwarebazaar: Remembered<bool>,
}

impl Lists {
    pub fn know_virus(&self, file: u64) -> bool {
        self.virustotal.get(file, false).is_some() || self.malwarebazaar.get(file, false).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(malicious: u16) -> VirusTotal {
        VirusTotal::Seen {
            malicious,
            engines: 70,
        }
    }

    #[test]
    fn only_a_confirmed_virus_is_kept_for_days() {
        let now = Instant::now();
        let kept = |answer: VirusTotal| ByAnswer.expire_after_create(&1, &answer, now);
        assert_eq!(kept(seen(3)), Some(VIRUS_KEPT));
        for other in [seen(2), seen(0), VirusTotal::Unknown] {
            assert_eq!(kept(other), Some(OTHER_KEPT));
        }
        assert_eq!(
            ByAnswer.expire_after_create(&1, &true, now),
            Some(VIRUS_KEPT)
        );
        assert_eq!(
            ByAnswer.expire_after_create(&1, &false, now),
            Some(OTHER_KEPT)
        );
        let old = Some(Duration::from_secs(5));
        let updated = |answer| ByAnswer.expire_after_update(&1, &answer, now, old);
        assert_eq!(updated(true), Some(VIRUS_KEPT));
        assert_eq!(updated(false), Some(OTHER_KEPT));
    }

    #[test]
    fn people_who_did_not_ask_hear_only_of_viruses() {
        let lists = Lists::default();
        for answer in [seen(2), seen(0), VirusTotal::Unknown] {
            lists.virustotal.keep(1, answer);
            assert_eq!(lists.virustotal.get(1, true), Some(answer));
            assert_eq!(lists.virustotal.get(1, false), None);
            assert!(!lists.know_virus(1));
        }
        lists.virustotal.keep(1, seen(40));
        assert_eq!(lists.virustotal.get(1, false), Some(seen(40)));
        assert!(lists.know_virus(1) && !lists.know_virus(2));
        lists.malwarebazaar.keep(2, false);
        assert!(!lists.know_virus(2));
        lists.malwarebazaar.keep(2, true);
        assert!(lists.know_virus(2));
    }
}
