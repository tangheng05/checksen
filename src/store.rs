use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, ensure};
use checksen::alerts::{self, Problem};
use checksen::analyzers::indicators::{Indicator, IndicatorKind};
use checksen::analyzers::llm::ScamCategory;
use checksen::analyzers::text::RULES_VERSION;
use checksen::verdict::{Lang, Level, Totals};
use chrono::NaiveDate;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;

use crate::guard::Summary;

pub mod family;

type HmacSha256 = Hmac<Sha256>;

pub const REPORT_THRESHOLD: i64 = 3;
const REPORTS_PER_DAY: i64 = 10;
const FEEDBACK_PER_DAY: i64 = 20;
const MAX_ACCOUNT_BYTES: usize = 32;
const TAG_BYTES: usize = 8;
/// Someone may be waiting for an answer to a button.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TIME_LIMIT: Duration = Duration::from_secs(2);
const SKIP_LOOKUPS: Duration = Duration::from_secs(10);
/// Less than the bot waits before it stops, so that includes another try.
const LONGEST_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Review {
    #[default]
    Unreviewed,
    Confirmed,
    Cleared,
}

/// What `/forget` deleted.
pub struct Forgotten {
    pub reports: u64,
    pub links: Vec<family::Link>,
}

impl Review {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unreviewed => "unreviewed",
            Self::Confirmed => "confirmed",
            Self::Cleared => "cleared",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "confirmed" => Self::Confirmed,
            "cleared" => Self::Cleared,
            _ => Self::Unreviewed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reports {
    pub reporters: i64,
    pub review: Review,
}

/// The two things reviewers go through: reported contacts, then shared messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Queue {
    Contacts,
    Shared,
}

/// What a reviewer tapped. On a shared message, `Scam` and `NotScam` label it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Scam,
    NotScam,
    Delete,
    Skip,
}

const QUEUES: [(Queue, char); 2] = [(Queue::Contacts, 'c'), (Queue::Shared, 'm')];
const DECISIONS: [(Decision, char); 4] = [
    (Decision::Scam, 's'),
    (Decision::NotScam, 'n'),
    (Decision::Delete, 'd'),
    (Decision::Skip, 'k'),
];

fn code<T: PartialEq>(table: &[(T, char)], value: &T) -> char {
    table
        .iter()
        .find(|(entry, _)| entry == value)
        .map_or('?', |(_, code)| *code)
}

fn decode<T: Copy>(table: &[(T, char)], code: &str) -> Option<T> {
    let mut chars = code.chars();
    let (Some(first), None) = (chars.next(), chars.next()) else {
        return None;
    };
    table
        .iter()
        .find(|(_, entry)| *entry == first)
        .map(|(value, _)| *value)
}

/// What a check is counted under in the daily numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Counted {
    /// Cambodia's date.
    pub day: NaiveDate,
    pub subject: &'static str,
    pub level: &'static str,
    pub category: &'static str,
}

/// A labelled shared text, ready to become an eval row.
#[derive(sqlx::FromRow)]
pub struct Labelled {
    pub id: i64,
    pub text: String,
    pub label: String,
    pub day: String,
}

#[derive(sqlx::FromRow)]
pub struct SharedMessage {
    pub id: i64,
    pub text: Option<String>,
    pub photo_file_id: Option<String>,
    pub level: String,
    pub signals: Vec<String>,
}

pub struct ToReview {
    pub id: i64,
    pub indicator: Indicator,
    pub reporters: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReportOutcome {
    Recorded,
    AlreadyReported,
    DailyLimit,
}

pub struct Store {
    pool: PgPool,
    secret: Vec<u8>,
    failed_lookups: AtomicU64,
    /// When a call last took too long.
    hung: Mutex<Option<Instant>>,
}

impl Store {
    pub async fn connect(url: &str, secret: &str) -> anyhow::Result<Self> {
        ensure!(
            secret.len() >= 32,
            "HASH_SECRET must be at least 32 characters"
        );
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(CONNECT_TIMEOUT)
            .connect(url)
            .await?;
        // An older version still starts after a newer one added a table.
        sqlx::migrate!().set_ignore_missing(true).run(&pool).await?;
        Ok(Self::with_pool(pool, secret))
    }

    fn with_pool(pool: PgPool, secret: &str) -> Self {
        Self {
            pool,
            secret: secret.as_bytes().to_vec(),
            failed_lookups: AtomicU64::default(),
            hung: Mutex::default(),
        }
    }

    pub fn lookup_failed(&self) {
        self.failed_lookups.fetch_add(1, Ordering::Relaxed);
    }

    /// How often reports couldn't be read since the start.
    pub fn failed_lookups(&self) -> u64 {
        self.failed_lookups.load(Ordering::Relaxed)
    }

    /// Every call goes through here: someone's next message waits for it.
    async fn timed<T>(&self, call: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
        self.timed_as(Problem::Database, call).await
    }

    async fn timed_as<T>(
        &self,
        kind: Problem,
        call: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        let done = tokio::time::timeout(TIME_LIMIT, call).await;
        if done.is_err() {
            *self.hung.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
        }
        alerts::tried(kind, matches!(done, Ok(Ok(_))));
        done.context("took too long")?
    }

    /// Asks the smallest question, so a database that is down is noticed when nobody writes. Its
    /// own kind, since it can go well while everything else fails.
    pub async fn ask(&self) -> anyhow::Result<()> {
        self.timed_as(Problem::DatabaseDown, async {
            sqlx::query("SELECT 1").execute(&self.pool).await?;
            Ok(())
        })
        .await
    }

    /// Fails at once soon after a call took too long, so one message doesn't wait twice.
    async fn looked_up<T>(
        &self,
        call: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        ensure!(!self.hung_lately(), "took too long just now");
        self.timed(call).await
    }

    pub fn hung_lately(&self) -> bool {
        let hung = *self.hung.lock().unwrap_or_else(PoisonError::into_inner);
        hung.is_some_and(|hung| hung.elapsed() <= SKIP_LOOKUPS)
    }

    fn mac(&self, purpose: &[u8], parts: &[&[u8]]) -> HmacSha256 {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(purpose);
        for part in parts {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac
    }

    pub fn reporter_hash(&self, user_id: u64) -> Vec<u8> {
        self.mac(b"reporter", &[&user_id.to_be_bytes()])
            .finalize()
            .into_bytes()
            .to_vec()
    }

    pub fn callback_data(&self, intended: bool, account: &str) -> Option<String> {
        if account.len() > MAX_ACCOUNT_BYTES {
            return None;
        }
        let answer = if intended { "y" } else { "n" };
        let tag = self
            .mac(b"callback", &[answer.as_bytes(), account.as_bytes()])
            .finalize()
            .into_bytes();
        Some(format!(
            "{answer}:{account}:{}",
            hex::encode(&tag[..TAG_BYTES])
        ))
    }

    pub fn verify_callback(&self, data: &str) -> Option<(bool, String)> {
        let (answer, rest) = data.split_once(':')?;
        let (account, tag) = rest.rsplit_once(':')?;
        let intended = match answer {
            "y" => true,
            "n" => false,
            _ => return None,
        };
        let tag = hex::decode(tag).ok().filter(|tag| tag.len() == TAG_BYTES)?;
        self.mac(b"callback", &[answer.as_bytes(), account.as_bytes()])
            .verify_truncated_left(&tag)
            .ok()?;
        Some((intended, account.to_owned()))
    }

    fn signed(&self, purpose: &[u8], payload: &str) -> String {
        let tag = self
            .mac(purpose, &[payload.as_bytes()])
            .finalize()
            .into_bytes();
        format!("{payload}:{}", hex::encode(&tag[..TAG_BYTES]))
    }

    fn verified<'a>(&self, purpose: &[u8], data: &'a str) -> Option<&'a str> {
        let (payload, tag) = data.rsplit_once(':')?;
        let tag = hex::decode(tag).ok().filter(|tag| tag.len() == TAG_BYTES)?;
        self.mac(purpose, &[payload.as_bytes()])
            .verify_truncated_left(&tag)
            .ok()?;
        Some(payload)
    }

    /// The "report as a scam" button only carries an id; the indicators wait in memory.
    pub fn report_callback(&self, id: u64) -> String {
        self.signed(b"report", &format!("r:{id:016x}"))
    }

    pub fn verify_report_callback(&self, data: &str) -> Option<u64> {
        let id = self.verified(b"report", data)?.strip_prefix("r:")?;
        u64::from_str_radix(id, 16).ok()
    }

    /// `skipped` is how far into the queue the reviewer is, so Skip can move past an item.
    pub fn review_callback(
        &self,
        queue: Queue,
        decision: Decision,
        id: i64,
        skipped: i64,
    ) -> String {
        self.signed(
            b"review",
            &format!(
                "v:{}{}:{id:x}:{skipped:x}",
                code(&QUEUES, &queue),
                code(&DECISIONS, &decision)
            ),
        )
    }

    pub fn verify_review_callback(&self, data: &str) -> Option<(Queue, Decision, i64, i64)> {
        let payload = self.verified(b"review", data)?.strip_prefix("v:")?;
        let mut parts = payload.split(':');
        let codes = parts.next()?;
        let queue = decode(&QUEUES, codes.get(..1)?)?;
        let decision = decode(&DECISIONS, codes.get(1..)?)?;
        let id = i64::from_str_radix(parts.next()?, 16).ok()?;
        let skipped = i64::from_str_radix(parts.next()?, 16).ok()?;
        parts
            .next()
            .is_none()
            .then_some((queue, decision, id, skipped))
    }

    /// The weekly post's button carries the week it is for.
    pub fn post_callback(&self, week: NaiveDate) -> String {
        self.signed(b"post", &format!("p:{week}"))
    }

    pub fn verify_post_callback(&self, data: &str) -> Option<NaiveDate> {
        let week = self.verified(b"post", data)?.strip_prefix("p:")?;
        week.parse().ok()
    }

    /// 👍/👎 carry the id of the verdict summary waiting in memory.
    pub fn feedback_callback(&self, helpful: bool, id: u64) -> String {
        let answer = if helpful { "u" } else { "d" };
        self.signed(b"feedback", &format!("f:{answer}:{id:016x}"))
    }

    pub fn verify_feedback_callback(&self, data: &str) -> Option<(bool, u64)> {
        let (answer, id) = self
            .verified(b"feedback", data)?
            .strip_prefix("f:")?
            .split_once(':')?;
        let helpful = match answer {
            "u" => true,
            "d" => false,
            _ => return None,
        };
        Some((helpful, u64::from_str_radix(id, 16).ok()?))
    }

    /// The buttons under "share this message?" carry the feedback row they belong to.
    pub fn share_callback(&self, share: bool, feedback: i64) -> String {
        let answer = if share { "y" } else { "n" };
        self.signed(b"share", &format!("s:{answer}:{feedback:x}"))
    }

    pub fn verify_share_callback(&self, data: &str) -> Option<(bool, i64)> {
        let (answer, id) = self
            .verified(b"share", data)?
            .strip_prefix("s:")?
            .split_once(':')?;
        let share = match answer {
            "y" => true,
            "n" => false,
            _ => return None,
        };
        Some((share, i64::from_str_radix(id, 16).ok()?))
    }

    #[cfg(test)]
    pub async fn reporters(&self, indicator: &Indicator) -> anyhow::Result<Reports> {
        Ok(self
            .reporters_of(std::slice::from_ref(indicator))
            .await?
            .first()
            .copied()
            .unwrap_or_default())
    }

    /// How many people reported each indicator, and what a reviewer decided, in one query.
    pub async fn reporters_of(&self, indicators: &[Indicator]) -> anyhow::Result<Vec<Reports>> {
        self.looked_up(async {
            let kinds: Vec<&str> = indicators.iter().map(|found| found.kind.as_str()).collect();
            let values: Vec<&str> = indicators
                .iter()
                .map(|found| found.value.as_str())
                .collect();
            let rows: Vec<(i32, String, i64)> = sqlx::query_as(
                "SELECT wanted.n::int4, i.review,
                    count(DISTINCT r.reporter_hash) FILTER (WHERE r.status <> 'disputed')
             FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS wanted (kind, value, n)
             JOIN indicators i ON i.kind = wanted.kind AND i.value = wanted.value
             LEFT JOIN reports r ON r.indicator_id = i.id
             GROUP BY wanted.n, i.review",
            )
            .bind(&kinds)
            .bind(&values)
            .fetch_all(&self.pool)
            .await?;
            let mut reports = vec![Reports::default(); indicators.len()];
            for (position, review, reporters) in rows {
                if let Some(slot) = usize::try_from(position - 1)
                    .ok()
                    .and_then(|index| reports.get_mut(index))
                {
                    *slot = Reports {
                        reporters,
                        review: Review::parse(&review),
                    };
                }
            }
            Ok(reports)
        })
        .await
    }

    /// The unreviewed contact `skipped` places down the queue, most reported first.
    pub async fn next_to_review(&self, skipped: i64) -> anyhow::Result<Option<ToReview>> {
        self.timed(async {
            let row: Option<(i64, String, String, i64)> = sqlx::query_as(
                "SELECT i.id, i.kind, i.value, count(DISTINCT r.reporter_hash) AS reporters
             FROM indicators i
             JOIN reports r ON r.indicator_id = i.id AND r.status <> 'disputed'
             WHERE i.review = 'unreviewed'
             GROUP BY i.id
             ORDER BY reporters DESC, i.id
             OFFSET $1 LIMIT 1",
            )
            .bind(skipped)
            .fetch_optional(&self.pool)
            .await?;
            Ok(row.and_then(|(id, kind, value, reporters)| {
                Some(ToReview {
                    id,
                    indicator: Indicator {
                        kind: IndicatorKind::parse(&kind)?,
                        value,
                    },
                    reporters,
                })
            }))
        })
        .await
    }

    /// Records a reviewer's decision and returns what was decided on.
    pub async fn set_review(&self, id: i64, review: Review) -> anyhow::Result<Option<Indicator>> {
        self.timed(async {
            let row: Option<(String, String)> = sqlx::query_as(
                "UPDATE indicators SET review = $2, reviewed_at = now() WHERE id = $1
             RETURNING kind, value",
            )
            .bind(id)
            .bind(review.as_str())
            .fetch_optional(&self.pool)
            .await?;
            Ok(row.and_then(|(kind, value)| {
                Some(Indicator {
                    kind: IndicatorKind::parse(&kind)?,
                    value,
                })
            }))
        })
        .await
    }

    /// Reports each indicator; the outcome is the first that isn't a repeat.
    pub async fn report_all(
        &self,
        indicators: &[Indicator],
        user_id: u64,
    ) -> anyhow::Result<ReportOutcome> {
        self.timed(async {
            let mut outcome = ReportOutcome::AlreadyReported;
            for indicator in indicators {
                match self.report(indicator, user_id).await? {
                    ReportOutcome::DailyLimit => return Ok(ReportOutcome::DailyLimit),
                    ReportOutcome::Recorded => outcome = ReportOutcome::Recorded,
                    ReportOutcome::AlreadyReported => {}
                }
            }
            Ok(outcome)
        })
        .await
    }

    async fn report(&self, indicator: &Indicator, user_id: u64) -> anyhow::Result<ReportOutcome> {
        let reporter = self.reporter_hash(user_id);
        let mut tx = self.pool.begin().await?;
        let today: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM reports WHERE reporter_hash = $1 AND created_at > now() - interval '1 day'",
        )
        .bind(&reporter)
        .fetch_one(&mut *tx)
        .await?;
        if today >= REPORTS_PER_DAY {
            return Ok(ReportOutcome::DailyLimit);
        }
        let indicator: i64 = sqlx::query_scalar(
            "INSERT INTO indicators (kind, value) VALUES ($1, $2)
             ON CONFLICT (kind, value) DO UPDATE SET last_seen = now() RETURNING id",
        )
        .bind(indicator.kind.as_str())
        .bind(&indicator.value)
        .fetch_one(&mut *tx)
        .await?;
        let inserted = sqlx::query(
            "INSERT INTO reports (indicator_id, reporter_hash) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(indicator)
        .bind(&reporter)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(if inserted == 0 {
            ReportOutcome::AlreadyReported
        } else {
            ReportOutcome::Recorded
        })
    }

    /// Records a 👍/👎 and returns its id, or None once the person rated too much today.
    pub async fn record_feedback(
        &self,
        user_id: u64,
        helpful: bool,
        summary: &Summary,
    ) -> anyhow::Result<Option<i64>> {
        self.timed(async {
        let reporter = self.reporter_hash(user_id);
        let today: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM feedback WHERE reporter_hash = $1 AND created_at > now() - interval '1 day'",
        )
        .bind(&reporter)
        .fetch_one(&self.pool)
        .await?;
        if today >= FEEDBACK_PER_DAY {
            return Ok(None);
        }
        let id = sqlx::query_scalar(
            "INSERT INTO feedback (reporter_hash, helpful, rules_version, level, subject, signals)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(&reporter)
        .bind(helpful)
        .bind(i32::try_from(RULES_VERSION)?)
        .bind(summary.level)
        .bind(summary.subject)
        .bind(&summary.signals)
        .fetch_one(&self.pool)
        .await?;
        Ok(Some(id))
    })
        .await
    }

    /// How many 👍 someone gave replies that weren't High risk, up to this one.
    pub async fn thumbs_up_so_far(&self, user_id: u64, feedback: i64) -> anyhow::Result<i64> {
        self.timed(async {
            let given = sqlx::query_scalar(
                "SELECT count(*) FROM feedback
                 WHERE reporter_hash = $1 AND id <= $2 AND helpful AND level <> $3",
            )
            .bind(self.reporter_hash(user_id))
            .bind(feedback)
            .bind(Level::HighRisk.name())
            .fetch_one(&self.pool)
            .await?;
            Ok(given)
        })
        .await
    }

    /// Keeps a message its sender chose to share, against their own 👎. Repeats change
    /// nothing. Returns whether it is kept: after /forget there is no 👎 left.
    pub async fn share(
        &self,
        feedback: i64,
        user_id: u64,
        text: Option<&str>,
        photo_file_id: Option<&str>,
    ) -> anyhow::Result<bool> {
        self.timed(async {
            let kept = sqlx::query(
                "INSERT INTO shared (feedback_id, text, photo_file_id)
             SELECT id, $3, $4 FROM feedback WHERE id = $1 AND reporter_hash = $2
             ON CONFLICT (feedback_id) DO UPDATE SET feedback_id = excluded.feedback_id",
            )
            .bind(feedback)
            .bind(self.reporter_hash(user_id))
            .bind(text)
            .bind(photo_file_id)
            .execute(&self.pool)
            .await?;
            Ok(kept.rows_affected() > 0)
        })
        .await
    }

    /// The unlabelled shared message `skipped` places down the queue, oldest first.
    pub async fn next_shared(&self, skipped: i64) -> anyhow::Result<Option<SharedMessage>> {
        self.timed(async {
            Ok(sqlx::query_as(
                "SELECT s.id, s.text, s.photo_file_id, f.level, f.signals
             FROM shared s JOIN feedback f ON f.id = s.feedback_id
             WHERE s.label IS NULL
             ORDER BY s.id
             OFFSET $1 LIMIT 1",
            )
            .bind(skipped)
            .fetch_optional(&self.pool)
            .await?)
        })
        .await
    }

    /// Labels a shared message as a scam or not, or deletes it.
    pub async fn decide_shared(&self, id: i64, decision: Decision) -> anyhow::Result<()> {
        self.timed(async {
            let query = match decision {
                Decision::Scam => sqlx::query("UPDATE shared SET label = 'scam' WHERE id = $1"),
                Decision::NotScam => sqlx::query("UPDATE shared SET label = 'legit' WHERE id = $1"),
                Decision::Delete => sqlx::query("DELETE FROM shared WHERE id = $1"),
                Decision::Skip => return Ok(()),
            };
            query.bind(id).execute(&self.pool).await?;
            Ok(())
        })
        .await
    }

    /// Labelled shared texts, oldest first; photos without a caption have no text to export.
    pub async fn labelled(&self) -> anyhow::Result<Vec<Labelled>> {
        self.timed(async {
            Ok(sqlx::query_as(
                "SELECT id, text, label, to_char(created_at, 'YYYY-MM-DD') AS day FROM shared
             WHERE label IS NOT NULL AND text IS NOT NULL ORDER BY id",
            )
            .fetch_all(&self.pool)
            .await?)
        })
        .await
    }

    pub async fn delete_shared(&self, ids: &[i64]) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query("DELETE FROM shared WHERE id = ANY($1)")
                .bind(ids)
                .execute(&self.pool)
                .await?;
            Ok(())
        })
        .await
    }

    /// Adds checks counted in memory to their day's numbers, in one query.
    pub async fn add_checks(&self, counts: &[(Counted, i64)]) -> anyhow::Result<()> {
        self.timed(async {
            let days: Vec<NaiveDate> = counts.iter().map(|(key, _)| key.day).collect();
            let subjects: Vec<&str> = counts.iter().map(|(key, _)| key.subject).collect();
            let levels: Vec<&str> = counts.iter().map(|(key, _)| key.level).collect();
            let categories: Vec<&str> = counts.iter().map(|(key, _)| key.category).collect();
            let checks: Vec<i64> = counts.iter().map(|(_, checks)| *checks).collect();
            sqlx::query(
                "INSERT INTO daily_checks (day, subject, level, category, checks)
             SELECT day, subject, level, category, checks
             FROM unnest($1::text[], $2::text[], $3::text[], $4::int8[], $5::date[])
                  AS counted (subject, level, category, checks, day)
             ON CONFLICT (day, subject, level, category)
             DO UPDATE SET checks = daily_checks.checks + EXCLUDED.checks",
            )
            .bind(&subjects)
            .bind(&levels)
            .bind(&categories)
            .bind(&checks)
            .bind(&days)
            .execute(&self.pool)
            .await?;
            Ok(())
        })
        .await
    }

    /// Checks from `from` up to, not including, `to`, with the three most common scams.
    pub async fn totals(&self, from: NaiveDate, to: NaiveDate) -> anyhow::Result<Totals> {
        self.timed(async {
            let rows: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT level, category, sum(checks)::int8 FROM daily_checks
             WHERE day >= $1 AND day < $2 GROUP BY level, category",
            )
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?;
            let mut totals = Totals::default();
            let mut top: HashMap<ScamCategory, i64> = HashMap::new();
            for (level, category, checks) in rows {
                totals.checks += checks;
                match level.as_str() {
                    "high_risk" => totals.high_risk += checks,
                    "suspicious" => totals.suspicious += checks,
                    _ => continue,
                }
                if let Some(category) = ScamCategory::from_name(&category) {
                    *top.entry(category).or_default() += checks;
                }
            }
            totals.top = top.into_iter().collect();
            totals
                .top
                .sort_by(|a, b| b.1.cmp(&a.1).then(a.0.name().cmp(b.0.name())));
            totals.top.truncate(3);
            Ok(totals)
        })
        .await
    }

    /// True the first time a week is claimed, so its draft is sent once across restarts.
    pub async fn claim_week(&self, week: NaiveDate) -> anyhow::Result<bool> {
        self.timed(async {
            Ok(
                sqlx::query("INSERT INTO weekly_posts (week) VALUES ($1) ON CONFLICT DO NOTHING")
                    .bind(week)
                    .execute(&self.pool)
                    .await?
                    .rows_affected()
                    == 1,
            )
        })
        .await
    }

    /// Adds `amount` to what the backup AI cost in `month`, unless that would pass `limit`, or
    /// `chat_limit` for an answer to a question.
    pub async fn reserve_spending(
        &self,
        month: NaiveDate,
        amount: i64,
        limit: i64,
        chat_limit: Option<i64>,
    ) -> anyhow::Result<bool> {
        self.timed(async {
            let reserved = sqlx::query(
                "INSERT INTO ai_spending (month, micro_usd, chat_micro_usd)
             SELECT $1, $2, CASE WHEN $4 IS NULL THEN 0 ELSE $2 END
             WHERE $2 <= $3 AND ($4 IS NULL OR $2 <= $4)
             ON CONFLICT (month) DO UPDATE SET
                 micro_usd = ai_spending.micro_usd + excluded.micro_usd,
                 chat_micro_usd = ai_spending.chat_micro_usd + excluded.chat_micro_usd
             WHERE ai_spending.micro_usd + $2 <= $3
                 AND ($4 IS NULL OR ai_spending.chat_micro_usd + $2 <= $4)",
            )
            .bind(month)
            .bind(amount)
            .bind(limit)
            .bind(chat_limit)
            .execute(&self.pool)
            .await?;
            Ok(reserved.rows_affected() == 1)
        })
        .await
    }

    /// Corrects what the backup AI cost in `month` by `change`.
    pub async fn settle_spending(
        &self,
        month: NaiveDate,
        change: i64,
        chat: bool,
    ) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query(
                "UPDATE ai_spending SET micro_usd = micro_usd + $2,
                 chat_micro_usd = chat_micro_usd + CASE WHEN $3 THEN $2 ELSE 0 END
             WHERE month = $1",
            )
            .bind(month)
            .bind(change)
            .bind(chat)
            .execute(&self.pool)
            .await?;
            Ok(())
        })
        .await
    }

    /// Remembers who made an app that is a virus.
    pub async fn blame_makers(&self, makers: &[String]) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query(
                "INSERT INTO virus_makers (maker) SELECT DISTINCT unnest($1::text[])
             ON CONFLICT (maker) DO UPDATE SET last_seen = CURRENT_DATE",
            )
            .bind(makers)
            .execute(&self.pool)
            .await?;
            Ok(())
        })
        .await
    }

    #[cfg(test)]
    pub async fn forgive_makers(&self, makers: &[String]) {
        let forgiven = sqlx::query("DELETE FROM virus_makers WHERE maker = ANY($1)").bind(makers);
        forgiven.execute(&self.pool).await.unwrap();
    }

    /// Whether any of them made a virus.
    pub async fn made_a_virus(&self, makers: &[String]) -> anyhow::Result<bool> {
        self.timed(async {
            Ok(sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM virus_makers WHERE maker = ANY($1))",
            )
            .bind(makers)
            .fetch_one(&self.pool)
            .await?)
        })
        .await
    }

    pub async fn purge_makers(&self) -> anyhow::Result<u64> {
        self.timed(async {
            Ok(
                sqlx::query("DELETE FROM virus_makers WHERE last_seen < CURRENT_DATE - 365")
                    .execute(&self.pool)
                    .await?
                    .rows_affected(),
            )
        })
        .await
    }

    /// Each protected group, with whether it deletes High risk messages and whether it uses AI.
    pub async fn protected_chats(&self) -> anyhow::Result<Vec<(i64, bool, bool)>> {
        self.timed(async {
            Ok(
                sqlx::query_as("SELECT chat_id, delete_high_risk, uses_ai FROM protected_chats")
                    .fetch_all(&self.pool)
                    .await?,
            )
        })
        .await
    }

    pub async fn protect(&self, chat: i64, delete: bool, ai: bool) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query(
                "INSERT INTO protected_chats (chat_id, delete_high_risk, uses_ai) VALUES ($1, $2, $3)
             ON CONFLICT (chat_id) DO UPDATE SET delete_high_risk = $2, uses_ai = $3",
            )
            .bind(chat)
            .bind(delete)
            .bind(ai)
            .execute(&self.pool)
            .await?;
            Ok(())
        })
        .await
    }

    pub async fn unprotect(&self, chat: i64) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query("DELETE FROM protected_chats WHERE chat_id = $1")
                .bind(chat)
                .execute(&self.pool)
                .await?;
            Ok(())
        })
        .await
    }

    /// Lets a week be drafted again after its draft couldn't be sent.
    pub async fn unclaim_week(&self, week: NaiveDate) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query("DELETE FROM weekly_posts WHERE week = $1 AND posted_at IS NULL")
                .bind(week)
                .execute(&self.pool)
                .await?;
            Ok(())
        })
        .await
    }

    /// Marks a week posted, or not again after a failed post. True when it changed, so a
    /// second tap doesn't post twice.
    pub async fn mark_posted(&self, week: NaiveDate, posted: bool) -> anyhow::Result<bool> {
        self.timed(async {
            let query = if posted {
                "UPDATE weekly_posts SET posted_at = now() WHERE week = $1 AND posted_at IS NULL"
            } else {
                "UPDATE weekly_posts SET posted_at = NULL WHERE week = $1"
            };
            Ok(sqlx::query(query)
                .bind(week)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1)
        })
        .await
    }

    /// Shared messages are kept for 30 days at most, labelled or not.
    pub async fn purge_shared(&self) -> anyhow::Result<u64> {
        self.timed(async {
            Ok(
                sqlx::query("DELETE FROM shared WHERE created_at < now() - interval '30 days'")
                    .execute(&self.pool)
                    .await?
                    .rows_affected(),
            )
        })
        .await
    }

    /// The language someone chose or writes in, keyed like their reports.
    pub async fn save_language(&self, user_id: u64, lang: Lang) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query(
                "INSERT INTO user_languages (user_hash, lang) VALUES ($1, $2)
             ON CONFLICT (user_hash) DO UPDATE SET lang = $2, updated_at = now()",
            )
            .bind(self.reporter_hash(user_id))
            .bind(lang.code())
            .execute(&self.pool)
            .await?;
            Ok(())
        })
        .await
    }

    pub async fn language(&self, user_id: u64) -> anyhow::Result<Option<Lang>> {
        self.looked_up(async {
            let code: Option<String> =
                sqlx::query_scalar("SELECT lang FROM user_languages WHERE user_hash = $1")
                    .bind(self.reporter_hash(user_id))
                    .fetch_optional(&self.pool)
                    .await?;
            Ok(code.as_deref().and_then(Lang::from_code))
        })
        .await
    }

    /// A saved language is kept 30 days after it was last set, and longer for people in a family
    /// link, so an alert never comes in the wrong one.
    pub async fn purge_languages(&self) -> anyhow::Result<u64> {
        self.timed(async {
            let families = self.everyone_in_families().await?;
            let kept: Vec<_> = families
                .into_iter()
                .map(|user| self.reporter_hash(user))
                .collect();
            Ok(sqlx::query(
                "DELETE FROM user_languages WHERE updated_at < now() - interval '30 days'
                     AND NOT user_hash = ANY($1)",
            )
            .bind(kept)
            .execute(&self.pool)
            .await?
            .rows_affected())
        })
        .await
    }

    /// Remembers which of the team's messages is someone's suggestion.
    pub async fn save_suggestion(
        &self,
        user_id: u64,
        chat: i64,
        message: i32,
    ) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query(
                "INSERT INTO suggestions (user_hash, chat_id, message_id) VALUES ($1, $2, $3)",
            )
            .bind(self.reporter_hash(user_id))
            .bind(chat)
            .bind(message)
            .execute(&self.pool)
            .await?;
            Ok(())
        })
        .await
    }

    /// The id, chat and message of each suggestion to remove from the team's group.
    pub async fn due_suggestions(&self) -> anyhow::Result<Vec<(i64, i64, i32)>> {
        self.timed(async {
            Ok(sqlx::query_as(
                "SELECT id, chat_id, message_id FROM suggestions WHERE remove_after <= now()
             ORDER BY id",
            )
            .fetch_all(&self.pool)
            .await?)
        })
        .await
    }

    #[cfg(test)]
    /// In how many days each of someone's suggestions is removed.
    pub async fn suggestions_of(&self, user_id: u64) -> Vec<i32> {
        sqlx::query_scalar(
            "SELECT round(extract(epoch FROM remove_after - now()) / 86400)::int
             FROM suggestions WHERE user_hash = $1",
        )
        .bind(self.reporter_hash(user_id))
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    pub async fn drop_suggestion(&self, id: i64) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query("DELETE FROM suggestions WHERE id = $1")
                .bind(id)
                .execute(&self.pool)
                .await?;
            Ok(())
        })
        .await
    }

    /// Deletes a person's reports, ratings, shared messages and saved language, and any
    /// unreviewed value nobody else reported, and their family links on both sides. Their
    /// suggestions become due for removal.
    pub async fn forget(&self, user_id: u64) -> anyhow::Result<Forgotten> {
        self.timed(async {
            let mut tx = self.pool.begin().await?;
            let links = self.remove_family(&mut tx, user_id).await?;
            let removed = sqlx::query("DELETE FROM reports WHERE reporter_hash = $1")
                .bind(self.reporter_hash(user_id))
                .execute(&mut *tx)
                .await?
                .rows_affected();
            sqlx::query("DELETE FROM feedback WHERE reporter_hash = $1")
                .bind(self.reporter_hash(user_id))
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM user_languages WHERE user_hash = $1")
                .bind(self.reporter_hash(user_id))
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE suggestions SET user_hash = NULL, remove_after = now()
             WHERE user_hash = $1",
            )
            .bind(self.reporter_hash(user_id))
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM indicators i WHERE i.review = 'unreviewed'
             AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.indicator_id = i.id)",
            )
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(Forgotten {
                reports: removed,
                links,
            })
        })
        .await
    }
}

/// For a change that nobody is told has failed: tries again until it is saved. The bot waits for
/// what is `running` before it stops.
pub fn keep_saving<F>(
    running: &TaskTracker,
    what: &'static str,
    save: impl Fn() -> F + Send + 'static,
) where
    F: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    running.spawn(async move {
        let mut wait = Duration::from_secs(1);
        while let Err(error) = save().await {
            tracing::warn!(%error, what, "could not save a change; trying again");
            tokio::time::sleep(wait).await;
            wait = (2 * wait).min(LONGEST_WAIT);
        }
    });
}

#[cfg(test)]
impl Store {
    /// Its database refuses every connection.
    pub fn down() -> Self {
        let pool = PgPoolOptions::new().connect_lazy("postgres://x@127.0.0.1:1/x");
        Self::with_pool(pool.unwrap(), "test-secret-that-is-at-least-32-bytes")
    }
}

#[cfg(test)]
mod tests {
    use futures::FutureExt;
    use futures::future::{BoxFuture, join_all};

    use super::*;

    const SECRET: &str = "test-secret-that-is-at-least-32-bytes";

    pub(super) fn offline() -> Store {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@localhost/unused")
            .unwrap();
        Store::with_pool(pool, SECRET)
    }

    /// Its database takes connections and never answers.
    async fn hanging() -> Store {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = server.accept().await {
                open.push(socket);
            }
        });
        let pool = PgPoolOptions::new().connect_lazy(&format!("postgres://x@127.0.0.1:{port}/x"));
        Store::with_pool(pool.unwrap(), SECRET)
    }

    #[tokio::test(start_paused = true)]
    async fn no_call_waits_long_for_a_database_that_never_answers() {
        let store = hanging().await;
        let site = [Indicator::khqr_account("sok@abaa")];
        let day = NaiveDate::default();
        let summary = Summary {
            level: "safe",
            category: "",
            subject: "text",
            signals: Vec::new(),
        };
        let calls: [BoxFuture<bool>; 39] = [
            Box::pin(store.ask().map(|done| done.is_err())),
            Box::pin(store.reporters_of(&site).map(|done| done.is_err())),
            Box::pin(store.next_to_review(0).map(|done| done.is_err())),
            Box::pin(
                store
                    .set_review(1, Review::Cleared)
                    .map(|done| done.is_err()),
            ),
            Box::pin(store.report_all(&site, 1).map(|done| done.is_err())),
            Box::pin(
                store
                    .record_feedback(1, true, &summary)
                    .map(|done| done.is_err()),
            ),
            Box::pin(store.share(1, 1, None, None).map(|done| done.is_err())),
            Box::pin(store.next_shared(0).map(|done| done.is_err())),
            Box::pin(
                store
                    .decide_shared(1, Decision::Delete)
                    .map(|done| done.is_err()),
            ),
            Box::pin(store.labelled().map(|done| done.is_err())),
            Box::pin(store.delete_shared(&[1]).map(|done| done.is_err())),
            Box::pin(store.add_checks(&[]).map(|done| done.is_err())),
            Box::pin(store.totals(day, day).map(|done| done.is_err())),
            Box::pin(store.claim_week(day).map(|done| done.is_err())),
            Box::pin(store.protected_chats().map(|done| done.is_err())),
            Box::pin(store.unprotect(1).map(|done| done.is_err())),
            Box::pin(
                store
                    .reserve_spending(day, 1, 1, None)
                    .map(|done| done.is_err()),
            ),
            Box::pin(
                store
                    .settle_spending(day, 1, true)
                    .map(|done| done.is_err()),
            ),
            Box::pin(store.blame_makers(&[]).map(|done| done.is_err())),
            Box::pin(store.made_a_virus(&[]).map(|done| done.is_err())),
            Box::pin(store.purge_makers().map(|done| done.is_err())),
            Box::pin(store.protect(1, false, true).map(|done| done.is_err())),
            Box::pin(store.unclaim_week(day).map(|done| done.is_err())),
            Box::pin(store.mark_posted(day, true).map(|done| done.is_err())),
            Box::pin(store.purge_shared().map(|done| done.is_err())),
            Box::pin(store.save_language(1, Lang::En).map(|done| done.is_err())),
            Box::pin(store.language(1).map(|done| done.is_err())),
            Box::pin(store.purge_languages().map(|done| done.is_err())),
            Box::pin(store.forget(1).map(|done| done.is_err())),
            Box::pin(
                store
                    .create_invite(1, checksen::verdict::family::Label::Mum)
                    .map(|done| done.is_err()),
            ),
            Box::pin(store.invite("x").map(|done| done.is_err())),
            Box::pin(store.accept_invite("x", 1).map(|done| done.is_err())),
            Box::pin(store.helpers_of(1).map(|done| done.is_err())),
            Box::pin(store.people_of(1).map(|done| done.is_err())),
            Box::pin(store.stop_link(1, 1).map(|done| done.is_err())),
            Box::pin(store.stop_all_with(1).map(|done| done.is_err())),
            Box::pin(store.set_family_guard(1, true).map(|done| done.is_err())),
            Box::pin(
                store
                    .next_news(family::News::GuardOff, 0)
                    .map(|done| done.is_err()),
            ),
            Box::pin(
                store
                    .told_news(family::News::GuardOff, 1)
                    .map(|done| done.is_err()),
            ),
        ];
        let start = Instant::now();
        assert!(join_all(calls).await.into_iter().all(|failed| failed));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_soon_after_a_failed_one_are_skipped() {
        let store = hanging().await;
        let waited = async |call: BoxFuture<'_, bool>| {
            let start = Instant::now();
            assert!(call.await);
            start.elapsed() > Duration::from_secs(1)
        };
        let site = [Indicator::khqr_account("sok@abaa")];
        let look_up = || Box::pin(store.reporters_of(&site).map(|done| done.is_err()));
        assert!(waited(look_up()).await);
        assert!(!waited(look_up()).await);
        assert!(!waited(Box::pin(store.language(1).map(|done| done.is_err()))).await);
        let report = store.report_all(&site, 1).map(|done| done.is_err());
        assert!(waited(Box::pin(report)).await, "a report is always tried");
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(waited(look_up()).await, "asked again");
    }

    #[tokio::test]
    async fn callback_data_round_trips_and_fits_telegram() {
        let store = offline();
        let data = store.callback_data(false, "abaakhppxxx@abaa").unwrap();
        assert!(data.len() <= 64, "{}", data.len());
        assert_eq!(
            store.verify_callback(&data),
            Some((false, "abaakhppxxx@abaa".to_owned()))
        );
        assert!(store.callback_data(false, &"a".repeat(33)).is_none());
    }

    #[tokio::test]
    async fn tampered_or_foreign_callbacks_are_rejected() {
        let store = offline();
        let data = store.callback_data(false, "victim@abaa").unwrap();
        let tag = data.rsplit_once(':').unwrap().1;
        assert!(
            store
                .verify_callback(&format!("n:other@abaa:{tag}"))
                .is_none()
        );
        assert!(
            store
                .verify_callback(&data.replacen("n:", "y:", 1))
                .is_none()
        );
        assert!(store.verify_callback("n:victim@abaa:00").is_none());
        let other = Store::with_pool(offline().pool, "a-different-secret-of-32-bytes-or-more");
        assert!(other.verify_callback(&data).is_none());
    }

    #[tokio::test]
    async fn reporter_hash_depends_on_the_secret() {
        let store = offline();
        let other = Store::with_pool(offline().pool, "a-different-secret-of-32-bytes-or-more");
        assert_eq!(store.reporter_hash(42), store.reporter_hash(42));
        assert_ne!(store.reporter_hash(42), store.reporter_hash(43));
        assert_ne!(store.reporter_hash(42), other.reporter_hash(42));
    }

    pub(super) async fn database() -> Option<Store> {
        let url = std::env::var("TEST_DATABASE_URL").ok()?;
        Some(Store::connect(&url, SECRET).await.expect("test database"))
    }

    #[tokio::test]
    async fn a_database_that_works_says_so() {
        let Some(store) = database().await else {
            return;
        };
        store.ask().await.unwrap();
    }

    fn unique_account(label: &str) -> Indicator {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Indicator::khqr_account(&format!("{label}{}@test", nanos % 1_000_000_000_000))
    }

    /// Microseconds differ between runs (some clocks round nanoseconds to them), and the
    /// counter between tests running at once; tests add small offsets for extra reporters.
    pub(super) fn unique_user() -> u64 {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        micros * 1000 + NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 10 * 100
    }

    #[tokio::test]
    async fn reports_count_distinct_reporters_once_each() {
        let Some(store) = database().await else {
            return;
        };
        let account = unique_account("count");
        let first = unique_user();
        assert_eq!(
            store.report(&account, first).await.unwrap(),
            ReportOutcome::Recorded
        );
        assert_eq!(
            store.report(&account, first).await.unwrap(),
            ReportOutcome::AlreadyReported
        );
        store.report(&account, first + 1).await.unwrap();
        assert_eq!(store.reporters(&account).await.unwrap().reporters, 2);
        store
            .report(
                &Indicator::khqr_account(&account.value.to_uppercase()),
                first + 2,
            )
            .await
            .unwrap();
        assert_eq!(
            store.reporters(&account).await.unwrap().reporters,
            REPORT_THRESHOLD
        );
    }

    #[tokio::test]
    async fn disputed_reports_do_not_count() {
        let Some(store) = database().await else {
            return;
        };
        let account = unique_account("dispute");
        store.report(&account, unique_user()).await.unwrap();
        sqlx::query(
            "UPDATE reports SET status = 'disputed' WHERE indicator_id =
             (SELECT id FROM indicators WHERE value = $1)",
        )
        .bind(&account.value)
        .execute(&store.pool)
        .await
        .unwrap();
        assert_eq!(store.reporters(&account).await.unwrap().reporters, 0);
    }

    #[tokio::test]
    async fn reports_over_the_daily_limit_are_refused() {
        let Some(store) = database().await else {
            return;
        };
        let user = unique_user();
        for index in 0..REPORTS_PER_DAY {
            let account = unique_account(&format!("limit{index}x"));
            assert_eq!(
                store.report(&account, user).await.unwrap(),
                ReportOutcome::Recorded
            );
        }
        assert_eq!(
            store.report(&unique_account("limit"), user).await.unwrap(),
            ReportOutcome::DailyLimit
        );
    }

    #[tokio::test]
    async fn report_callbacks_round_trip_and_reject_tampering() {
        let store = offline();
        let data = store.report_callback(0xdead_beef);
        assert!(data.len() <= 64);
        assert_eq!(store.verify_report_callback(&data), Some(0xdead_beef));
        assert!(
            store
                .verify_report_callback(&data.replacen("deadbeef", "deadbeee", 1))
                .is_none()
        );
        assert!(store.verify_callback(&data).is_none());
    }

    #[tokio::test]
    async fn review_callbacks_round_trip_and_reject_tampering() {
        let store = offline();
        let data = store.review_callback(Queue::Shared, Decision::NotScam, i64::MAX, 12);
        assert!(data.len() <= 64, "{}", data.len());
        assert_eq!(
            store.verify_review_callback(&data),
            Some((Queue::Shared, Decision::NotScam, i64::MAX, 12))
        );
        assert!(
            store
                .verify_review_callback(&data.replacen("v:mn:", "v:ms:", 1))
                .is_none()
        );
        let report = store.report_callback(7);
        assert!(store.verify_review_callback(&report).is_none());
        assert!(store.verify_report_callback(&data).is_none());
    }

    #[tokio::test]
    async fn feedback_and_share_callbacks_round_trip() {
        let store = offline();
        let down = store.feedback_callback(false, u64::MAX);
        let share = store.share_callback(true, i64::MAX);
        assert!(down.len() <= 64 && share.len() <= 64);
        assert_eq!(
            store.verify_feedback_callback(&down),
            Some((false, u64::MAX))
        );
        assert_eq!(store.verify_share_callback(&share), Some((true, i64::MAX)));
        assert!(
            store
                .verify_feedback_callback(&down.replacen("f:d:", "f:u:", 1))
                .is_none()
        );
        assert!(store.verify_share_callback(&down).is_none());
        assert!(store.verify_feedback_callback(&share).is_none());
    }

    fn summary() -> Summary {
        Summary {
            level: "suspicious",
            subject: "text",
            category: "loan",
            signals: vec!["UpfrontFee".to_owned()],
        }
    }

    async fn shared_rows(store: &Store, feedback: i64) -> Vec<(Option<String>, Option<String>)> {
        sqlx::query_as("SELECT text, label FROM shared WHERE feedback_id = $1")
            .bind(feedback)
            .fetch_all(&store.pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn only_the_rater_can_share_and_forget_removes_it() {
        let Some(store) = database().await else {
            return;
        };
        let user = unique_user();
        let feedback = store
            .record_feedback(user, false, &summary())
            .await
            .unwrap()
            .unwrap();
        store
            .share(feedback, user + 1, Some("someone else"), None)
            .await
            .unwrap();
        assert!(shared_rows(&store, feedback).await.is_empty());
        store
            .share(feedback, user, Some("pay the fee first"), None)
            .await
            .unwrap();
        store
            .share(feedback, user, Some("again"), None)
            .await
            .unwrap();
        assert_eq!(
            shared_rows(&store, feedback).await,
            [(Some("pay the fee first".to_owned()), None)]
        );
        let id: i64 = sqlx::query_scalar("SELECT id FROM shared WHERE feedback_id = $1")
            .bind(feedback)
            .fetch_one(&store.pool)
            .await
            .unwrap();
        store.decide_shared(id, Decision::Scam).await.unwrap();
        assert_eq!(
            shared_rows(&store, feedback).await,
            [(
                Some("pay the fee first".to_owned()),
                Some("scam".to_owned())
            )]
        );
        let labelled = store.labelled().await.unwrap();
        assert!(
            labelled
                .iter()
                .any(|row| row.id == id && row.text == "pay the fee first" && row.label == "scam")
        );
        store.forget(user).await.unwrap();
        assert!(shared_rows(&store, feedback).await.is_empty());
    }

    #[tokio::test]
    async fn counted_checks_add_up_by_week() {
        let Some(store) = database().await else {
            return;
        };
        // A subject no real check uses, so other tests and old rows don't change the totals.
        let subject: &'static str = Box::leak(format!("test{}", unique_user()).into_boxed_str());
        let sunday = NaiveDate::from_ymd_opt(2001, 1, 7).unwrap();
        let counted = |level, category| Counted {
            day: sunday,
            subject,
            level,
            category,
        };
        store
            .add_checks(&[
                (counted("high_risk", "loan"), 3),
                (counted("suspicious", "job"), 1),
                (counted("no_known_signals", ""), 5),
            ])
            .await
            .unwrap();
        store
            .add_checks(&[(counted("high_risk", "loan"), 2)])
            .await
            .unwrap();
        let mine: i64 = sqlx::query_scalar(
            "SELECT sum(checks)::int8 FROM daily_checks WHERE subject = $1 AND level = 'high_risk'",
        )
        .bind(subject)
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(mine, 5);
        let day: NaiveDate =
            sqlx::query_scalar("SELECT day FROM daily_checks WHERE subject = $1 LIMIT 1")
                .bind(subject)
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(day, sunday);
        let totals = store.totals(day, day + chrono::Days::new(1)).await.unwrap();
        assert!(totals.checks >= 11 && totals.high_risk >= 5 && totals.suspicious >= 1);
        assert!(
            totals
                .top
                .iter()
                .any(|(category, _)| *category == ScamCategory::Loan)
        );
        sqlx::query("DELETE FROM daily_checks WHERE subject = $1")
            .bind(subject)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_week_is_drafted_and_posted_once() {
        let Some(store) = database().await else {
            return;
        };
        let week = NaiveDate::from_ymd_opt(1990, 1, 1).unwrap()
            + chrono::Days::new(7 * (unique_user() / 100 % 1_000_000));
        assert!(store.claim_week(week).await.unwrap());
        assert!(!store.claim_week(week).await.unwrap());
        store.unclaim_week(week).await.unwrap();
        assert!(store.claim_week(week).await.unwrap());
        assert!(store.mark_posted(week, true).await.unwrap());
        assert!(!store.mark_posted(week, true).await.unwrap());
        store.mark_posted(week, false).await.unwrap();
        assert!(store.mark_posted(week, true).await.unwrap());
        sqlx::query("DELETE FROM weekly_posts WHERE week = $1")
            .bind(week)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_backup_ais_money_never_passes_its_limit() {
        let Some(store) = database().await else {
            return;
        };
        let years = i32::try_from(unique_user() % 200_000).unwrap();
        let month = NaiveDate::from_ymd_opt(3_000 + years, 1, 1).unwrap();
        // Each may be the last that fits, and they all ask at once.
        let calls = (0..30).map(|_| store.reserve_spending(month, 100, 1_000, None));
        let allowed = join_all(calls).await.into_iter();
        assert_eq!(
            allowed.filter(|allowed| *allowed.as_ref().unwrap()).count(),
            10
        );
        let reserve = |month, amount| store.reserve_spending(month, amount, 1_000, None);
        store.settle_spending(month, -60, false).await.unwrap();
        assert!(!reserve(month, 100).await.unwrap());
        store.settle_spending(month, -40, false).await.unwrap();
        assert!(reserve(month, 100).await.unwrap());
        let next = month.checked_add_months(chrono::Months::new(1)).unwrap();
        assert!(!reserve(next, 1_001).await.unwrap());
        assert!(reserve(next, 100).await.unwrap());
        let made_up = [month, next];
        sqlx::query("DELETE FROM ai_spending WHERE month = ANY($1)")
            .bind(&made_up[..])
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn answers_to_questions_leave_money_for_checks() {
        let Some(store) = database().await else {
            return;
        };
        let years = i32::try_from(unique_user() % 200_000).unwrap();
        let month = NaiveDate::from_ymd_opt(3_000 + years, 2, 1).unwrap();
        let chat = || store.reserve_spending(month, 100, 1_000, Some(600));
        let check = || store.reserve_spending(month, 100, 1_000, None);
        assert!(
            !store
                .reserve_spending(month, 700, 1_000, Some(600))
                .await
                .unwrap()
        );
        let allowed = join_all((0..30).map(|_| chat())).await;
        let allowed = allowed.iter().filter(|allowed| *allowed.as_ref().unwrap());
        assert_eq!(allowed.count(), 6);
        for _ in 0..4 {
            assert!(check().await.unwrap());
        }
        assert!(!check().await.unwrap());
        // What a check gives back is not for chat, but what chat gives back is for both.
        store.settle_spending(month, -100, false).await.unwrap();
        assert!(!chat().await.unwrap());
        store.settle_spending(month, -100, true).await.unwrap();
        assert!(chat().await.unwrap());
        assert!(check().await.unwrap());
        assert!(!check().await.unwrap());
        sqlx::query("DELETE FROM ai_spending WHERE month = $1")
            .bind(month)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn makers_of_a_virus_are_remembered_for_a_year() {
        let Some(store) = database().await else {
            return;
        };
        let maker = |name: &str| format!("test-{name}-{}", unique_user());
        let (bad, other) = (maker("bad"), maker("other"));
        let both = [other.clone(), bad.clone()];
        assert!(!store.made_a_virus(&both).await.unwrap());
        for _ in 0..2 {
            let twice = [bad.clone(), bad.clone()];
            store.blame_makers(&twice).await.unwrap();
        }
        assert!(store.made_a_virus(&both).await.unwrap());
        assert!(!store.made_a_virus(&[other]).await.unwrap());
        assert!(!store.made_a_virus(&[]).await.unwrap());
        for (days, kept) in [(365, true), (366, false)] {
            sqlx::query("UPDATE virus_makers SET last_seen = CURRENT_DATE - $2 WHERE maker = $1")
                .bind(&bad)
                .bind(days)
                .execute(&store.pool)
                .await
                .unwrap();
            store.purge_makers().await.unwrap();
            assert_eq!(store.made_a_virus(&both).await.unwrap(), kept);
        }
    }

    #[tokio::test]
    async fn protected_groups_are_saved() {
        let Some(store) = database().await else {
            return;
        };
        let chat = -(unique_user() as i64 % 1_000_000_000_000);
        for (delete, ai) in [(false, false), (true, false), (true, true), (false, true)] {
            store.protect(chat, delete, ai).await.unwrap();
            let saved = store.protected_chats().await.unwrap();
            assert!(saved.contains(&(chat, delete, ai)));
        }
        store.unprotect(chat).await.unwrap();
        let saved = store.protected_chats().await.unwrap();
        assert!(!saved.iter().any(|(id, ..)| *id == chat));
    }

    #[tokio::test]
    async fn languages_are_saved_forgotten_and_purged() {
        let Some(store) = database().await else {
            return;
        };
        let user = unique_user();
        assert_eq!(store.language(user).await.unwrap(), None);
        store.save_language(user, Lang::En).await.unwrap();
        assert_eq!(store.language(user).await.unwrap(), Some(Lang::En));
        store.save_language(user, Lang::Km).await.unwrap();
        assert_eq!(store.language(user).await.unwrap(), Some(Lang::Km));
        store.forget(user).await.unwrap();
        assert_eq!(store.language(user).await.unwrap(), None);

        let old = user + 1;
        store.save_language(old, Lang::En).await.unwrap();
        sqlx::query(
            "UPDATE user_languages SET updated_at = now() - interval '31 days' WHERE user_hash = $1",
        )
        .bind(store.reporter_hash(old))
        .execute(&store.pool)
        .await
        .unwrap();
        let (helper, protected) = (old + 1, old + 2);
        let label = checksen::verdict::family::Label::Mum;
        let code = store.create_invite(helper, label).await.unwrap().unwrap();
        store.accept_invite(&code, protected).await.unwrap();
        for user in [helper, protected] {
            store.save_language(user, Lang::En).await.unwrap();
            sqlx::query("UPDATE user_languages SET updated_at = now() - interval '90 days' WHERE user_hash = $1")
                .bind(store.reporter_hash(user))
                .execute(&store.pool)
                .await
                .unwrap();
        }
        assert!(store.purge_languages().await.unwrap() >= 1);
        assert_eq!(store.language(old).await.unwrap(), None);
        for user in [helper, protected] {
            assert_eq!(store.language(user).await.unwrap(), Some(Lang::En));
        }
        store.stop_all_with(helper).await.unwrap();
        store.purge_languages().await.unwrap();
        assert_eq!(store.language(helper).await.unwrap(), None);
    }

    #[tokio::test]
    async fn post_callbacks_round_trip() {
        let store = offline();
        let week = NaiveDate::from_ymd_opt(2026, 10, 19).unwrap();
        let data = store.post_callback(week);
        assert!(data.len() <= 64);
        assert_eq!(store.verify_post_callback(&data), Some(week));
        assert!(
            store
                .verify_post_callback(&data.replacen("10-19", "10-12", 1))
                .is_none()
        );
    }

    #[tokio::test]
    async fn exported_messages_are_deleted() {
        let Some(store) = database().await else {
            return;
        };
        let user = unique_user();
        let feedback = store
            .record_feedback(user, false, &summary())
            .await
            .unwrap()
            .unwrap();
        store.share(feedback, user, Some("hi"), None).await.unwrap();
        let id: i64 = sqlx::query_scalar("SELECT id FROM shared WHERE feedback_id = $1")
            .bind(feedback)
            .fetch_one(&store.pool)
            .await
            .unwrap();
        store.delete_shared(&[id]).await.unwrap();
        assert!(shared_rows(&store, feedback).await.is_empty());
    }

    #[tokio::test]
    async fn shared_messages_older_than_30_days_are_purged() {
        let Some(store) = database().await else {
            return;
        };
        let user = unique_user();
        let feedback = store
            .record_feedback(user, false, &summary())
            .await
            .unwrap()
            .unwrap();
        store
            .share(feedback, user, None, Some("photo"))
            .await
            .unwrap();
        sqlx::query(
            "UPDATE shared SET created_at = now() - interval '31 days' WHERE feedback_id = $1",
        )
        .bind(feedback)
        .execute(&store.pool)
        .await
        .unwrap();
        assert!(store.purge_shared().await.unwrap() >= 1);
        assert!(shared_rows(&store, feedback).await.is_empty());
    }

    #[tokio::test]
    async fn only_calm_thumbs_up_are_counted() {
        let Some(store) = database().await else {
            return;
        };
        let (user, other) = (unique_user(), unique_user() + 1);
        let high = Summary {
            level: Level::HighRisk.name(),
            ..summary()
        };
        for (who, helpful, summary, so_far) in [
            (user, false, summary(), 0),
            (user, true, high.clone(), 0),
            (user, true, summary(), 1),
            (user, true, high, 1),
            (user, true, summary(), 2),
            (other, true, summary(), 1),
        ] {
            let rated = store.record_feedback(who, helpful, &summary).await;
            let id = rated.unwrap().unwrap();
            assert_eq!(
                store.thumbs_up_so_far(who, id).await.unwrap(),
                so_far,
                "{id}"
            );
        }
        store.forget(user).await.unwrap();
    }

    #[tokio::test]
    async fn feedback_over_the_daily_limit_is_refused() {
        let Some(store) = database().await else {
            return;
        };
        let user = unique_user();
        for _ in 0..FEEDBACK_PER_DAY {
            assert!(
                store
                    .record_feedback(user, true, &summary())
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert!(
            store
                .record_feedback(user, true, &summary())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn reviews_are_returned_and_outlast_forget() {
        let Some(store) = database().await else {
            return;
        };
        let account = unique_account("review");
        let user = unique_user();
        store.report(&account, user).await.unwrap();
        let id: i64 = sqlx::query_scalar("SELECT id FROM indicators WHERE value = $1")
            .bind(&account.value)
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(
            store.set_review(id, Review::Confirmed).await.unwrap(),
            Some(account.clone())
        );
        store.forget(user).await.unwrap();
        assert_eq!(
            store.reporters(&account).await.unwrap(),
            Reports {
                reporters: 0,
                review: Review::Confirmed
            }
        );
    }

    #[tokio::test]
    async fn phones_usernames_and_sites_are_counted_together() {
        let Some(store) = database().await else {
            return;
        };
        let user = unique_user();
        let phone = Indicator {
            kind: checksen::analyzers::indicators::IndicatorKind::Phone,
            value: format!("85512{user}"),
        };
        let site = Indicator::domain(&format!("scam{user}.example")).unwrap();
        let same_value_other_kind = Indicator::khqr_account(&phone.value);
        assert_eq!(
            store
                .report_all(&[phone.clone(), site.clone()], user)
                .await
                .unwrap(),
            ReportOutcome::Recorded
        );
        store.report(&phone, user + 1).await.unwrap();
        let reporters: Vec<i64> = store
            .reporters_of(&[site, phone, same_value_other_kind])
            .await
            .unwrap()
            .iter()
            .map(|reports| reports.reporters)
            .collect();
        assert_eq!(reporters, [1, 2, 0]);
    }

    #[tokio::test]
    async fn forget_removes_a_users_reports() {
        let Some(store) = database().await else {
            return;
        };
        let account = unique_account("forget");
        let user = unique_user();
        store.report(&account, user).await.unwrap();
        assert_eq!(store.forget(user).await.unwrap().reports, 1);
        assert_eq!(store.reporters(&account).await.unwrap().reporters, 0);
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM indicators WHERE value = $1")
            .bind(&account.value)
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }
}
