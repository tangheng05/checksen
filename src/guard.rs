use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use moka::sync::Cache;
use teloxide::types::MessageId;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::time::Instant;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use checksen::alerts::{self, Daily, PERSON_REFUSALS, Problem, QUIET_REFUSALS, Use};
use checksen::analyzers::indicators::Indicator;
use checksen::analyzers::llm::writer::Turn;
use checksen::verdict::{Context, Lang, Level, Scam};

use crate::store::Store;

const CHECKS_PER_WINDOW: u32 = 60;
/// Messages nobody asked about in one protected group, so a busy group can't crowd out people.
const GROUP_CHECKS_PER_WINDOW: u32 = 600;
/// Messages in the private chats one person connected, and from each contact there, so a chatty
/// one can't crowd out the others.
const PRIVATE_CHECKS_PER_WINDOW: u32 = 1_000;
const CONTACT_CHECKS_PER_WINDOW: u32 = 200;
/// Warnings one person gets about the same contact, of each kind.
const CONTACT_WARNINGS_PER_WINDOW: u32 = 3;
/// Telegram sends a query as the person types, so a single check takes several.
const INLINE_CHECKS_PER_WINDOW: u32 = 200;
const BIG_FILES_PER_WINDOW: u32 = 20;
const PRESSES_PER_MINUTE: u32 = 30;
/// Also for a whole group, where Telegram lets a bot send 20 messages a minute, warnings included.
const FIXED_ANSWERS_PER_MINUTE: u32 = 10;
const WINDOW: Duration = Duration::from_secs(60 * 60);
const REPLY_TTL: Duration = Duration::from_secs(60 * 60);
const MODEL_CALLS_PER_DAY: u32 = 5_000;
const SCREENSHOT_CALLS_PER_DAY: u32 = 1_000;
const VOICE_CALLS_PER_DAY: u32 = 500;
const PAGE_CALLS_PER_DAY: u32 = 1_000;
/// Of all kinds together, for protected groups. Gemini's free tier allows about 1,000 a day over
/// its two models, 15 a minute each, and people who ask need most of them.
const GROUP_CALLS_PER_DAY: u32 = 300;
const ONE_GROUP_CALLS_PER_DAY: u32 = 100;
const GROUP_CALLS_PER_MINUTE: u32 = 6;
/// Answers to typed questions. The paid AI gives the first ones, and Gemini the rest from a small
/// part of its free quota.
const ANSWERS_PER_DAY: u32 = 150;
const QUESTIONS_PER_MINUTE: u32 = 3;
/// So a few accounts can't use up a month's money in days.
const PAID_ANSWERS_PER_DAY: u32 = 40;
const PAID_ANSWERS_PER_PERSON: u32 = 8;
const PAID_ANSWERS_PER_MINUTE: u32 = 5;
const FREE_ANSWERS_PER_DAY: u32 = 100;
const FREE_ANSWERS_PER_MINUTE: u32 = 5;
/// Questions and answers remembered for each person, so they can ask on.
const TURNS_KEPT: usize = 3;
/// The backup AI is paid for, and its key may be used elsewhere too.
const BACKUP_CALLS_PER_DAY: u32 = 100;
const BACKUP_CALLS_PER_MINUTE: u32 = 10;
// VirusTotal's free key allows 500 lookups a day.
const FILE_LOOKUPS_PER_DAY: u32 = 450;
/// Programs behind links: how many one person has downloaded, and how much everyone together.
const PROGRAMS_PER_DAY: u32 = 10;
const PROGRAM_BYTES_PER_DAY: u64 = 5 * 1024 * 1024 * 1024;
/// The biggest program that is downloaded.
pub const PROGRAM_BYTES: u32 = 60 * 1024 * 1024;
/// Of all kinds together, so a few people can't use up Gemini's free tier for everyone.
const MODEL_CALLS_PER_PERSON: u32 = 150;
/// One person gets at most a tenth of a day's budget.
const SHARES_PER_BUDGET: u32 = 10;
const SUGGESTIONS_PER_DAY: u32 = 50;
const SUGGESTIONS_PER_PERSON: u32 = 3;
/// How long a suggestion waits for its sender to tap Send.
const DRAFT_TTL: Duration = Duration::from_secs(60 * 60);
const LANGUAGE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const REPORT_BUTTON_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const CONTEXT_TTL: Duration = Duration::from_secs(30 * 60);
const JUST_WARNED: Duration = Duration::from_secs(10 * 60);
/// It started before the check of the person who waits for it, so little of it is left.
const RUNNING_CHECK_WAIT: Duration = Duration::from_secs(10);
const REFUSALS_TTL: Duration = Duration::from_secs(10 * 60);
/// One contact is told about once in this time.
const FAMILY_ALERT_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const FAMILY_ALERTS_PER_DAY: u32 = 5;
const FAMILY_TELLS_PER_DAY: u32 = 10;
const PRACTICE_ALERTS_PER_DAY: u32 = 3;
/// Who writes again after this counts as new.
const SEEN_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Default)]
pub struct Reply {
    pub text: String,
    pub account: Option<String>,
    /// Phone numbers, usernames and sites in the message that can be reported as a scam.
    pub reportable: Vec<Indicator>,
    /// The message names a bank account, which is never stored or offered for reporting.
    pub bank_account: bool,
    /// Verdicts use Telegram HTML; fixed answers are plain text.
    pub html: bool,
    /// What a verdict found, kept with 👍/👎 feedback; fixed answers have none.
    pub summary: Option<Summary>,
    /// The guide card to warn family with, when one fits.
    pub scam: Option<Scam>,
    /// Shows device buttons for someone who already opened something.
    pub devices: bool,
    /// What the verdict said, for follow-up questions; fixed answers have none.
    pub context: Option<Arc<Context>>,
    /// The only sign found is the name of the account that wrote the message.
    pub only_name: bool,
    /// The message brings an app or program, which stolen accounts send as an invitation or a photo.
    pub program: bool,
    /// An Android app is the only sign found.
    pub only_app: bool,
    /// It is High risk only with the model's opinion, which never deletes a message.
    pub high_by_model: bool,
    /// The answer without what the program behind the link showed, for when this can't be sent.
    pub link_only: Option<Arc<Reply>>,
    /// It answers a question that AI may answer better.
    pub asks: bool,
    /// It helps someone who said they were scammed.
    pub was_scammed: bool,
}

impl Reply {
    pub fn is_high_risk(&self) -> bool {
        let summary = self.summary.as_ref();
        summary.is_some_and(|summary| summary.level == Level::HighRisk.name())
    }
}

/// A verdict without the message: its level, what was checked, and the signals found.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Summary {
    pub level: &'static str,
    pub subject: &'static str,
    /// The kind of scam it looks like, or "" when nothing was flagged.
    pub category: &'static str,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelCall {
    Text,
    Screenshot,
    Voice,
    /// The text of a page behind a link.
    Page,
    FileLookup,
    /// An answer to a question typed to the bot.
    Chat,
}

impl ModelCall {
    fn daily_limit(self) -> u32 {
        match self {
            Self::Text => MODEL_CALLS_PER_DAY,
            Self::Screenshot => SCREENSHOT_CALLS_PER_DAY,
            Self::Voice => VOICE_CALLS_PER_DAY,
            Self::Page => PAGE_CALLS_PER_DAY,
            Self::FileLookup => FILE_LOOKUPS_PER_DAY,
            Self::Chat => ANSWERS_PER_DAY,
        }
    }
}

/// Kinds of private chat warnings, smallest first. A smaller one never holds back a bigger one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Warning {
    Suspicious,
    /// An app or program, which is how accounts get stolen.
    App,
    HighRisk,
}

impl Warning {
    const ALL: [Self; 3] = [Self::Suspicious, Self::App, Self::HighRisk];
}

/// The right to send one warning about a private chat. Given back if it can't be sent.
pub struct Claim {
    marks: Vec<u64>,
    /// The marks of bigger kinds about the same message.
    bigger: Vec<u64>,
    sent: Arc<AtomicU32>,
}

/// The right to tell someone's helpers about one contact. Given back if nobody was told.
pub struct FamilyAlert {
    mark: u64,
    today: Arc<AtomicU32>,
    pub last_today: bool,
}

/// The right to download one program. What it leaves of its share goes back to the day's total.
pub struct Allowance {
    pub received: AtomicU64,
    share: u64,
    day: Arc<AtomicU64>,
}

impl Drop for Allowance {
    fn drop(&mut self) {
        // The last piece can go a little over the share, so this may also add.
        self.day
            .fetch_add(*self.received.get_mut(), Ordering::Relaxed);
        self.day.fetch_sub(self.share, Ordering::Relaxed);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Allowed,
    LimitReached,
    Silent,
}

pub struct Guard {
    hasher: RandomState,
    checks: Cache<u64, Arc<AtomicU32>>,
    minutes: Cache<u64, Arc<AtomicU32>>,
    replies: Cache<u64, Arc<Reply>>,
    model_calls: Cache<(ModelCall, u64), Arc<AtomicU32>>,
    shares: Cache<u64, Arc<AtomicU32>>,
    program_bytes: Cache<u64, Arc<AtomicU64>>,
    languages: Cache<u64, Lang>,
    /// People whose language could not be saved, which nobody told them.
    unsaved_languages: Cache<u64, ()>,
    report_buttons: Cache<u64, Arc<Vec<Indicator>>>,
    feedback_buttons: Cache<u64, Arc<Summary>>,
    /// Marked with `or_insert_with`, since moka's `or_insert` can let two callers both be first.
    warned: Cache<u64, ()>,
    family_alerts: Cache<u64, ()>,
    guest_queries: Cache<u64, ()>,
    contexts: Cache<u64, Arc<Context>>,
    just_warned: Cache<u64, Instant>,
    /// The checks of each protected group's message or album that are still running.
    running: Cache<u64, TaskTracker>,
    turns: Cache<u64, Arc<Mutex<()>>>,
    group_checks: Cache<u64, Vec<(MessageId, GroupCheck)>>,
    /// How often each person or group was refused, and who wrote lately, only to count them.
    refusals: Cache<u64, Arc<AtomicU32>>,
    seen: Cache<u64, ()>,
    drafts: Cache<u64, Arc<str>>,
    talks: Cache<u64, Arc<Vec<Turn>>>,
}

#[derive(Clone)]
pub struct GroupCheck {
    /// When the words that were checked were written, if they are an edit.
    pub edited: Option<DateTime<Utc>>,
    pub reply: Arc<Reply>,
}

impl Guard {
    pub fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            checks: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(WINDOW)
                .build(),
            minutes: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(Duration::from_secs(60))
                .build(),
            replies: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(REPLY_TTL)
                .build(),
            model_calls: Cache::builder()
                .max_capacity(16)
                .time_to_live(Duration::from_secs(25 * 60 * 60))
                .build(),
            shares: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(Duration::from_secs(25 * 60 * 60))
                .build(),
            program_bytes: Cache::builder()
                .max_capacity(4)
                .time_to_live(Duration::from_secs(25 * 60 * 60))
                .build(),
            unsaved_languages: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(LANGUAGE_TTL)
                .build(),
            languages: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(LANGUAGE_TTL)
                .build(),
            report_buttons: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(REPORT_BUTTON_TTL)
                .build(),
            feedback_buttons: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(REPORT_BUTTON_TTL)
                .build(),
            warned: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(REPORT_BUTTON_TTL)
                .build(),
            family_alerts: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(FAMILY_ALERT_TTL)
                .build(),
            guest_queries: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(WINDOW)
                .build(),
            contexts: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(CONTEXT_TTL)
                .build(),
            just_warned: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(CONTEXT_TTL)
                .build(),
            running: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(CONTEXT_TTL)
                .build(),
            group_checks: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(REPLY_TTL)
                .build(),
            turns: Cache::builder()
                .max_capacity(100_000)
                .time_to_idle(WINDOW)
                .build(),
            refusals: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(REFUSALS_TTL)
                .build(),
            seen: Cache::builder()
                .max_capacity(100_000)
                .time_to_idle(SEEN_TTL)
                .build(),
            drafts: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(DRAFT_TTL)
                .build(),
            talks: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(CONTEXT_TTL)
                .build(),
        }
    }

    /// Counts a new person, without keeping who.
    fn see(&self, person: u64) {
        let seen = self.seen.entry(self.key(("seen", person)));
        if seen.or_insert_with(|| ()).is_fresh() {
            alerts::note(Problem::NewPeople);
        }
    }

    /// Tells the team only once someone was refused `often` in 10 minutes.
    fn refuse(&self, who: impl Hash, problem: Problem, often: u32) {
        let key = self.key(("refused", who));
        let refusals = self.refusals.get_with(key, Arc::default);
        match refusals.fetch_add(1, Ordering::Relaxed) + 1 {
            times if times < often => {}
            times if times == often => alerts::add(problem, times),
            _ => alerts::note(problem),
        }
    }

    fn refuse_person(&self, person: u64) {
        self.refuse(person, Problem::OnePerson, PERSON_REFUSALS);
    }

    fn refuse_group(&self, chat: i64) {
        self.refuse(("group", chat), Problem::OneGroup, QUIET_REFUSALS);
    }

    /// Keeps what a report button would report, and returns the id the button carries.
    pub fn report_button(&self, indicators: &[Indicator]) -> u64 {
        let id = self.key(("report", indicators));
        self.report_buttons
            .insert(id, Arc::new(indicators.to_vec()));
        id
    }

    pub fn reported_by_button(&self, id: u64) -> Option<Arc<Vec<Indicator>>> {
        self.report_buttons.get(&id)
    }

    /// Keeps what 👍/👎 would rate; the same verdict always gets the same id.
    pub fn feedback_button(&self, summary: &Summary) -> u64 {
        let id = self.key(("feedback", summary));
        self.feedback_buttons.insert(id, Arc::new(summary.clone()));
        id
    }

    pub fn rated_by_button(&self, id: u64) -> Option<Arc<Summary>> {
        self.feedback_buttons.get(&id)
    }

    pub fn key(&self, parts: impl Hash) -> u64 {
        self.hasher.hash_one(parts)
    }

    pub fn admit(&self, sender: u64) -> Admission {
        let count = self
            .checks
            .get_with(self.key(sender), || Arc::new(AtomicU32::new(0)));
        self.see(sender);
        let checks = count.fetch_add(1, Ordering::Relaxed) + 1;
        if checks <= CHECKS_PER_WINDOW {
            return Admission::Allowed;
        }
        self.refuse_person(sender);
        match checks == CHECKS_PER_WINDOW + 1 {
            true => Admission::LimitReached,
            false => Admission::Silent,
        }
    }

    /// Keeps what the last verdict said to this person, for their follow-up questions.
    pub fn remember(&self, sender: u64, context: Arc<Context>) {
        match context.warns() {
            true => self.just_warned.insert(self.key(sender), Instant::now()),
            false => self.just_warned.invalidate(&self.key(sender)),
        }
        self.contexts.insert(self.key(("context", sender)), context);
    }

    pub fn context(&self, sender: u64) -> Option<Arc<Context>> {
        self.contexts.get(&self.key(("context", sender)))
    }

    /// Whether the last verdict warned this person a moment ago, so what they type is likely
    /// about it.
    pub fn just_warned(&self, sender: u64) -> bool {
        let warned = self.just_warned.get(&self.key(sender));
        warned.is_some_and(|at| at.elapsed() < JUST_WARNED)
    }

    /// Keeps what one of the bot's messages to this person said, for a question under it.
    pub fn remember_answer(&self, sender: u64, answer: MessageId, context: Arc<Context>) {
        let key = self.key(("answer", sender, answer));
        self.contexts.insert(key, context);
    }

    pub fn answered(&self, sender: u64, answer: MessageId) -> Option<Arc<Context>> {
        self.contexts.get(&self.key(("answer", sender, answer)))
    }

    /// True the first time a group message is warned about, so editing it doesn't warn again,
    /// unless that makes it High risk.
    pub fn first_warning(&self, chat: i64, message: i32, high: bool) -> bool {
        let first = |high: bool| {
            let key = self.key(("group warning", chat, message, high));
            self.warned.entry(key).or_insert_with(|| ()).is_fresh()
        };
        let any = first(false);
        match high {
            true => first(true),
            false => any,
        }
    }

    /// Keeps what a protected group's own check of a message or a `part` of an album found, for
    /// someone who asks about it. The newest words count, whichever check ends last.
    pub fn remember_group_check(&self, about: impl Hash, part: MessageId, found: GroupCheck) {
        let checks = self.group_checks.entry(self.key(about));
        checks.and_upsert_with(|checks| {
            let mut checks = checks.map_or_else(Vec::new, |checks| checks.into_value());
            let newer = |(of, old): &(_, GroupCheck)| *of == part && old.edited > found.edited;
            if !checks.iter().any(newer) {
                checks.retain(|(of, old)| *of != part || old.edited == found.edited);
                checks.push((part, found));
            }
            checks
        });
    }

    /// Held while one file or picture is checked, so a chat that sends many keeps one place at most.
    pub async fn turn(&self, of: impl Hash) -> OwnedMutexGuard<()> {
        let turn = self.turns.get_with(self.key(("turn", of)), Arc::default);
        turn.lock_owned().await
    }

    /// Held while a protected group's own check of something runs; also let go by a panic.
    pub fn running(&self, about: impl Hash) -> TaskTrackerToken {
        let running = self.running.get_with(self.key(about), || {
            let running = TaskTracker::new();
            running.close();
            running
        });
        running.token()
    }

    pub fn is_running(&self, about: impl Hash) -> bool {
        let running = self.running.get(&self.key(about));
        running.is_some_and(|running| !running.is_empty())
    }

    /// Waits until the group's own check of something is done, but not for long.
    pub async fn until_done(&self, about: impl Hash) {
        if let Some(running) = self.running.get(&self.key(about)) {
            // An error means that it took too long.
            let _ = tokio::time::timeout(RUNNING_CHECK_WAIT, running.wait()).await;
        }
    }

    pub fn group_checks(&self, about: impl Hash) -> Vec<Arc<Reply>> {
        let checks = self.group_checks.get(&self.key(about)).unwrap_or_default();
        checks.into_iter().map(|(_, check)| check.reply).collect()
    }

    /// For a warning to `owner` about something `sender` sent; `about` is the same for an edit
    /// and for the rest of an album. None when an equal or bigger kind was warned about, the
    /// hour's are used up, or it's `only_name` and this contact's name was warned about today.
    pub fn claim_warning(
        &self,
        owner: u64,
        sender: u64,
        about: impl Hash,
        kind: Warning,
        only_name: bool,
    ) -> Option<Claim> {
        let about = self.key(("private warning", owner, about));
        let mark = |kind| self.key((kind, about));
        let sent = self.count(("private warnings", owner, sender, kind));
        let before = sent.fetch_add(1, Ordering::Relaxed);
        let mut claim = Claim {
            marks: Vec::new(),
            bigger: Warning::ALL
                .into_iter()
                .filter(|other| *other > kind)
                .map(mark)
                .collect(),
            sent,
        };
        let name = only_name.then(|| self.key(("name warning", owner, sender)));
        let mut free = before < CONTACT_WARNINGS_PER_WINDOW;
        for mark in name.into_iter().chain([mark(kind)]) {
            free = free && self.warned.entry(mark).or_insert_with(|| ()).is_fresh();
            if free {
                claim.marks.push(mark);
            }
        }
        if !free || self.outranked(&claim) {
            self.give_back(claim);
            return None;
        }
        Some(claim)
    }

    /// Whether a bigger kind of warning about the same message was claimed since.
    pub fn outranked(&self, claim: &Claim) -> bool {
        let claimed = |mark| self.warned.contains_key(mark);
        claim.bigger.iter().any(claimed)
    }

    pub fn give_back(&self, claim: Claim) {
        claim.sent.fetch_sub(1, Ordering::Relaxed);
        for mark in &claim.marks {
            self.warned.invalidate(mark);
        }
    }

    /// For telling `protected`'s helpers about `sender`.
    pub fn claim_family_alert(&self, protected: u64, sender: u64) -> Option<FamilyAlert> {
        let mark = self.key(("family alert", protected, sender));
        let first = self.family_alerts.entry(mark).or_insert_with(|| ());
        if !first.is_fresh() {
            return None;
        }
        let day = self.key(("family alerts", today(), protected));
        let today = self.shares.get_with(day, Arc::default);
        let before = today.fetch_add(1, Ordering::Relaxed);
        let alert = FamilyAlert {
            mark,
            today,
            last_today: before + 1 == FAMILY_ALERTS_PER_DAY,
        };
        if before >= FAMILY_ALERTS_PER_DAY {
            self.give_back_family_alert(alert);
            return None;
        }
        Some(alert)
    }

    /// "Tell my family", which someone taps themselves.
    pub fn allow_family_tell(&self, protected: u64) -> bool {
        self.under_day(("family tells", protected), FAMILY_TELLS_PER_DAY)
    }

    pub fn allow_practice(&self, link: i64) -> bool {
        self.under_day(("family practice", link), PRACTICE_ALERTS_PER_DAY)
    }

    pub fn give_back_family_alert(&self, alert: FamilyAlert) {
        alert.today.fetch_sub(1, Ordering::Relaxed);
        self.family_alerts.invalidate(&alert.mark);
    }

    /// What was counted for `who` in this window.
    fn count(&self, who: impl Hash) -> Arc<AtomicU32> {
        self.checks
            .get_with(self.key(who), || Arc::new(AtomicU32::new(0)))
    }

    /// True the first time Telegram delivers a guest query, so a repeat isn't answered or counted.
    pub fn first_guest_query(&self, id: &str) -> bool {
        let key = self.key(("guest query", id));
        self.guest_queries
            .entry(key)
            .or_insert_with(|| ())
            .is_fresh()
    }

    /// Quiet checks in a protected group; over the limit, messages just go unchecked.
    pub fn admit_group(&self, chat: i64) -> bool {
        let count = self
            .checks
            .get_with(self.key(("group", chat)), || Arc::new(AtomicU32::new(0)));
        let allowed = count.fetch_add(1, Ordering::Relaxed) < GROUP_CHECKS_PER_WINDOW;
        if !allowed {
            self.refuse_group(chat);
        }
        allowed
    }

    /// Quiet checks of the private chats `owner` connected; over a limit they go unchecked.
    pub fn admit_private(&self, owner: u64, sender: u64) -> bool {
        let under = |count: Arc<AtomicU32>, limit| count.fetch_add(1, Ordering::Relaxed) < limit;
        // The contact's comes first, so what is over it doesn't use up the owner's.
        let allowed = under(
            self.count(("private", owner, sender)),
            CONTACT_CHECKS_PER_WINDOW,
        ) && under(self.count(("private", owner)), PRIVATE_CHECKS_PER_WINDOW);
        if !allowed {
            let who = ("private", owner, sender);
            self.refuse(who, Problem::OnePerson, QUIET_REFUSALS);
        }
        allowed
    }

    /// Counts one more for `who` this minute, and says whether it is within `limit`.
    fn within_minute(&self, who: impl Hash, limit: u32) -> bool {
        let count = self
            .minutes
            .get_with(self.key(who), || Arc::new(AtomicU32::new(0)));
        count.fetch_add(1, Ordering::Relaxed) < limit
    }

    /// Remembers for a minute that this person is no admin of the group.
    pub fn refuse_admin(&self, chat: i64, user: u64) {
        self.minutes
            .insert(self.key(("not admin", chat, user)), Arc::default());
    }

    pub fn refused_admin(&self, chat: i64, user: u64) -> bool {
        self.minutes
            .contains_key(&self.key(("not admin", chat, user)))
    }

    pub fn admit_press(&self, user: u64) -> bool {
        let allowed = self.within_minute(("press", user), PRESSES_PER_MINUTE);
        if !allowed {
            self.refuse_person(user);
        }
        allowed
    }

    /// Answers that check nothing, like /help or /quiz. In a group nobody is told about the limit.
    pub fn admit_fixed(&self, sender: u64, group: Option<i64>) -> Admission {
        self.see(sender);
        let own = self.within_minute(("fixed", sender), FIXED_ANSWERS_PER_MINUTE);
        let allowed = own
            && group.is_none_or(|chat| {
                self.within_minute(("group fixed", chat), FIXED_ANSWERS_PER_MINUTE)
            });
        if allowed {
            return Admission::Allowed;
        }
        match group {
            Some(chat) if own => self.refuse_group(chat),
            _ => self.refuse_person(sender),
        }
        if group.is_none() && self.within_minute(("told", sender), 1) {
            Admission::LimitReached
        } else {
            Admission::Silent
        }
    }

    /// Inline queries, which Telegram sends as the person types.
    pub fn admit_inline(&self, user: u64) -> bool {
        let count = self
            .checks
            .get_with(self.key(("inline", user)), || Arc::new(AtomicU32::new(0)));
        self.see(user);
        let allowed = count.fetch_add(1, Ordering::Relaxed) < INLINE_CHECKS_PER_WINDOW;
        if !allowed {
            self.refuse(("inline", user), Problem::OnePerson, QUIET_REFUSALS);
        }
        allowed
    }

    /// Big files take a scanner for a minute or more, so each person gets only a few.
    pub fn admit_big_file(&self, sender: u64) -> bool {
        let count = self
            .checks
            .get_with(self.key(("big", sender)), || Arc::new(AtomicU32::new(0)));
        let allowed = count.fetch_add(1, Ordering::Relaxed) < BIG_FILES_PER_WINDOW;
        if !allowed {
            self.refuse_person(sender);
        }
        allowed
    }

    /// Counts against the day's budget, and against this person's share of it, so nobody can use
    /// up everyone's.
    pub fn allow_model_call(&self, call: ModelCall, sender: u64) -> bool {
        let day = today();
        let own = self.shares.get_with(self.key((call, day, sender)), || {
            Arc::new(AtomicU32::new(0))
        });
        if own.fetch_add(1, Ordering::Relaxed) >= call.daily_limit() / SHARES_PER_BUDGET {
            return false;
        }
        if call != ModelCall::FileLookup
            && !self.under_day(("model calls", sender), MODEL_CALLS_PER_PERSON)
        {
            return false;
        }
        let calls = self
            .model_calls
            .get_with((call, day), || Arc::new(AtomicU32::new(0)));
        calls.fetch_add(1, Ordering::Relaxed) < call.daily_limit()
    }

    /// A call for a protected group's quiet check. Over a limit the rules check alone.
    pub fn allow_group_call(&self, call: ModelCall, chat: i64) -> bool {
        let under = |counts: &Cache<u64, Arc<AtomicU32>>, key: u64, limit: u32| {
            let count = counts.get_with(key, Arc::default);
            count.fetch_add(1, Ordering::Relaxed) < limit
        };
        let day = today();
        under(
            &self.shares,
            self.key(("group ai", day, chat)),
            ONE_GROUP_CALLS_PER_DAY,
        ) && under(&self.minutes, self.key("groups ai"), GROUP_CALLS_PER_MINUTE)
            && under(
                &self.shares,
                self.key(("groups ai", day)),
                GROUP_CALLS_PER_DAY,
            )
            && self.allow_model_call(call, self.key(("group", chat)))
    }

    /// A call to the paid backup AI, whose money is counted on its own.
    pub fn allow_backup_call(&self) -> bool {
        let under = |counts: &Cache<u64, Arc<AtomicU32>>, key: u64, limit: u32| {
            let count = counts.get_with(key, Arc::default);
            count.fetch_add(1, Ordering::Relaxed) < limit
        };
        under(
            &self.minutes,
            self.key("backup ai"),
            BACKUP_CALLS_PER_MINUTE,
        ) && under(
            &self.shares,
            self.key(("backup ai", today())),
            BACKUP_CALLS_PER_DAY,
        )
    }

    /// An answer to a question by the paid AI, apart from the calls that checks may need.
    pub fn allow_paid_answer(&self) -> bool {
        self.under_minute("paid answers", PAID_ANSWERS_PER_MINUTE)
            && self.under_day("paid answers", PAID_ANSWERS_PER_DAY)
    }

    /// Whether this person may ask AI another question now, and whether the paid one may answer.
    pub fn allow_question(&self, sender: u64) -> Option<bool> {
        let allowed = self.under_minute(("question", sender), QUESTIONS_PER_MINUTE)
            && self.allow_model_call(ModelCall::Chat, sender);
        allowed.then(|| self.under_day(("paid answer", sender), PAID_ANSWERS_PER_PERSON))
    }

    /// An answer to a question by Gemini, which checks need too.
    pub fn allow_free_answer(&self) -> bool {
        self.under_minute("free answers", FREE_ANSWERS_PER_MINUTE)
            && self.under_day("free answers", FREE_ANSWERS_PER_DAY)
    }

    fn under_minute(&self, what: impl Hash, limit: u32) -> bool {
        let minute = self.minutes.get_with(self.key(what), Arc::default);
        minute.fetch_add(1, Ordering::Relaxed) < limit
    }

    fn under_day(&self, what: impl Hash, limit: u32) -> bool {
        let day = self
            .shares
            .get_with(self.key((what, today())), Arc::default);
        day.fetch_add(1, Ordering::Relaxed) < limit
    }

    /// The last questions this person asked and their answers, oldest first.
    pub fn talk(&self, sender: u64) -> Arc<Vec<Turn>> {
        self.talks
            .get(&self.key(("talk", sender)))
            .unwrap_or_default()
    }

    pub fn add_turn(&self, sender: u64, question: &str, answer: &str) {
        let mut talk = self.talk(sender).to_vec();
        talk.push(Turn {
            question: question.into(),
            answer: answer.into(),
        });
        let old = talk.len().saturating_sub(TURNS_KEPT);
        talk.drain(..old);
        self.talks
            .insert(self.key(("talk", sender)), Arc::new(talk));
    }

    pub fn forget_talk(&self, sender: u64) {
        self.talks.invalidate(&self.key(("talk", sender)));
    }

    /// Keeps a suggestion until its sender taps Send or Cancel, and returns the id the buttons carry.
    pub fn draft(&self, of: impl Hash, text: &str) -> u64 {
        let id = self.key(("draft", of));
        self.drafts.insert(id, text.into());
        id
    }

    /// Only one tap gets it.
    pub fn take_draft(&self, id: u64) -> Option<Arc<str>> {
        self.drafts.remove(&id)
    }

    pub fn keep_draft(&self, id: u64, text: Arc<str>) {
        self.drafts.insert(id, text);
    }

    /// How many suggestions this person sent today, and everyone together.
    fn suggestions(&self, sender: u64) -> [(Arc<AtomicU32>, u32); 2] {
        let count = |key| self.shares.get_with(key, Arc::default);
        [
            (
                count(self.key(("suggestions", today(), sender))),
                SUGGESTIONS_PER_PERSON,
            ),
            (
                count(self.key(("suggestions", today()))),
                SUGGESTIONS_PER_DAY,
            ),
        ]
    }

    pub fn may_suggest(&self, sender: u64) -> bool {
        let mut counts = self.suggestions(sender).into_iter();
        counts.all(|(count, limit)| count.load(Ordering::Relaxed) < limit)
    }

    pub fn allow_suggestion(&self, sender: u64) -> bool {
        let allowed = self.may_suggest(sender);
        if allowed {
            for (count, _) in self.suggestions(sender) {
                count.fetch_add(1, Ordering::Relaxed);
            }
        }
        allowed
    }

    /// For one that couldn't be sent.
    pub fn give_back_suggestion(&self, sender: u64) {
        for (count, _) in self.suggestions(sender) {
            count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// For a program of at most `most` bytes, all of which count until it is known to be smaller.
    pub fn allow_program(&self, sender: u64, most: u64) -> Option<Allowance> {
        let day = today();
        let allowance = Allowance {
            received: AtomicU64::new(0),
            share: most,
            day: self.program_bytes.get_with(day, Arc::default),
        };
        let before = allowance.day.fetch_add(most, Ordering::Relaxed);
        if before + most > PROGRAM_BYTES_PER_DAY {
            return None;
        }
        let own = self
            .shares
            .get_with(self.key(("programs", day, sender)), Arc::default);
        (own.fetch_add(1, Ordering::Relaxed) < PROGRAMS_PER_DAY).then_some(allowance)
    }

    /// How much of each daily limit everyone together has used.
    pub fn used_today(&self) -> Vec<Use> {
        let day = today();
        let calls = [
            (ModelCall::Text, Daily::Text),
            (ModelCall::Screenshot, Daily::Screenshots),
            (ModelCall::Voice, Daily::Voice),
            (ModelCall::Page, Daily::Pages),
            (ModelCall::FileLookup, Daily::FileLookups),
            (ModelCall::Chat, Daily::Answers),
        ];
        let used = |count: Arc<AtomicU32>| count.load(Ordering::Relaxed).into();
        let calls = calls.map(|(call, daily)| Use {
            daily,
            used: self.model_calls.get(&(call, day)).map_or(0, used),
            limit: call.daily_limit().into(),
            next: 1,
        });
        let bytes = self.program_bytes.get(&day);
        let programs = Use {
            daily: Daily::Programs,
            used: bytes.map_or(0, |bytes| bytes.load(Ordering::Relaxed)),
            limit: PROGRAM_BYTES_PER_DAY,
            next: PROGRAM_BYTES.into(),
        };
        calls.into_iter().chain([programs]).collect()
    }

    /// Replies follow what the sender types, never what they forward, and default to Khmer.
    pub fn language(&self, sender: u64, typed: Option<Lang>) -> Lang {
        let key = self.key(("lang", sender));
        if let Some(lang) = typed {
            self.languages.insert(key, lang);
            return lang;
        }
        self.languages.get(&key).unwrap_or(Lang::Km)
    }

    /// Like `language`, but also saved, so it outlasts a restart. Only for people writing to
    /// the bot themselves: members of a protected group are never saved.
    pub async fn saved_language(
        &self,
        sender: u64,
        typed: Option<Lang>,
        store: Option<&Store>,
    ) -> Lang {
        let Some(store) = store else {
            return self.language(sender, typed);
        };
        let key = self.key(("lang", sender));
        let known = self.languages.get(&key);
        if let Some(lang) = typed {
            let unsaved = self.unsaved_languages.contains_key(&key) && !store.hung_lately();
            if known != Some(lang) || unsaved {
                match store.save_language(sender, lang).await {
                    Ok(()) => self.unsaved_languages.invalidate(&key),
                    Err(error) => {
                        tracing::warn!(%error, "could not save a language");
                        self.unsaved_languages.insert(key, ());
                    }
                }
            }
            self.languages.insert(key, lang);
            return lang;
        }
        if let Some(lang) = known {
            return lang;
        }
        let saved = match store.language(sender).await {
            Ok(saved) => saved,
            Err(error) => {
                tracing::warn!(%error, "could not read a saved language");
                return Lang::Km;
            }
        };
        // Remembered even when nothing was saved, so the next message doesn't ask again.
        let lang = saved.unwrap_or(Lang::Km);
        self.languages.insert(key, lang);
        lang
    }

    /// `/lang`: always saved, even when it matches what was already known.
    pub async fn set_language(
        &self,
        sender: u64,
        lang: Lang,
        store: Option<&Store>,
    ) -> anyhow::Result<()> {
        if let Some(store) = store {
            store.save_language(sender, lang).await?;
        }
        let key = self.key(("lang", sender));
        self.unsaved_languages.invalidate(&key);
        self.languages.insert(key, lang);
        Ok(())
    }

    pub fn forget_language(&self, sender: u64) {
        let key = self.key(("lang", sender));
        self.unsaved_languages.invalidate(&key);
        self.languages.invalidate(&key);
    }

    pub fn cached(&self, key: u64) -> Option<Arc<Reply>> {
        self.replies.get(&key)
    }

    pub fn store(&self, key: u64, reply: Arc<Reply>) {
        self.replies.insert(key, reply);
    }
}

fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() / 86_400)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn programs_have_a_limit_for_each_person_and_for_the_day() {
        const MB: u64 = 1024 * 1024;
        let guard = Guard::new();
        for _ in 0..PROGRAMS_PER_DAY {
            assert!(guard.allow_program(1, 60 * MB).is_some());
        }
        assert!(guard.allow_program(1, 60 * MB).is_none());

        // 85 files of 60 MB fit in the day while they are on their way.
        let running: Vec<_> = (10..110)
            .map_while(|person| guard.allow_program(person, 60 * MB))
            .collect();
        assert_eq!(running.len(), 85);
        for allowance in running {
            allowance.received.store(MB, Ordering::Relaxed);
        }
        // Only what arrived is counted: 85 MB, and then 83 whole files.
        let mut whole = 0;
        while let Some(allowance) = guard.allow_program(200 + whole, 60 * MB) {
            allowance.received.store(60 * MB, Ordering::Relaxed);
            whole += 1;
        }
        assert_eq!(whole, 83);
        assert!(guard.allow_program(500, 20 * MB).is_some());
    }

    #[test]
    fn a_group_message_is_warned_about_once() {
        let guard = Guard::new();
        assert!(guard.first_warning(-100, 5, false));
        assert!(!guard.first_warning(-100, 5, false));
        assert!(guard.first_warning(-100, 6, true));
        assert!(guard.first_warning(-200, 5, false));
        assert!(guard.first_warning(-100, 5, true));
        for (message, high) in [(5, true), (5, false), (6, false)] {
            assert!(!guard.first_warning(-100, message, high));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_check_is_waited_for_until_it_ends_fails_or_takes_too_long() {
        let guard = Guard::new();
        let waited = async || {
            let start = Instant::now();
            guard.until_done(1).await;
            start.elapsed().as_secs()
        };
        assert_eq!(waited().await, 0, "nothing runs");
        for (takes, panics, wait) in [(3, false, 3), (3, true, 3), (60, false, 10)] {
            let (checking, other) = (guard.running(1), guard.running(2));
            let check = tokio::spawn(async move {
                let _checking = checking;
                tokio::time::sleep(Duration::from_secs(takes)).await;
                assert!(!panics);
            });
            assert!(guard.is_running(1));
            assert_eq!(waited().await, wait, "{takes} s, panics: {panics}");
            assert_eq!(check.await.is_err(), panics);
            assert!(!guard.is_running(1) && guard.is_running(2));
            drop(other);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_warning_is_fresh_for_ten_minutes() {
        let guard = Guard::new();
        let checked = |words| {
            let check = checksen::analyzers::text::check(words);
            Arc::new(checksen::verdict::context(&[check], None, true).unwrap())
        };
        assert!(!guard.just_warned(1));
        guard.remember(1, checked("Send me the OTP code now"));
        assert!(guard.just_warned(1) && !guard.just_warned(2));
        tokio::time::advance(Duration::from_secs(9 * 60)).await;
        assert!(guard.just_warned(1));
        tokio::time::advance(Duration::from_secs(2 * 60)).await;
        assert!(!guard.just_warned(1) && guard.context(1).is_some());
        guard.remember(1, checked("See you at nine"));
        assert!(!guard.just_warned(1), "nothing was wrong");
    }

    #[test]
    fn busy_groups_go_unchecked_past_their_limit() {
        let guard = Guard::new();
        for _ in 0..GROUP_CHECKS_PER_WINDOW {
            assert!(guard.admit_group(-100));
        }
        assert!(!guard.admit_group(-100));
        assert!(guard.admit_group(-200));
        assert_eq!(guard.admit(-100i64 as u64), Admission::Allowed);
    }

    #[test]
    fn private_chats_have_a_limit_for_each_contact_and_for_the_owner() {
        let guard = Guard::new();
        for sender in 1..=5 {
            for _ in 0..200 {
                assert!(guard.admit_private(1, sender));
            }
            assert!(!guard.admit_private(1, sender), "{sender}");
        }
        assert!(!guard.admit_private(1, 6), "1,000 for the owner");
        assert!(guard.admit_private(2, 1));
        assert_eq!(guard.admit(1), Admission::Allowed);
    }

    #[test]
    fn a_high_risk_given_back_leaves_the_smaller_warnings_mark() {
        let guard = Guard::new();
        let (small, high) = (Warning::Suspicious, Warning::HighRisk);
        let claim = |kind| guard.claim_warning(1, 2, "message", kind, false);
        assert!(claim(small).is_some());
        guard.give_back(claim(high).unwrap());
        assert!(claim(small).is_none());
        assert!(claim(high).is_some());
        assert!(claim(high).is_none() && claim(small).is_none());
        let other = |kind| guard.claim_warning(1, 3, "another", kind, false);
        assert!(other(high).is_some());
        assert!(other(small).is_none(), "it was High risk already");
    }

    #[test]
    fn a_smaller_warning_given_back_never_follows_a_high_risk_one() {
        let guard = Guard::new();
        let (small, high) = (Warning::Suspicious, Warning::HighRisk);
        let claim = |kind| guard.claim_warning(1, 2, "message", kind, false);
        let smaller = claim(small).unwrap();
        let bigger = claim(high).unwrap();
        guard.give_back(smaller);
        assert!(claim(small).is_none());
        guard.give_back(bigger);
        assert!(claim(small).is_some(), "neither was sent");
    }

    /// How often one of several threads claiming the same new key at the same moment was first.
    fn times_first(rounds: u64, claim: impl Fn(u64) -> bool + Sync) -> usize {
        const THREADS: usize = 8;
        let start = std::sync::Barrier::new(THREADS);
        let race = || {
            let round = |round: &u64| {
                start.wait();
                claim(*round)
            };
            (0..rounds).filter(round).count()
        };
        std::thread::scope(|scope| {
            let racing: Vec<_> = (0..THREADS).map(|_| scope.spawn(race)).collect();
            racing.into_iter().map(|one| one.join().unwrap()).sum()
        })
    }

    #[test]
    fn only_one_of_several_checks_at_once_is_the_first() {
        const ROUNDS: u64 = 3_000;
        let guard = Guard::new();
        let group = |round| guard.first_warning(-100, round as i32, false);
        assert_eq!(times_first(ROUNDS, group), ROUNDS as usize);
        let private = |round| {
            let claim = guard.claim_warning(1, round, round, Warning::Suspicious, false);
            claim.is_some()
        };
        assert_eq!(times_first(ROUNDS, private), ROUNDS as usize);
        let guest = |round: u64| guard.first_guest_query(&round.to_string());
        assert_eq!(times_first(ROUNDS, guest), ROUNDS as usize);
    }

    #[test]
    fn fixed_answers_are_limited_for_each_person_and_group() {
        let guard = Guard::new();
        for _ in 0..FIXED_ANSWERS_PER_MINUTE {
            assert_eq!(guard.admit_fixed(1, Some(-5)), Admission::Allowed);
        }
        assert_eq!(guard.admit_fixed(1, Some(-6)), Admission::Silent);
        assert_eq!(guard.admit_fixed(2, Some(-5)), Admission::Silent, "group");
        assert_eq!(guard.admit_fixed(2, Some(-6)), Admission::Allowed);
        assert_eq!(guard.admit_fixed(1, None), Admission::LimitReached);
        assert_eq!(guard.admit_fixed(1, None), Admission::Silent);
        assert_eq!(guard.admit(1), Admission::Allowed);
    }

    #[test]
    fn inline_checks_have_their_own_limit() {
        let guard = Guard::new();
        for _ in 0..INLINE_CHECKS_PER_WINDOW {
            assert!(guard.admit_inline(1));
        }
        assert!(!guard.admit_inline(1));
        assert!(guard.admit_inline(2));
        assert_eq!(guard.admit(1), Admission::Allowed);
    }

    #[test]
    fn limits_each_sender_and_notifies_once() {
        let guard = Guard::new();
        for _ in 0..CHECKS_PER_WINDOW {
            assert_eq!(guard.admit(1), Admission::Allowed);
        }
        assert_eq!(guard.admit(1), Admission::LimitReached);
        assert_eq!(guard.admit(1), Admission::Silent);
        assert_eq!(guard.admit(2), Admission::Allowed);
    }

    #[test]
    fn every_limit_counts_who_goes_over_it() {
        type Ask = fn(&Guard) -> bool;
        let over: [(u32, Ask); 8] = [
            (CHECKS_PER_WINDOW, |guard| {
                guard.admit(1) == Admission::Allowed
            }),
            (GROUP_CHECKS_PER_WINDOW, |guard| guard.admit_group(1)),
            (CONTACT_CHECKS_PER_WINDOW, |guard| guard.admit_private(1, 2)),
            (PRESSES_PER_MINUTE, |guard| guard.admit_press(1)),
            (FIXED_ANSWERS_PER_MINUTE, |guard| {
                guard.admit_fixed(1, None) == Admission::Allowed
            }),
            (FIXED_ANSWERS_PER_MINUTE, |guard| {
                // Someone else each time, so only the group is over its limit.
                let person = guard.seen.iter().count() as u64;
                guard.admit_fixed(person, Some(1)) == Admission::Allowed
            }),
            (INLINE_CHECKS_PER_WINDOW, |guard| guard.admit_inline(1)),
            (BIG_FILES_PER_WINDOW, |guard| guard.admit_big_file(1)),
        ];
        for (at, (limit, ask)) in over.into_iter().enumerate() {
            let guard = Guard::new();
            let refused = || -> Vec<u32> {
                let refusals = guard.refusals.iter();
                let times = refusals.map(|(_, times)| times.load(Ordering::Relaxed));
                times.collect()
            };
            assert!((0..limit).all(|_| ask(&guard)), "{at}");
            assert!(refused().is_empty(), "{at}");
            assert!(!(0..3).any(|_| ask(&guard)), "{at}");
            assert_eq!(refused(), [3], "{at}");
        }
    }

    #[test]
    fn model_calls_stop_at_the_daily_cap() {
        let guard = Guard::new();
        for call in 0..MODEL_CALLS_PER_DAY {
            assert!(guard.allow_model_call(ModelCall::Text, call.into()));
        }
        assert!(!guard.allow_model_call(ModelCall::Text, u64::MAX));
        assert!(guard.allow_model_call(ModelCall::Screenshot, u64::MAX));
    }

    #[test]
    fn groups_leave_most_model_calls_to_people_who_ask() {
        let guard = Guard::new();
        // The minute's limit is counted apart, so it is cleared between calls here.
        let allowed = |chat| {
            guard.minutes.invalidate_all();
            guard.allow_group_call(ModelCall::Text, chat)
        };
        let one = (0..500).filter(|_| allowed(-1)).count() as u32;
        assert_eq!(one, ONE_GROUP_CALLS_PER_DAY);
        let rest = (0..2_000).filter(|n| allowed(-2 - n % 20)).count() as u32;
        assert_eq!(one + rest, GROUP_CALLS_PER_DAY);
        assert!(guard.allow_model_call(ModelCall::Text, 7));

        let guard = Guard::new();
        let burst = (0..50)
            .filter(|chat| guard.allow_group_call(ModelCall::Screenshot, *chat))
            .count() as u32;
        assert_eq!(burst, GROUP_CALLS_PER_MINUTE);
    }

    #[test]
    fn one_person_cannot_use_up_the_day_for_everyone() {
        let guard = Guard::new();
        let kinds = [ModelCall::Text, ModelCall::Screenshot, ModelCall::Page];
        let all = (0..500).flat_map(|_| kinds);
        let allowed = all.filter(|&call| guard.allow_model_call(call, 9)).count();
        assert_eq!(allowed as u32, MODEL_CALLS_PER_PERSON);

        for call in [
            ModelCall::Text,
            ModelCall::Screenshot,
            ModelCall::Voice,
            ModelCall::Page,
            ModelCall::FileLookup,
        ] {
            let guard = Guard::new();
            let allowed = (0..call.daily_limit())
                .filter(|_| guard.allow_model_call(call, 1))
                .count() as u32;
            assert!(
                (1..=call.daily_limit() / 10).contains(&allowed),
                "{call:?} {allowed}"
            );
            assert!(guard.allow_model_call(call, 2), "{call:?}");
        }
    }

    #[test]
    fn the_backup_ai_has_a_limit_for_the_minute() {
        let guard = Guard::new();
        let allowed = (0..50).filter(|_| guard.allow_backup_call()).count();
        assert_eq!(allowed, 10);
    }

    #[test]
    fn answers_to_questions_never_use_up_what_checks_need() {
        let guard = Guard::new();
        let paid = (0..50).filter(|_| guard.allow_paid_answer()).count();
        assert_eq!(paid, 5);
        assert!(guard.allow_backup_call());
        let free = (0..50).filter(|_| guard.allow_free_answer()).count();
        assert_eq!(free, 5);
        assert!(guard.allow_model_call(ModelCall::Text, 1));
        let day = (0..500).filter(|_| guard.under_day("test", 100)).count();
        assert_eq!(day, 100);
    }

    #[test]
    fn one_person_asks_ai_a_few_times_a_minute_and_leaves_some_for_others() {
        let guard = Guard::new();
        let asked = (0..50).filter(|_| guard.allow_question(1).is_some());
        assert_eq!(asked.count(), 3);
        assert_eq!(guard.allow_question(2), Some(true));
        for _ in 0..PAID_ANSWERS_PER_PERSON {
            guard.under_day(("paid answer", 3_u64), PAID_ANSWERS_PER_PERSON);
        }
        assert_eq!(guard.allow_question(3), Some(false), "only the free one");
    }

    #[test]
    fn the_last_three_questions_are_remembered_until_forgotten() {
        let guard = Guard::new();
        assert!(guard.talk(1).is_empty());
        for asked in ["one", "two", "three", "four"] {
            guard.add_turn(1, asked, "answer");
        }
        let questions = |sender| -> Vec<String> {
            let talk = guard.talk(sender);
            talk.iter().map(|turn| turn.question.to_string()).collect()
        };
        assert_eq!(questions(1), ["two", "three", "four"]);
        assert!(questions(2).is_empty());
        guard.forget_talk(1);
        assert!(questions(1).is_empty());
    }

    #[test]
    fn big_files_have_their_own_smaller_limit() {
        let guard = Guard::new();
        let allowed = (0..CHECKS_PER_WINDOW)
            .filter(|_| guard.admit_big_file(1))
            .count();
        assert_eq!(allowed, 20);
        assert!(guard.admit_big_file(2));
    }

    #[test]
    fn typed_language_is_remembered() {
        let guard = Guard::new();
        assert_eq!(guard.language(1, None), Lang::Km);
        assert_eq!(guard.language(2, Some(Lang::En)), Lang::En);
        assert_eq!(guard.language(2, None), Lang::En);
        assert_eq!(guard.language(2, Some(Lang::Km)), Lang::Km);
        assert_eq!(guard.language(1, None), Lang::Km);
    }

    #[tokio::test]
    async fn without_a_database_the_language_stays_in_memory() {
        let guard = Guard::new();
        assert_eq!(
            guard.saved_language(1, Some(Lang::En), None).await,
            Lang::En
        );
        assert_eq!(guard.saved_language(1, None, None).await, Lang::En);
        guard.set_language(1, Lang::Km, None).await.unwrap();
        assert_eq!(guard.language(1, None), Lang::Km);
        guard.forget_language(1);
        guard.set_language(2, Lang::En, None).await.unwrap();
        assert_eq!(guard.saved_language(2, None, None).await, Lang::En);
        assert_eq!(guard.saved_language(1, None, None).await, Lang::Km);
    }

    #[tokio::test]
    async fn a_saved_language_outlasts_a_restart() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        let user = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        Guard::new()
            .set_language(user, Lang::En, Some(&store))
            .await
            .unwrap();
        let restarted = Guard::new();
        assert_eq!(
            restarted.saved_language(user, None, Some(&store)).await,
            Lang::En
        );
        restarted
            .saved_language(user, Some(Lang::Km), Some(&store))
            .await;
        assert_eq!(store.language(user).await.unwrap(), Some(Lang::Km));
        store.forget(user).await.unwrap();
    }

    /// Passes bytes on to the database until `hangs` is set, and then stays silent.
    pub async fn hanging_database(url: &str, hangs: tokio::sync::watch::Receiver<bool>) -> String {
        let mut url = url::Url::parse(url).unwrap();
        let database = (url.host_str().unwrap().to_owned(), url.port().unwrap());
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = proxy.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut near, _)) = proxy.accept().await {
                let (mut hangs, database) = (hangs.clone(), database.clone());
                tokio::spawn(async move {
                    let mut far = tokio::net::TcpStream::connect(database).await.unwrap();
                    let hung = async { hangs.wait_for(|hangs| *hangs).await.is_ok() };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut near, &mut far) => return,
                        _ = hung => {}
                    }
                    std::future::pending::<()>().await;
                });
            }
        });
        url.set_host(Some("127.0.0.1")).unwrap();
        url.set_port(Some(port)).unwrap();
        url.to_string()
    }

    #[tokio::test]
    async fn a_hanging_database_costs_little_and_is_asked_again() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let secret = "test-secret-that-is-at-least-32-bytes";
        let (hang, hangs) = tokio::sync::watch::channel(false);
        let proxied = hanging_database(&url, hangs).await;
        let hanging = Store::connect(&proxied, secret).await.unwrap();
        let store = Store::connect(&url, secret).await.unwrap();
        let user = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        store.save_language(user, Lang::En).await.unwrap();

        hang.send_replace(true);
        let guard = Guard::new();
        let start = std::time::Instant::now();
        let lang = guard.saved_language(user, None, Some(&hanging)).await;
        assert_eq!(lang, Lang::Km);
        assert!(start.elapsed() < Duration::from_secs(20));

        let lang = guard.saved_language(user, None, Some(&store)).await;
        assert_eq!(lang, Lang::En, "asked again");

        let start = std::time::Instant::now();
        let typed = guard.saved_language(user, Some(Lang::Km), Some(&hanging));
        assert_eq!(typed.await, Lang::Km);
        assert!(start.elapsed() < Duration::from_secs(20));
        let start = std::time::Instant::now();
        // Tried again when they write next, though the language is the same.
        store.save_language(user, Lang::En).await.unwrap();
        let typed = guard.saved_language(user, Some(Lang::Km), Some(&store));
        assert_eq!(typed.await, Lang::Km);
        assert_eq!(store.language(user).await.unwrap(), Some(Lang::Km));
        let chosen = guard.set_language(user, Lang::En, Some(&hanging));
        assert!(chosen.await.is_err(), "told that it wasn't saved");
        assert!(start.elapsed() < Duration::from_secs(20));
        store.forget(user).await.unwrap();
    }

    #[test]
    fn replies_round_trip() {
        let guard = Guard::new();
        let key = guard.key(("text", "hello"));
        assert!(guard.cached(key).is_none());
        guard.store(
            key,
            Arc::new(Reply {
                text: "reply".to_owned(),
                account: Some("sok@abaa".to_owned()),
                html: true,
                ..Reply::default()
            }),
        );
        let cached = guard.cached(key).unwrap();
        assert_eq!(cached.text, "reply");
        assert_eq!(cached.account.as_deref(), Some("sok@abaa"));
    }

    #[test]
    fn report_buttons_find_their_indicators() {
        let guard = Guard::new();
        let found = vec![Indicator::khqr_account("sok@abaa")];
        let id = guard.report_button(&found);
        assert_eq!(guard.reported_by_button(id).as_deref(), Some(&found));
        assert!(guard.reported_by_button(id.wrapping_add(1)).is_none());
    }

    #[test]
    fn keys_depend_on_every_part() {
        let guard = Guard::new();
        let visible = (
            "text",
            "Your account is locked",
            vec!["https://ababank.com/"],
        );
        let hidden = (
            "text",
            "Your account is locked",
            vec!["https://aba-verify.top/"],
        );
        assert_eq!(guard.key(&visible), guard.key(&visible));
        assert_ne!(guard.key(&visible), guard.key(&hidden));
    }
}
