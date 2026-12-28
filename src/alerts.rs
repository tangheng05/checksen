//! Tells the team's private Telegram group when something breaks or someone attacks. An alert is
//! made only of the fixed words here, numbers and times, so nothing private can be in one.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use teloxide::prelude::*;
use teloxide::requests::{JsonRequest, Payload};
use teloxide::types::Chat;
use teloxide::{ApiError, RequestError};
use tokio::time::MissedTickBehavior;

use crate::env_var;

/// Refusals of one person in 10 minutes that count as an attack.
pub const PERSON_REFUSALS: u32 = 20;
/// The same for checks nobody asked for and inline queries, which a busy group or a long text
/// uses up quickly.
pub const QUIET_REFUSALS: u32 = 100;

pub const EVERY: Duration = Duration::from_secs(60);
const SEND_LIMIT: Duration = Duration::from_secs(20);
/// How long failures count together, and how long without any means that it's over.
const WINDOW: TimeDelta = TimeDelta::minutes(10);
/// Between reminders, and how long old news is still worth telling.
const HOUR: TimeDelta = TimeDelta::hours(1);
const MESSAGES_PER_HOUR: usize = 20;
/// Telegram takes 4,096; what doesn't fit is told a minute later.
const MAX_CHARS: usize = 3_500;
/// Minutes to wait after each message in a row that may have arrived.
const PAUSES: [i64; 4] = [1, 2, 5, 10];
const GIB: u64 = 1024 * 1024 * 1024;

/// The words are for when it's over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manner {
    /// Tried again and again, so it's over only once it goes well. Reminded of every hour.
    Fails(&'static str),
    /// The same for what is only noted while it's on.
    Lasts(&'static str),
    /// Never over before a restart.
    Stays,
    /// Told once a day, which ends at midnight UTC like the limits.
    Today,
    /// Told at most once in this many hours, and not when it's over.
    Every(i64),
}

struct Rule {
    problem: Problem,
    /// How many in 10 minutes make an alert. What is tried must also fail a fifth of the time.
    limit: u64,
    manner: Manner,
    what: &'static str,
    todo: &'static str,
}

macro_rules! problems {
    ($($name:ident, $limit:literal, $manner:expr, $what:literal, $todo:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Problem { $($name,)* }

        const RULES: &[Rule] = &[$(Rule {
            problem: Problem::$name,
            limit: $limit,
            manner: $manner,
            what: $what,
            todo: $todo,
        },)*];
    };
}

use Manner::{Every, Fails, Lasts, Stays, Today};

problems! {
    Database, 5, Fails("The database works again"), "The database fails or hangs",
        "check that Postgres runs and that its disk isn't full.";
    DatabaseDown, 5, Fails("The database answers again"), "The database doesn't answer",
        "check that Postgres runs and that its disk isn't full.";
    Updates, 3, Fails("Telegram gives updates again"), "Telegram gives no updates",
        "check the server's connection, and that no second bot runs with this token.";
    Replies, 10, Fails("Replies are sent again"), "Replies can't be sent",
        "check the server's connection and the bot's log.";
    GuestRefused, 1, Stays, "Tags in other chats aren't answered, because Telegram refused them at the start",
        "restart the bot when Telegram works.";
    Panic, 1, Lasts("No more checks crashed"), "A check crashed; the bot goes on",
        "find \"panicked at\" in the bot's log, which has the place in the code.";
    Downloads, 5, Fails("Files can be downloaded again"), "Files sent to the bot can't be downloaded",
        "check the Bot API server and its disk.";
    Inspection, 3, Fails("Files and pictures can be looked into again"), "Looking into files or pictures fails",
        "find \"failed\" in the bot's log; someone may be sending broken files.";
    ClamAv, 3, Fails("ClamAV works again"), "ClamAV fails",
        "check that clamav-daemon runs and has enough memory.";
    Model, 5, Fails("The AI works again"), "The AI (Gemini or Claude) fails",
        "check its key, quota and status page. The rules still work.";
    Answers, 5, Fails("AI answers to questions work again"), "AI answers to questions fail",
        "check the backup AI's key and status page. Questions get the fixed answers.";
    AnswersMoney, 1, Every(24), "The money for AI answers to questions is used up for this month",
        "wait until next month. Gemini still answers some, and checks still have money.";
    BackupMoney, 1, Every(24), "The backup AI's money for this month is used up",
        "wait until next month. The first AI and the rules still work.";
    VirusTotal, 5, Fails("VirusTotal works again"), "VirusTotal fails",
        "check its key, quota and status page.";
    MalwareBazaar, 5, Fails("MalwareBazaar works again"), "MalwareBazaar fails",
        "check the abuse.ch key and status page.";
    SafeBrowsing, 5, Fails("Google Safe Browsing works again"), "Google Safe Browsing fails",
        "check its key and quota.";
    UrlHaus, 5, Fails("URLhaus works again"), "URLhaus fails",
        "check the abuse.ch key and status page.";
    TextNear, 1, Today, "AI checks of text are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    TextUsedUp, 1, Today, "AI checks of text are used up for today",
        "wait until 7:00 AM. The rules still work.";
    ScreenshotsNear, 1, Today, "AI readings of pictures are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    ScreenshotsUsedUp, 1, Today, "AI readings of pictures are used up for today",
        "wait until 7:00 AM. QR codes are still checked.";
    VoiceNear, 1, Today, "AI readings of voice messages are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    VoiceUsedUp, 1, Today, "AI readings of voice messages are used up for today",
        "wait until 7:00 AM.";
    PagesNear, 1, Today, "AI readings of web pages are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    PagesUsedUp, 1, Today, "AI readings of web pages are used up for today",
        "wait until 7:00 AM. Links are still checked.";
    AnswersNear, 1, Today, "AI answers to questions are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    AnswersUsedUp, 1, Today, "AI answers to questions are used up for today",
        "wait until 7:00 AM. Questions get the fixed answers.";
    FileLookupsNear, 1, Today, "VirusTotal lookups are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    FileLookupsUsedUp, 1, Today, "VirusTotal lookups are used up for today",
        "wait until 7:00 AM. Files are still inspected.";
    ProgramsNear, 1, Today, "Downloads of apps behind links are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    ProgramsUsedUp, 1, Today, "Downloads of apps behind links are used up for today",
        "wait until 7:00 AM. Links are still checked.";
    SystemDisk, 1, Lasts("The server's disk has room again"), "The server's disk is almost full",
        "delete old logs and builds, or make the disk bigger.";
    FilesDisk, 1, Lasts("The disk for files people send has room again"), "The disk for files people send is almost full",
        "check that the bot can delete files in the Bot API server's folder.";
    Memory, 3, Lasts("The server has enough memory again"), "The server is almost out of memory",
        "see what uses it, and restart that.";
    OnePerson, 1, Every(6), "One person or more keeps going over a limit",
        "nothing, if the bot still answers others; they get no answers for now.";
    OneGroup, 1, Every(6), "One group or more keeps going over a limit",
        "nothing, if the bot still answers others; it may just be a busy group.";
    NewPeople, 500, Every(24), "Unusually many new people",
        "look for a post about the bot, and at today's limits with /alerts.";
    Tags, 300, Every(24), "Unusually many tags in other chats",
        "look for a post about the bot, and at today's limits with /alerts.";
    NewGroups, 50, Every(24), "Unusually many new groups",
        "look for a post about the bot; if there is none, someone may be adding it to spam groups.";
}

/// How often each problem was noted since the start, and how often the same thing went well.
pub struct Counts {
    failed: [AtomicU64; RULES.len()],
    well: [AtomicU64; RULES.len()],
}

pub static COUNTS: Counts = Counts::new();

impl Counts {
    #[expect(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            failed: [const { AtomicU64::new(0) }; RULES.len()],
            well: [const { AtomicU64::new(0) }; RULES.len()],
        }
    }

    pub fn add(&self, problem: Problem, times: u32) {
        self.failed[problem as usize].fetch_add(times.into(), Ordering::Relaxed);
    }

    pub fn add_well(&self, problem: Problem, times: u32) {
        self.well[problem as usize].fetch_add(times.into(), Ordering::Relaxed);
    }

    pub fn of(&self, problem: Problem) -> u64 {
        self.failed[problem as usize].load(Ordering::Relaxed)
    }

    fn well(&self, problem: Problem) -> u64 {
        self.well[problem as usize].load(Ordering::Relaxed)
    }
}

/// Only counts, so failing code can call it anywhere, even while it panics.
pub fn note(problem: Problem) {
    COUNTS.add(problem, 1);
}

pub fn add(problem: Problem, times: u32) {
    COUNTS.add(problem, times);
}

/// Notes how something that is tried again and again went.
pub fn tried(problem: Problem, went_well: bool) {
    match went_well {
        true => COUNTS.add_well(problem, 1),
        false => note(problem),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Daily {
    Text,
    Screenshots,
    Voice,
    Pages,
    FileLookups,
    Answers,
    /// In bytes.
    Programs,
}

impl Daily {
    fn problems(self) -> (Problem, Problem) {
        match self {
            Self::Text => (Problem::TextNear, Problem::TextUsedUp),
            Self::Screenshots => (Problem::ScreenshotsNear, Problem::ScreenshotsUsedUp),
            Self::Voice => (Problem::VoiceNear, Problem::VoiceUsedUp),
            Self::Pages => (Problem::PagesNear, Problem::PagesUsedUp),
            Self::FileLookups => (Problem::FileLookupsNear, Problem::FileLookupsUsedUp),
            Self::Answers => (Problem::AnswersNear, Problem::AnswersUsedUp),
            Self::Programs => (Problem::ProgramsNear, Problem::ProgramsUsedUp),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Text => "AI, text",
            Self::Screenshots => "AI, pictures",
            Self::Voice => "AI, voice messages",
            Self::Pages => "AI, web pages",
            Self::FileLookups => "VirusTotal",
            Self::Answers => "AI, answers",
            Self::Programs => "Apps behind links, MB",
        }
    }
}

/// How much of a daily limit is gone today.
#[derive(Debug, Clone, Copy)]
pub struct Use {
    pub daily: Daily,
    pub used: u64,
    pub limit: u64,
    /// The most one more may take.
    pub next: u64,
}

impl Use {
    fn problem(&self) -> Option<Problem> {
        let (near, used_up) = self.daily.problems();
        if self.used + self.next > self.limit {
            Some(used_up)
        } else if self.used * 10 >= self.limit * 8 {
            Some(near)
        } else {
            None
        }
    }
}

/// What is left of a disk or of memory, in bytes.
#[derive(Debug, Clone, Copy)]
pub struct Space {
    pub free: u64,
    pub total: u64,
}

impl Space {
    pub fn of_disk(path: &Path) -> Option<Self> {
        let disk = rustix::fs::statvfs(path).ok()?;
        Some(Self {
            free: disk.f_bavail.saturating_mul(disk.f_frsize),
            total: disk.f_blocks.saturating_mul(disk.f_frsize),
        })
    }

    /// `None` anywhere but on Linux.
    pub fn of_memory() -> Option<Self> {
        Self::in_meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?)
    }

    fn in_meminfo(info: &str) -> Option<Self> {
        let kib = |name| {
            let line = info.lines().find_map(|line| line.strip_prefix(name))?;
            line.split_whitespace().next()?.parse::<u64>().ok()
        };
        Some(Self {
            free: kib("MemAvailable:")? * 1024,
            total: kib("MemTotal:")? * 1024,
        })
    }

    fn under_a_tenth(&self) -> bool {
        self.free < self.total / 10
    }

    /// A folder kept in memory can be smaller than the 2 GB a disk should have free.
    fn is_low_disk(&self) -> bool {
        self.under_a_tenth() || self.total >= 4 * GIB && self.free < 2 * GIB
    }
}

/// What can be low without anything failing yet.
#[derive(Debug, Clone, Default)]
pub struct Readings {
    pub daily: Vec<Use>,
    pub system_disk: Option<Space>,
    pub files_disk: Option<Space>,
    pub memory: Option<Space>,
}

impl Readings {
    /// Noted every minute while it's low, like something that keeps failing.
    fn note(&self, counts: &Counts) {
        let low = |space: Option<Space>, is_low: fn(&Space) -> bool, problem| {
            space.filter(is_low).map(|_| problem)
        };
        let spaces = [
            low(self.system_disk, Space::is_low_disk, Problem::SystemDisk),
            low(self.files_disk, Space::is_low_disk, Problem::FilesDisk),
            low(self.memory, Space::under_a_tenth, Problem::Memory),
        ];
        let used = self.daily.iter().map(Use::problem);
        for problem in spaces.into_iter().chain(used).flatten() {
            counts.add(problem, 1);
        }
    }
}

/// One time that a problem lasted.
struct Spell {
    from: DateTime<Utc>,
    last: DateTime<Utc>,
    times: u64,
    over: Option<DateTime<Utc>>,
}

/// A minute in which something was noted.
struct Minute {
    at: DateTime<Utc>,
    failed: u64,
    well: u64,
}

#[derive(Default)]
struct State {
    seen: [u64; 2],
    /// The last 10 minutes, and older failures that nothing went well after.
    recent: VecDeque<Minute>,
    spell: Option<Spell>,
    /// When the team last heard that it's on.
    told: Option<DateTime<Utc>>,
}

impl State {
    fn look(&mut self, rule: &Rule, noted: [u64; 2], now: DateTime<Utc>) {
        let [failed, well] = [noted[0] - self.seen[0], noted[1] - self.seen[1]];
        self.seen = noted;
        // Yesterday's last minutes say nothing about today.
        if rule.manner == Today {
            self.recent.clear();
        }
        if failed + well > 0 {
            let at = now;
            self.recent.push_back(Minute { at, failed, well });
        }
        let tried = matches!(rule.manner, Fails(_));
        while let Some(oldest) = self.recent.front()
            && now - oldest.at >= WINDOW
            && (!tried || self.recent.iter().any(|minute| minute.well > 0))
        {
            self.recent.pop_front();
        }
        let sum: u64 = self.recent.iter().map(|minute| minute.failed).sum();
        let reached = match tried {
            true => self.fails(rule, self.spell.is_some()),
            false => sum >= rule.limit,
        };
        let Some(spell) = &mut self.spell else {
            let first = self.recent.iter().find(|minute| minute.failed > 0);
            self.spell = first.filter(|_| reached).map(|first| Spell {
                from: first.at,
                last: now,
                times: sum,
                over: None,
            });
            return;
        };
        let is_on = match rule.manner {
            Lasts(_) => sum > 0,
            Stays => true,
            Fails(_) | Today | Every(_) => reached,
        };
        if failed > 0 {
            spell.last = now;
        }
        spell.times = match rule.manner {
            Every(_) => spell.times.max(sum),
            _ => spell.times + failed,
        };
        spell.over = (!is_on).then(|| spell.over.unwrap_or(now));
        // Nobody needs to hear of what ended long ago, or the end of what has no words for it.
        let told = self.told.is_some_and(|told| told >= spell.from);
        let done = match rule.manner {
            Today => told || spell.last.date_naive() != now.date_naive(),
            Every(_) => told,
            _ => false,
        };
        if spell.over.is_some_and(|over| done || now - over >= HOUR) {
            self.spell = None;
        }
    }

    /// Enough failures among all the tries, or in 3 minutes in a row, however far apart. Once it's
    /// `on`, any number is enough.
    fn fails(&self, rule: &Rule, on: bool) -> bool {
        let sum = |of: fn(&Minute) -> u64| self.recent.iter().map(of).sum::<u64>();
        let (failed, well) = (sum(|minute| minute.failed), sum(|minute| minute.well));
        let times = match rule.problem {
            // Asked again at once, so even a short outage fails many times.
            Problem::Updates => sum(|minute| minute.failed.min(1)),
            _ => failed,
        };
        let lately = self.recent.iter().rev();
        let in_a_row = lately.take_while(|minute| minute.well == 0).count();
        let enough = times >= if on { 1 } else { rule.limit };
        enough && failed * 4 >= well || in_a_row >= 3
    }

    fn news(&self, rule: &'static Rule, now: DateTime<Utc>) -> Option<News> {
        let spell = self.spell.as_ref()?;
        let told = self.told.filter(|told| *told >= spell.from);
        let heard = |lately: &dyn Fn(DateTime<Utc>) -> bool| self.told.is_some_and(lately);
        // Told as past if it stays that way.
        let went_well = || self.recent.back().is_some_and(|last| last.failed == 0);
        let (news, is_due) = match (rule.manner, told) {
            (Today, _) => {
                let today = |told: DateTime<Utc>| told.date_naive() == now.date_naive();
                (News::New(rule), !heard(&today))
            }
            (Every(hours), _) => {
                let lately = |told| now - told < TimeDelta::hours(hours);
                (News::New(rule), !heard(&lately))
            }
            _ if spell.over.is_some() => (News::Over(rule), true),
            (_, None) => (News::New(rule), !went_well()),
            // Nobody may have tried what failed an hour ago.
            (manner, Some(told)) => (
                News::Still(rule),
                now - told >= HOUR && (manner == Stays || spell.last > told),
            ),
        };
        is_due.then_some(news)
    }
}

#[derive(Clone, Copy)]
enum News {
    Started,
    Moved,
    New(&'static Rule),
    Still(&'static Rule),
    Over(&'static Rule),
    Held,
}

/// What is wrong, and what the team was told of it.
struct Watch {
    started: DateTime<Utc>,
    say_started: bool,
    say_moved: bool,
    states: [State; RULES.len()],
    readings: Readings,
    /// The messages of the last hour.
    sent: VecDeque<DateTime<Utc>>,
    /// Messages in a row that may or may not have arrived, and when to try again.
    unsure: usize,
    /// Why the last one couldn't be sent, which the log says only once.
    why_unsent: Option<&'static str>,
    wait_until: DateTime<Utc>,
    held: Option<DateTime<Utc>>,
}

impl Watch {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            started: now,
            say_started: true,
            say_moved: false,
            states: std::array::from_fn(|_| State::default()),
            readings: Readings::default(),
            sent: VecDeque::new(),
            unsure: 0,
            why_unsent: None,
            wait_until: now,
            held: None,
        }
    }

    fn look(&mut self, counts: &Counts, now: DateTime<Utc>) {
        for (state, rule) in self.states.iter_mut().zip(RULES) {
            let noted = [counts.of(rule.problem), counts.well(rule.problem)];
            state.look(rule, noted, now);
        }
        self.say_started &= now - self.started < HOUR;
        self.sent.retain(|at| now - *at < HOUR);
        self.held.take_if(|at| now - *at >= HOUR);
    }

    /// The next message, and what the team knows once it has it.
    fn news(&self, now: DateTime<Utc>) -> Option<(String, Vec<News>)> {
        let mut news = Vec::new();
        news.extend(self.say_started.then_some(News::Started));
        news.extend(self.say_moved.then_some(News::Moved));
        let states = self.states.iter().zip(RULES);
        let mut problems: Vec<News> = states
            .filter_map(|(state, rule)| state.news(rule, now))
            .collect();
        problems.sort_by_key(|news| match news {
            News::New(_) => 0,
            News::Still(_) => 1,
            _ => 2,
        });
        news.extend(problems);
        if !news.is_empty() && self.sent.len() >= MESSAGES_PER_HOUR {
            news = vec![News::Held];
            if self.held.is_some() {
                return None;
            }
        }
        let mut text = String::new();
        let mut told = Vec::new();
        for item in news {
            let part = self.words(item, now);
            if !text.is_empty() {
                if text.len() + part.len() > MAX_CHARS {
                    break;
                }
                text += "\n\n";
            }
            text += &part;
            told.push(item);
        }
        (!told.is_empty()).then_some((text, told))
    }

    fn words(&self, news: News, now: DateTime<Utc>) -> String {
        let (sign, rule) = match news {
            News::Started => {
                let at = clock(self.started, now);
                return format!(
                    "ℹ️ CheckSen started at {at}\nDo: if nobody restarted it, it stopped by itself, so read its log."
                );
            }
            News::Moved => {
                return "ℹ️ Telegram gave this group a new id\nDo: send /alerts here, and put the id it shows in TEAM_GROUP."
                    .to_owned();
            }
            News::Held => {
                return format!(
                    "⏸ More is wrong, but {MESSAGES_PER_HOUR} messages were sent in the last hour\nDo: send /alerts here to see everything."
                );
            }
            News::New(rule) if matches!(rule.manner, Today | Every(_)) => ("🟠 ", rule),
            News::New(rule) => ("🔴 ", rule),
            News::Still(rule) => ("🔴 Still: ", rule),
            News::Over(rule) => ("🟢 ", rule),
        };
        let Some(spell) = &self.states[rule.problem as usize].spell else {
            return String::new();
        };
        let (what, todo) = (rule.what, rule.todo);
        let (from, last) = (clock(spell.from, now), clock(spell.last, now));
        let much = self.how_much(rule, spell);
        match (news, rule.manner) {
            (News::Over(_), Fails(end) | Lasts(end)) => {
                format!("{sign}{end}\nFrom {from} to {last}{much}.")
            }
            _ => format!("{sign}{what}\nSince {from}{much}.\nDo: {todo}"),
        }
    }

    fn how_much(&self, rule: &Rule, spell: &Spell) -> String {
        let space = match rule.problem {
            Problem::SystemDisk => self.readings.system_disk,
            Problem::FilesDisk => self.readings.files_disk,
            Problem::Memory => self.readings.memory,
            _ => None,
        };
        if let Some(space) = space {
            let [free, total] = [space.free, space.total].map(|bytes| bytes as f64 / GIB as f64);
            return format!(", {free:.1} of {total:.1} GB is free");
        }
        match (rule.manner, spell.times) {
            (Today, _) => String::new(),
            (Every(_), times) => format!(", up to {times} in 10 minutes"),
            (_, 1) => ", once".to_owned(),
            (_, times) => format!(", {times} times"),
        }
    }

    /// After a message that may have arrived.
    fn sent(&mut self, news: &[News], now: DateTime<Utc>) {
        match news {
            [News::Held] => self.held = Some(now),
            _ => self.sent.push_back(now),
        }
    }

    /// The team may get the same message again, so not every minute.
    fn pause(&mut self, unsure: bool, now: DateTime<Utc>) {
        if unsure {
            let minutes = PAUSES[self.unsure.min(PAUSES.len() - 1)];
            self.wait_until = now + TimeDelta::minutes(minutes);
            self.unsure += 1;
        } else {
            self.unsure = 0;
        }
    }

    /// After a message that did arrive.
    fn told(&mut self, news: &[News], now: DateTime<Utc>) {
        for news in news {
            match news {
                News::Started => self.say_started = false,
                News::Moved => self.say_moved = false,
                News::New(rule) | News::Still(rule) => {
                    self.states[rule.problem as usize].told = Some(now);
                }
                News::Over(rule) => {
                    let state = &mut self.states[rule.problem as usize];
                    state.spell = None;
                }
                News::Held => {}
            }
        }
    }

    fn status(&self, now: DateTime<Utc>) -> String {
        let mut text = format!("CheckSen runs since {}.\n", clock(self.started, now));
        let states = self.states.iter().zip(RULES);
        let wrong: Vec<String> = states
            .filter_map(|(state, rule)| {
                let spell = state.spell.as_ref().filter(|spell| spell.over.is_none())?;
                let (from, much) = (clock(spell.from, now), self.how_much(rule, spell));
                Some(format!("\n🔴 {}, since {from}{much}", rule.what))
            })
            .collect();
        text += match wrong.is_empty() {
            true => "\nNothing is wrong now.",
            false => "\nWrong now:",
        };
        text.extend(wrong);
        text += "\n\nUsed today, until 7:00 AM and since the start:";
        for today in &self.readings.daily {
            let unit = match today.daily {
                Daily::Programs => 1024 * 1024,
                _ => 1,
            };
            let (used, limit) = (today.used.min(today.limit) / unit, today.limit / unit);
            text += &format!("\n{}: {used} of {limit}", today.daily.name());
        }
        text
    }
}

/// Cambodia's time, with the date when it isn't today's.
fn clock(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let [at, now] = [at, now].map(|time| time + TimeDelta::hours(7));
    let format = match at.date_naive() == now.date_naive() {
        true => "%-I:%M %p",
        false => "%b %-d, %-I:%M %p",
    };
    at.format(format).to_string()
}

#[derive(Serialize)]
struct GetChat {
    chat_id: ChatId,
}

impl Payload for GetChat {
    // Not teloxide's own answer, which needs fields that an older server leaves out.
    type Output = Chat;
    const NAME: &'static str = "GetChat";
}

/// Whether a chat is a group nobody can find by a name.
async fn is_private_group(bot: &Bot, group: ChatId) -> Result<bool, RequestError> {
    let chat = JsonRequest::new(bot.clone(), GetChat { chat_id: group }).await?;
    Ok((chat.is_group() || chat.is_supergroup()) && chat.username().is_none())
}

struct Unsent {
    why: &'static str,
    may_have_arrived: bool,
}

impl Unsent {
    fn because(why: &'static str) -> Self {
        Self {
            why,
            may_have_arrived: false,
        }
    }
}

pub struct Alerts {
    /// 0 without one.
    group: AtomicI64,
    /// The group has another id than the setting.
    moved: AtomicBool,
    /// When Telegram last said whether the group is private, and what.
    privacy: Mutex<Option<(DateTime<Utc>, bool)>>,
    watch: Mutex<Watch>,
}

impl Alerts {
    pub fn new(group: Option<ChatId>, now: DateTime<Utc>) -> Self {
        Self {
            group: AtomicI64::new(group.map_or(0, |group| group.0)),
            moved: AtomicBool::new(false),
            privacy: Mutex::default(),
            watch: Mutex::new(Watch::new(now)),
        }
    }

    pub fn is_team(&self, chat: ChatId) -> bool {
        self.group.load(Ordering::Relaxed) == chat.0
    }

    pub fn has_team(&self) -> bool {
        self.group.load(Ordering::Relaxed) != 0
    }

    /// The team's group for something other than an alert, if Telegram says now that it's private.
    pub async fn private_group(&self, bot: &Bot) -> Option<ChatId> {
        // The first try may only learn the group's new id.
        for _ in 0..2 {
            if !self.has_team() {
                return None;
            }
            *self.privacy() = None;
            if let Ok(is_private) = self.is_private(bot, Utc::now()).await {
                let group = ChatId(self.group.load(Ordering::Relaxed));
                return is_private.then_some(group);
            }
        }
        None
    }

    /// A group gets a new id when it becomes a supergroup.
    pub fn migrate(&self, from: ChatId, to: ChatId) {
        let order = Ordering::Relaxed;
        if self
            .group
            .compare_exchange(from.0, to.0, order, order)
            .is_ok()
        {
            self.moved.store(true, order);
            *self.privacy() = None;
            self.watch().say_moved = true;
        }
    }

    /// False when others can read the group, which is then like any other. A doubt is settled
    /// before the first alert.
    pub async fn may_start(&self, bot: &Bot, now: DateTime<Utc>) -> bool {
        let is_public = matches!(self.is_private(bot, now).await, Ok(false));
        if is_public {
            tracing::warn!("{NOT_PRIVATE}, so no alerts are sent");
            self.group.store(0, Ordering::Relaxed);
        }
        !is_public
    }

    /// Asks Telegram once an hour, since a group can become public later.
    async fn is_private(&self, bot: &Bot, now: DateTime<Utc>) -> Result<bool, &'static str> {
        let known = *self.privacy();
        if let Some((asked, is_private)) = known
            && now - asked < HOUR
        {
            return Ok(is_private);
        }
        let group = ChatId(self.group.load(Ordering::Relaxed));
        match tokio::time::timeout(SEND_LIMIT, is_private_group(bot, group)).await {
            Ok(Ok(is_private)) => {
                *self.privacy() = Some((now, is_private));
                Ok(is_private)
            }
            Ok(Err(error)) => Err(self.learn(group, &error)),
            Err(_) => Err(NO_ANSWER),
        }
    }

    /// Takes a new id from an error, and says in fixed words what is wrong.
    fn learn(&self, group: ChatId, error: &RequestError) -> &'static str {
        if let RequestError::MigrateToChatId(to) = error {
            self.migrate(group, *to);
        }
        why_not(error)
    }

    /// Looks once a minute, and first after a minute, so a bot that keeps crashing isn't told of.
    pub async fn keep_watch(&self, bot: Bot, readings: impl Fn() -> Readings) {
        let mut every = tokio::time::interval(EVERY);
        every.set_missed_tick_behavior(MissedTickBehavior::Delay);
        every.tick().await;
        loop {
            every.tick().await;
            self.look(&bot, &COUNTS, &readings(), Utc::now()).await;
        }
    }

    pub async fn look(&self, bot: &Bot, counts: &Counts, readings: &Readings, now: DateTime<Utc>) {
        readings.note(counts);
        let news = {
            let mut watch = self.watch();
            watch.readings = readings.clone();
            watch.look(counts, now);
            watch.news(now).filter(|_| now >= watch.wait_until)
        };
        let Some((text, news)) = news else {
            return;
        };
        let sent = match self.is_private(bot, now).await {
            Ok(true) => self.send(bot, text).await,
            Ok(false) => Err(Unsent::because(NOT_PRIVATE)),
            Err(why) => Err(Unsent::because(why)),
        };
        let mut watch = self.watch();
        let may_have_arrived = match sent {
            Ok(()) => {
                watch.why_unsent = None;
                watch.pause(false, now);
                watch.told(&news, now);
                true
            }
            // Not counted as a reply that can't be sent, which would make an alert of its own.
            Err(Unsent {
                why,
                may_have_arrived,
            }) => {
                if watch.why_unsent.replace(why) != Some(why) {
                    tracing::warn!("could not send an alert, and will try again: {why}");
                }
                watch.pause(may_have_arrived, now);
                may_have_arrived
            }
        };
        if may_have_arrived {
            watch.sent(&news, now);
        }
    }

    async fn send(&self, bot: &Bot, text: String) -> Result<(), Unsent> {
        let group = ChatId(self.group.load(Ordering::Relaxed));
        let sending = bot.send_message(group, text).into_future();
        let error = match tokio::time::timeout(SEND_LIMIT, sending).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(error)) => error,
            Err(_) => {
                return Err(Unsent {
                    why: NO_ANSWER,
                    may_have_arrived: true,
                });
            }
        };
        Err(Unsent {
            why: self.learn(group, &error),
            may_have_arrived: match &error {
                RequestError::Network(error) => !error.is_connect(),
                error => matches!(error, RequestError::InvalidJson { .. }),
            },
        })
    }

    /// For a reviewer's `/alerts` in a group: how things are, or the id to put in the setting.
    pub fn answer(&self, chat: ChatId, readings: &Readings, now: DateTime<Utc>) -> String {
        let set = format!("set TEAM_GROUP={chat} and restart the bot.");
        if !self.is_team(chat) {
            return format!("To get alerts in this group, {set}");
        }
        let status = {
            let mut watch = self.watch();
            watch.readings = readings.clone();
            watch.status(now)
        };
        match self.moved.load(Ordering::Relaxed) {
            true => format!("{status}\n\nThis group has a new id: {set}"),
            false => status,
        }
    }

    fn privacy(&self) -> MutexGuard<'_, Option<(DateTime<Utc>, bool)>> {
        self.privacy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn watch(&self) -> MutexGuard<'_, Watch> {
        self.watch.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `TEAM_GROUP`, the chat id of the team's private group.
pub fn group_from_env() -> anyhow::Result<Option<ChatId>> {
    let group = env_var("TEAM_GROUP");
    group.map(|group| parse_group(&group)).transpose()
}

fn parse_group(group: &str) -> anyhow::Result<ChatId> {
    let id = group.trim().parse().ok().filter(|id| *id < 0);
    let id = id.context("TEAM_GROUP must be a group's chat id, which starts with -")?;
    Ok(ChatId(id))
}

const NO_ANSWER: &str = "Telegram doesn't answer";
const NOT_PRIVATE: &str = "TEAM_GROUP is not a private group";

/// In fixed words, since Telegram's can hold the address, which has the token.
fn why_not(error: &RequestError) -> &'static str {
    use ApiError::{BotKicked, BotKickedFromSupergroup, ChatNotFound, InvalidToken, Unknown};
    match error {
        RequestError::Network(_) => NO_ANSWER,
        RequestError::RetryAfter(_) => "Telegram asks the bot to slow down",
        RequestError::MigrateToChatId(_) => "the team's group has a new id",
        RequestError::Api(InvalidToken) => "TELOXIDE_TOKEN is wrong",
        RequestError::Api(ChatNotFound) => {
            "TEAM_GROUP is a wrong id, or the bot was never in that group"
        }
        RequestError::Api(BotKicked | BotKickedFromSupergroup) => NOT_THERE,
        RequestError::Api(Unknown(words))
            if words.starts_with("Forbidden") || words.contains("not enough rights") =>
        {
            NOT_THERE
        }
        _ => "Telegram refused it",
    }
}

const NOT_THERE: &str = "the bot isn't in the group, or may not write there";
const DOWN: &str = "🔴 CheckSen stopped by itself\nDo: if no message says that it started again, read its log on the server, then start it.";

/// `checksen --down`, for when the bot can't say it itself.
pub async fn say_down_from_env() -> anyhow::Result<()> {
    let Some(group) = group_from_env()? else {
        tracing::info!("TEAM_GROUP is not set, so nobody is told that the bot is down");
        return Ok(());
    };
    let token = env_var("TELOXIDE_TOKEN").context("set TELOXIDE_TOKEN (see .env.example)")?;
    let api_url = env_var("TELEGRAM_API_URL");
    let bot = Bot::new(token);
    let bot = match &api_url {
        Some(url) => bot.set_api_url(url.parse().context("TELEGRAM_API_URL is not a valid URL")?),
        None => bot,
    };
    say_down(&bot, group, api_url.is_some()).await
}

pub async fn say_down(bot: &Bot, group: ChatId, local_server: bool) -> anyhow::Result<()> {
    let tell = async |group| {
        if !is_private_group(bot, group).await? {
            return Ok(false);
        }
        bot.send_message(group, DOWN).await.map(|_| true)
    };
    let told = async {
        match tell(group).await {
            Err(RequestError::MigrateToChatId(to)) => tell(to).await,
            told => told,
        }
    };
    let told = tokio::time::timeout(SEND_LIMIT, told).await;
    match told {
        Ok(Ok(is_private)) => {
            ensure!(is_private, "{NOT_PRIVATE}; nothing was sent");
            tracing::info!("told the team that the bot is down");
            Ok(())
        }
        Err(_) | Ok(Err(RequestError::Network(_))) if local_server => bail!(
            "the local Bot API server doesn't answer, and Telegram's own doesn't know a bot that uses one; nothing was sent"
        ),
        Err(_) => bail!("{NO_ANSWER}; nothing was sent"),
        Ok(Err(error)) => bail!("{}; nothing was sent", why_not(&error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A team that gets every message, one minute at a time.
    struct Team {
        watch: Watch,
        counts: Counts,
        now: DateTime<Utc>,
    }

    impl Team {
        /// Has already heard that the bot started, at 3:30 PM.
        fn new() -> Self {
            let now = "2026-12-25T08:30:00Z".parse().unwrap();
            let mut watch = Watch::new(now);
            watch.say_started = false;
            let counts = Counts::new();
            Self { watch, counts, now }
        }

        fn minute(&mut self, noted: &[(Problem, u32)]) -> Option<String> {
            self.now += TimeDelta::minutes(1);
            for (problem, times) in noted {
                self.counts.add(*problem, *times);
            }
            self.watch.look(&self.counts, self.now);
            let (text, news) = self.watch.news(self.now)?;
            self.watch.sent(&news, self.now);
            self.watch.told(&news, self.now);
            Some(text)
        }

        fn went_well(&mut self, problem: Problem, times: u32) {
            self.counts.add_well(problem, times);
            assert_eq!(self.minute(&[]), None);
        }

        fn minutes(&mut self, minutes: usize, noted: &[(Problem, u32)]) -> Vec<String> {
            let each = (0..minutes).filter_map(|_| self.minute(noted));
            each.collect()
        }
    }

    fn times_to_tell(rule: &Rule) -> u32 {
        rule.limit.try_into().unwrap()
    }

    #[test]
    fn each_problem_is_told_once_at_its_limit() {
        for (at, rule) in RULES.iter().enumerate() {
            assert_eq!(rule.problem as usize, at);
            let mut team = Team::new();
            let limit = times_to_tell(rule);
            if rule.problem == Problem::Updates {
                assert!(team.minutes(2, &[(rule.problem, limit)]).is_empty());
            } else {
                assert_eq!(team.minute(&[(rule.problem, limit - 1)]), None);
            }
            let told = team.minute(&[(rule.problem, 1)]).unwrap();
            assert!(
                told.contains(rule.what) && told.contains(rule.todo),
                "{told}"
            );
            assert!(team.minutes(9, &[]).is_empty(), "{}", rule.what);
        }
    }

    #[test]
    fn a_hiccup_is_no_alert() {
        let mut team = Team::new();
        for _ in 0..12 {
            assert_eq!(team.minute(&[(Problem::Database, 4)]), None);
            team.went_well(Problem::Database, 1);
            assert!(team.minutes(10, &[]).is_empty());
        }
    }

    #[test]
    fn on_a_quiet_day_three_failures_in_a_row_are_enough() {
        let mut team = Team::new();
        for _ in 0..2 {
            assert_eq!(team.minute(&[(Problem::Model, 1)]), None);
            assert!(team.minutes(120, &[]).is_empty());
        }
        let told = team.minute(&[(Problem::Model, 1)]).unwrap();
        assert!(told.contains("Since 3:31 PM, 3 times."), "{told}");

        let mut team = Team::new();
        for _ in 0..10 {
            assert!(team.minutes(2, &[(Problem::Model, 1)]).is_empty());
            team.went_well(Problem::Model, 1);
            assert!(team.minutes(30, &[]).is_empty());
        }
    }

    #[test]
    fn on_a_busy_day_a_fifth_of_the_tries_must_fail() {
        for (well, told) in [(21, false), (20, true)] {
            let mut team = Team::new();
            team.went_well(Problem::Database, well);
            let alert = team.minute(&[(Problem::Database, 5)]);
            assert_eq!(alert.is_some(), told, "{well}");
        }
    }

    #[test]
    fn what_nobody_tries_is_not_said_to_work_again() {
        let mut team = Team::new();
        assert!(team.minute(&[(Problem::Model, 5)]).is_some());
        assert!(team.minutes(300, &[]).is_empty());
        let status = team.watch.status(team.now);
        assert!(
            status.contains("The AI (Gemini or Claude) fails"),
            "{status}"
        );
        team.counts.add_well(Problem::Model, 1);
        assert!(team.minute(&[]).unwrap().contains("again"));
    }

    #[test]
    fn telegram_gone_for_a_moment_is_no_alert() {
        let mut team = Team::new();
        assert_eq!(team.minute(&[(Problem::Updates, 5)]), None);
        assert_eq!(team.minute(&[(Problem::Updates, 5)]), None);
        team.went_well(Problem::Updates, 1);
        assert!(team.minutes(30, &[]).is_empty());
        assert!(team.minutes(2, &[(Problem::Updates, 5)]).is_empty());
        assert!(team.minute(&[(Problem::Updates, 1)]).is_some());
    }

    #[test]
    fn a_daily_limit_is_told_once_a_day() {
        for problem in [Problem::VoiceNear, Problem::VoiceUsedUp] {
            let mut team = Team::new();
            let told = team.minutes(300, &[(problem, 1)]);
            assert_eq!(told.len(), 1, "{told:?}");
            assert!(told[0].contains("\nSince 3:31 PM.\nDo: "), "{}", told[0]);
            assert!(team.minutes(60, &[]).is_empty(), "no end");
            assert!(team.minutes(60, &[(problem, 1)]).is_empty(), "the same day");
            assert!(team.minutes(12 * 60, &[]).is_empty());
            assert_eq!(team.minutes(60, &[(problem, 1)]).len(), 1);
        }
    }

    #[test]
    fn a_new_day_starts_without_yesterdays_limits() {
        let used_up = [(Problem::VoiceUsedUp, 1)];
        // Until 6:59 AM, a minute before the limits start again.
        let mut team = Team::new();
        assert_eq!(team.minutes(929, &used_up).len(), 1);
        assert!(team.minutes(6, &[]).is_empty());
        let told = team.minutes(10, &used_up);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("Since 7:06 AM."), "{}", told[0]);

        // Used up while nothing could be sent, and no longer true when it can.
        let mut team = Team::new();
        team.now += TimeDelta::minutes(925);
        for _ in 0..4 {
            team.now += TimeDelta::minutes(1);
            team.counts.add(Problem::VoiceUsedUp, 1);
            team.watch.look(&team.counts, team.now);
        }
        assert!(team.minutes(30, &[]).is_empty());
    }

    #[test]
    fn a_busy_service_works_again_when_few_tries_fail() {
        let mut team = Team::new();
        assert_eq!(team.minutes(5, &[(Problem::Model, 10)]).len(), 1);
        let mut told = Vec::new();
        for _ in 0..60 {
            team.counts.add_well(Problem::Model, 100);
            told.extend(team.minute(&[(Problem::Model, 1)]));
        }
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].starts_with("🟢 The AI works again"), "{}", told[0]);
        // Three bad minutes after a thousand good tries are not over at once.
        let mut team = Team::new();
        team.went_well(Problem::Model, 1_000);
        let told = team.minutes(8, &[(Problem::Model, 1)]);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].starts_with("🔴 The AI"), "{}", told[0]);
    }

    #[test]
    fn a_flood_is_told_at_most_every_6_hours_and_has_no_end() {
        let mut team = Team::new();
        let flood = [(Problem::OnePerson, 7)];
        let told = team.minutes(6 * 60, &flood);
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(team.minutes(5 * 60, &flood).len(), 1);
        assert!(team.minutes(30, &[]).is_empty(), "no end");
        assert!(team.minutes(20, &flood).is_empty(), "too soon");
    }

    #[test]
    fn what_works_again_is_said_in_its_own_words() {
        for rule in RULES.iter().filter(|rule| rule.manner != Stays) {
            let mut team = Team::new();
            let limit = times_to_tell(rule);
            for _ in 0..3 {
                team.minute(&[(rule.problem, limit)]);
            }
            team.counts.add_well(rule.problem, 1);
            let told = team.minutes(59, &[]);
            let end = match rule.manner {
                Manner::Fails(end) | Manner::Lasts(end) => end,
                _ => {
                    assert!(told.is_empty(), "{told:?}");
                    continue;
                }
            };
            assert_eq!(told.len(), 1, "{told:?}");
            assert!(told[0].starts_with(&format!("🟢 {end}\n")), "{}", told[0]);
            assert!(!told[0].contains(rule.what), "{}", told[0]);
        }
    }

    #[test]
    fn a_full_disk_is_told_with_what_is_free() {
        let mut team = Team::new();
        let space = |free, total| Some(Space { free, total });
        team.watch.readings.system_disk = space(3 * GIB / 2, 40 * GIB);
        let told = team.minute(&[(Problem::SystemDisk, 1)]).unwrap();
        assert!(
            told.contains("\nSince 3:31 PM, 1.5 of 40.0 GB is free.\n"),
            "{told}"
        );
        team.watch.readings.system_disk = space(20 * GIB, 40 * GIB);
        let over = team.minutes(10, &[]).concat();
        assert!(over.contains(", 20.0 of 40.0 GB is free."), "{over}");
    }

    #[test]
    fn what_ended_before_it_could_be_told_is_told_once_as_past() {
        for problem in [Problem::Updates, Problem::Panic, Problem::NewPeople] {
            let mut team = Team::new();
            for minute in 0..14 {
                team.now += TimeDelta::minutes(1);
                if minute < 3 {
                    team.counts.add(problem, 500);
                } else {
                    team.counts.add_well(problem, 1);
                }
                team.watch.look(&team.counts, team.now);
            }
            let told = team.minutes(100, &[]);
            assert_eq!(told.len(), 1, "{told:?}");
            assert!(told[0].contains("3:3"), "{}", told[0]);
            assert!(!told[0].contains("🔴"), "{}", told[0]);
        }
        // Back after 5 minutes, it isn't said to be gone.
        let mut team = Team::new();
        for _ in 0..5 {
            team.now += TimeDelta::minutes(1);
            team.counts.add(Problem::Updates, 1);
            team.watch.look(&team.counts, team.now);
        }
        team.counts.add_well(Problem::Updates, 1);
        let told = team.minutes(60, &[]);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].starts_with("🟢 Telegram"), "{}", told[0]);
        assert!(
            told[0].contains("From 3:31 PM to 3:35 PM, 5 times."),
            "{}",
            told[0]
        );
    }

    #[test]
    fn a_lasting_problem_is_reminded_of_every_hour_and_then_works_again() {
        let mut team = Team::new();
        let told = team.minute(&[(Problem::Database, 5)]).unwrap();
        assert_eq!(
            told,
            "🔴 The database fails or hangs\nSince 3:31 PM, 5 times.\nDo: check that Postgres runs and that its disk isn't full."
        );
        assert!(team.minutes(59, &[(Problem::Database, 1)]).is_empty());
        let still = team.minute(&[(Problem::Database, 1)]).unwrap();
        assert!(still.starts_with("🔴 Still: The database"), "{still}");
        assert!(still.contains("Since 3:31 PM, 65 times."), "{still}");
        team.went_well(Problem::Database, 1);
        assert!(team.minutes(8, &[]).is_empty());
        let over = team.minute(&[]).unwrap();
        assert!(over.starts_with("🟢 The database works again\n"), "{over}");
        assert!(
            over.contains("From 3:31 PM to 4:31 PM, 65 times."),
            "{over}"
        );
        assert!(team.minutes(200, &[]).is_empty());
        assert!(team.minute(&[(Problem::Database, 5)]).is_some());
    }

    #[test]
    fn the_status_shows_what_is_wrong_now() {
        let mut team = Team::new();
        team.minute(&[(Problem::Database, 5)]);
        team.counts.add_well(Problem::Database, 1);
        let status = team.watch.status(team.now);
        assert_eq!(
            status,
            "CheckSen runs since 3:30 PM.\n\nWrong now:\n🔴 The database fails or hangs, since 3:31 PM, 5 times\n\nUsed today, until 7:00 AM and since the start:"
        );
        team.minutes(10, &[]);
        assert!(
            team.watch
                .status(team.now)
                .contains("Nothing is wrong now.")
        );
    }

    #[test]
    fn an_end_that_could_not_be_told_for_an_hour_is_dropped() {
        for (minutes, told) in [(30, true), (72, false)] {
            let mut team = Team::new();
            team.minute(&[(Problem::Panic, 1)]);
            for _ in 0..minutes {
                team.now += TimeDelta::minutes(1);
                team.watch.look(&team.counts, team.now);
            }
            assert_eq!(team.minute(&[]).is_some(), told, "{minutes}");
        }
    }

    #[test]
    fn problems_that_begin_together_are_one_message() {
        let mut team = Team::new();
        let told = team.minute(&[(Problem::Panic, 1), (Problem::ClamAv, 3)]);
        let told = told.unwrap();
        assert!(told.contains("A check crashed") && told.contains("ClamAV fails"));
        let all: Vec<_> = RULES
            .iter()
            .map(|rule| (rule.problem, times_to_tell(rule)))
            .collect();
        let mut team = Team::new();
        // The third minute is the first that counts for Telegram's updates.
        let mut told = team.minutes(3, &all);
        told.extend(team.minutes(5, &[]));
        assert!(told.len() > 1, "one message can't hold them all");
        assert!(told.iter().all(|text| text.len() <= MAX_CHARS));
        for rule in RULES {
            let parts = told.iter().filter(|text| text.contains(rule.what));
            assert_eq!(parts.count(), 1, "{}", rule.what);
        }
    }

    #[test]
    fn at_most_20_messages_an_hour_and_one_that_says_so() {
        let mut team = Team::new();
        // Each begins in its own minute, so each is a message.
        let begin = |rule: &Rule| (rule.problem, times_to_tell(rule));
        let mut told = Vec::new();
        for rule in &RULES[..25] {
            told.extend(team.minute(&[begin(rule)]));
        }
        assert_eq!(told.len(), 21);
        assert!(told[20].starts_with("⏸ More is wrong"), "{}", told[20]);
        let mut hour = team.minutes(35, &RULES[..25].iter().map(begin).collect::<Vec<_>>());
        assert!(hour.is_empty(), "{hour:?}");
        // What was held back is told once there is room.
        hour = team.minutes(5, &RULES[..25].iter().map(begin).collect::<Vec<_>>());
        assert!(hour.concat().contains(RULES[21].what), "{hour:?}");
    }

    #[test]
    fn a_limit_or_a_disk_that_is_low_is_told_from_its_numbers() {
        let counts = Counts::new();
        let use_of = |used, next| Use {
            daily: Daily::Text,
            used,
            limit: 100,
            next,
        };
        assert_eq!(use_of(79, 1).problem(), None);
        assert_eq!(use_of(80, 1).problem(), Some(Problem::TextNear));
        assert_eq!(use_of(99, 1).problem(), Some(Problem::TextNear));
        assert_eq!(use_of(100, 1).problem(), Some(Problem::TextUsedUp));
        assert_eq!(use_of(85, 20).problem(), Some(Problem::TextUsedUp));
        let space = |free, total| Some(Space { free, total });
        let readings = Readings {
            daily: vec![use_of(80, 1)],
            system_disk: space(GIB, 15 * GIB),
            files_disk: space(GIB / 2, GIB),
            memory: space(GIB / 20, GIB),
        };
        readings.note(&counts);
        let noted = |problem| counts.of(problem);
        assert_eq!(noted(Problem::TextNear), 1);
        assert_eq!(noted(Problem::SystemDisk), 1);
        assert_eq!(noted(Problem::FilesDisk), 0, "half of a small one is free");
        assert_eq!(noted(Problem::Memory), 1);
        assert!(!space(3 * GIB, 20 * GIB).unwrap().is_low_disk());
        assert!(space(GIB, 5 * GIB).unwrap().is_low_disk(), "under 2 GB");
        assert!(!space(GIB, 3 * GIB).unwrap().is_low_disk());
    }

    #[test]
    fn a_crowd_is_told_at_most_once_a_day() {
        let mut team = Team::new();
        let crowd = [(Problem::NewPeople, 60)];
        let told = team.minutes(12 * 60, &crowd);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(
            told[0].contains(", up to 540 in 10 minutes."),
            "{}",
            told[0]
        );
        assert!(team.minutes(60, &[(Problem::NewPeople, 40)]).is_empty());
        assert!(team.minutes(10 * 60, &crowd).is_empty());
        assert_eq!(team.minutes(3 * 60, &crowd).len(), 1);
    }

    #[test]
    fn refused_tags_stay_a_problem_until_a_restart() {
        let mut team = Team::new();
        assert!(team.minute(&[(Problem::GuestRefused, 1)]).is_some());
        let told = team.minutes(120, &[]);
        assert_eq!(told.len(), 2);
        assert!(told.iter().all(|told| told.starts_with("🔴 Still")));
    }

    #[test]
    fn the_start_is_told_with_its_time() {
        let mut team = Team::new();
        team.watch.say_started = true;
        let told = team.minute(&[]).unwrap();
        assert!(
            told.starts_with("ℹ️ CheckSen started at 3:30 PM\n"),
            "{told}"
        );
        assert!(team.minutes(200, &[]).is_empty());
    }

    #[test]
    fn times_are_cambodias_with_the_day_when_it_was_another() {
        let at = |time: &str| time.parse::<DateTime<Utc>>().unwrap();
        let started = at("2026-12-25T16:59:00Z");
        assert_eq!(clock(started, at("2026-12-25T16:59:30Z")), "11:59 PM");
        assert_eq!(
            clock(started, at("2026-12-25T17:00:00Z")),
            "Dec 25, 11:59 PM"
        );
    }

    #[test]
    fn free_memory_is_read_from_linux() {
        let info = "MemTotal:       2000 kB\nMemFree:  10 kB\nMemAvailable:    100 kB\n";
        let memory = Space::in_meminfo(info).unwrap();
        assert_eq!((memory.free, memory.total), (102_400, 2_048_000));
        assert!(memory.under_a_tenth());
        assert!(Space::in_meminfo("MemTotal: 2000 kB").is_none());
        let disk = Space::of_disk(Path::new("/")).unwrap();
        assert!(disk.free < disk.total);
    }

    #[test]
    fn the_group_is_an_id_and_the_setting_is_never_shown() {
        assert_eq!(parse_group("-1001").unwrap(), ChatId(-1001));
        for wrong in ["secret", "7", "@team", ""] {
            let error = format!("{:?}", parse_group(wrong).unwrap_err());
            assert!(error.contains("TEAM_GROUP") && !error.contains("secret"));
        }
    }
}
