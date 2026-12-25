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
use teloxide::RequestError;
use teloxide::prelude::*;
use teloxide::requests::{JsonRequest, Payload};
use teloxide::types::Chat;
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
const DAY: TimeDelta = TimeDelta::hours(24);
const MESSAGES_PER_HOUR: usize = 20;
/// Telegram takes 4,096; what doesn't fit is told a minute later.
const MAX_CHARS: usize = 3_500;
const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manner {
    /// Like `Lasts`, for what is tried again and again: over only once it goes well.
    Fails,
    /// Told, reminded of every hour, and told again when it's over.
    Lasts,
    /// Never over before a restart.
    Stays,
    /// Told once each time, since nothing is broken yet.
    Nears,
    /// Told at most once a day, so one busy post isn't told again and again.
    Crowd,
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
    ($($name:ident, $limit:literal, $manner:ident, $what:literal, $todo:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Problem { $($name,)* }

        const RULES: &[Rule] = &[$(Rule {
            problem: Problem::$name,
            limit: $limit,
            manner: Manner::$manner,
            what: $what,
            todo: $todo,
        },)*];
    };
}

problems! {
    Database, 5, Fails, "The database fails or hangs",
        "check that Postgres runs and that its disk isn't full.";
    Updates, 5, Fails, "Telegram gives no updates",
        "check the server's connection, and that no second bot runs with this token.";
    Replies, 10, Fails, "Replies can't be sent",
        "check the server's connection and the bot's log.";
    GuestRefused, 1, Stays, "Tags in other chats aren't answered, because Telegram refused them at the start",
        "restart the bot when Telegram works.";
    Panic, 1, Lasts, "A check crashed; the bot goes on",
        "find \"panicked at\" in the bot's log, which has the place in the code.";
    Downloads, 5, Fails, "Files sent to the bot can't be downloaded",
        "check the Bot API server and its disk.";
    Inspection, 3, Fails, "Looking into files or pictures fails",
        "find \"failed\" in the bot's log; someone may be sending broken files.";
    ClamAv, 3, Fails, "ClamAV fails",
        "check that clamav-daemon runs and has enough memory.";
    Model, 5, Fails, "The AI (Gemini or Claude) fails",
        "check its key, quota and status page. The rules still work.";
    VirusTotal, 5, Fails, "VirusTotal fails", "check its key, quota and status page.";
    MalwareBazaar, 5, Fails, "MalwareBazaar fails", "check the abuse.ch key and status page.";
    SafeBrowsing, 5, Fails, "Google Safe Browsing fails", "check its key and quota.";
    UrlHaus, 5, Fails, "URLhaus fails", "check the abuse.ch key and status page.";
    TextNear, 1, Nears, "AI checks of text are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    TextUsedUp, 1, Lasts, "AI checks of text are used up for today",
        "wait until 7:00 AM. The rules still work.";
    ScreenshotsNear, 1, Nears, "AI readings of pictures are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    ScreenshotsUsedUp, 1, Lasts, "AI readings of pictures are used up for today",
        "wait until 7:00 AM. QR codes are still checked.";
    VoiceNear, 1, Nears, "AI readings of voice messages are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    VoiceUsedUp, 1, Lasts, "AI readings of voice messages are used up for today",
        "wait until 7:00 AM.";
    PagesNear, 1, Nears, "AI readings of web pages are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    PagesUsedUp, 1, Lasts, "AI readings of web pages are used up for today",
        "wait until 7:00 AM. Links are still checked.";
    FileLookupsNear, 1, Nears, "VirusTotal lookups are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    FileLookupsUsedUp, 1, Lasts, "VirusTotal lookups are used up for today",
        "wait until 7:00 AM. Files are still inspected.";
    ProgramsNear, 1, Nears, "Downloads of apps behind links are at 80% of today's limit",
        "nothing yet; look at /alerts later today.";
    ProgramsUsedUp, 1, Lasts, "Downloads of apps behind links are used up for today",
        "wait until 7:00 AM. Links are still checked.";
    SystemDisk, 1, Lasts, "The server's disk is almost full",
        "delete old logs and builds, or make the disk bigger.";
    FilesDisk, 1, Lasts, "The disk for files people send is almost full",
        "check that the bot can delete files in the Bot API server's folder.";
    Memory, 3, Lasts, "The server is almost out of memory",
        "see what uses it, and restart that.";
    OnePerson, 1, Lasts, "One person or more keeps going over a limit",
        "nothing, if the bot still answers others; they get no answers for now.";
    OneGroup, 1, Lasts, "One group or more keeps going over a limit",
        "nothing, if the bot still answers others; it may just be a busy group.";
    NewPeople, 500, Crowd, "Unusually many new people",
        "look for a post about the bot, and at today's limits with /alerts.";
    Tags, 300, Crowd, "Unusually many tags in other chats",
        "look for a post about the bot, and at today's limits with /alerts.";
    NewGroups, 50, Crowd, "Unusually many new groups",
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
#[derive(Debug, Default)]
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
    /// When the team last heard that it's on; kept for a day after a crowd.
    told: Option<DateTime<Utc>>,
}

impl State {
    fn look(&mut self, rule: &Rule, noted: [u64; 2], now: DateTime<Utc>) {
        let [failed, well] = [noted[0] - self.seen[0], noted[1] - self.seen[1]];
        self.seen = noted;
        if failed + well > 0 {
            let at = now;
            self.recent.push_back(Minute { at, failed, well });
        }
        let tried = rule.manner == Manner::Fails;
        while self
            .recent
            .front()
            .is_some_and(|old| now - old.at >= WINDOW)
            && (!tried || self.recent.iter().any(|minute| minute.well > 0))
        {
            self.recent.pop_front();
        }
        let sum: u64 = self.recent.iter().map(|minute| minute.failed).sum();
        let is_on = match tried {
            true => self.fails(rule.limit),
            false => sum >= rule.limit,
        };
        let crowd = rule.manner == Manner::Crowd;
        let Some(spell) = &mut self.spell else {
            let told_today = crowd && self.told.is_some_and(|told| now - told < DAY);
            if is_on && !told_today {
                self.told = None;
                let first = self.recent.iter().find(|minute| minute.failed > 0);
                self.spell = first.map(|first| Spell {
                    from: first.at,
                    last: now,
                    times: sum,
                    over: None,
                });
            }
            return;
        };
        if failed > 0 {
            spell.times += failed;
            spell.last = now;
        }
        let over = match rule.manner {
            Manner::Fails | Manner::Lasts | Manner::Nears => sum == 0,
            Manner::Stays => false,
            Manner::Crowd => !is_on,
        };
        if crowd {
            spell.times = sum;
        }
        spell.over = over.then(|| spell.over.unwrap_or(now));
        // Nobody needs to hear the end of what they never heard of, or of what ended long ago.
        let untold = self.told.is_none() || matches!(rule.manner, Manner::Nears | Manner::Crowd);
        if spell.over.is_some_and(|over| untold || now - over >= HOUR) {
            self.spell = None;
            self.told.take_if(|_| !crowd);
        }
    }

    /// Enough failures among all the tries, or in 3 minutes in a row, however far apart.
    fn fails(&self, limit: u64) -> bool {
        let sum = |of: fn(&Minute) -> u64| self.recent.iter().map(of).sum::<u64>();
        let (failed, well) = (sum(|minute| minute.failed), sum(|minute| minute.well));
        let lately = self.recent.iter().rev();
        let in_a_row = lately.take_while(|minute| minute.well == 0).count();
        failed >= limit && failed * 4 >= well || in_a_row >= 3
    }

    fn news(&self, rule: &'static Rule, now: DateTime<Utc>) -> Option<News> {
        let spell = self.spell.as_ref()?;
        let told = self.told;
        // Nobody may have tried what failed an hour ago.
        let reminds = match rule.manner {
            Manner::Fails | Manner::Lasts => told.is_some_and(|told| spell.last > told),
            Manner::Stays => true,
            Manner::Nears | Manner::Crowd => false,
        };
        match told {
            None => Some(News::New(rule)),
            Some(_) if spell.over.is_some() => Some(News::Over(rule)),
            Some(told) if reminds && now - told >= HOUR => Some(News::Still(rule)),
            Some(_) => None,
        }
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
    /// The messages of the last hour.
    sent: VecDeque<DateTime<Utc>>,
    held: Option<DateTime<Utc>>,
}

impl Watch {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            started: now,
            say_started: true,
            say_moved: false,
            states: std::array::from_fn(|_| State::default()),
            sent: VecDeque::new(),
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
            News::New(rule) if matches!(rule.manner, Manner::Nears | Manner::Crowd) => {
                ("🟠 ", rule)
            }
            News::New(rule) => ("🔴 ", rule),
            News::Still(rule) => ("🔴 Still: ", rule),
            News::Over(rule) => ("🟢 Working again: ", rule),
        };
        let Some(spell) = &self.states[rule.problem as usize].spell else {
            return String::new();
        };
        let (what, todo) = (rule.what, rule.todo);
        let (from, last) = (clock(spell.from, now), clock(spell.last, now));
        let often = times(spell.times);
        match news {
            News::Over(_) => {
                format!(
                    "{sign}{what}\nFrom {from} to {last}, {often}. Not once in the 10 minutes since."
                )
            }
            _ if rule.manner == Manner::Crowd => {
                format!("{sign}{what}\n{} in 10 minutes.\nDo: {todo}", spell.times)
            }
            _ => format!("{sign}{what}\nSince {from}, {often}.\nDo: {todo}"),
        }
    }

    /// After a message that may have arrived.
    fn sent(&mut self, news: &[News], now: DateTime<Utc>) {
        match news {
            [News::Held] => self.held = Some(now),
            _ => self.sent.push_back(now),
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
                    (state.spell, state.told) = (None, None);
                }
                News::Held => {}
            }
        }
    }

    fn status(&self, daily: &[Use], now: DateTime<Utc>) -> String {
        let mut text = format!("CheckSen runs since {}.\n", clock(self.started, now));
        let states = self.states.iter().zip(RULES);
        let wrong: Vec<String> = states
            .filter_map(|(state, rule)| {
                let spell = state.spell.as_ref().filter(|spell| spell.over.is_none())?;
                let (from, often) = (clock(spell.from, now), times(spell.times));
                Some(format!("\n🔴 {}, since {from}, {often}", rule.what))
            })
            .collect();
        text += match wrong.is_empty() {
            true => "\nNothing is wrong now.",
            false => "\nWrong now:",
        };
        text.extend(wrong);
        text += "\n\nUsed today, until 7:00 AM:";
        for today in daily {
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

fn times(times: u64) -> String {
    match times {
        1 => "once".to_owned(),
        times => format!("{times} times"),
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

#[derive(PartialEq, Eq)]
enum Sent {
    Yes,
    Maybe,
    No,
}

pub struct Alerts {
    /// 0 without one.
    group: AtomicI64,
    /// The group has another id than the setting.
    moved: AtomicBool,
    is_private: AtomicBool,
    watch: Mutex<Watch>,
}

impl Alerts {
    pub fn new(group: Option<ChatId>, now: DateTime<Utc>) -> Self {
        Self {
            group: AtomicI64::new(group.map_or(0, |group| group.0)),
            moved: AtomicBool::new(false),
            is_private: AtomicBool::new(false),
            watch: Mutex::new(Watch::new(now)),
        }
    }

    pub fn is_team(&self, chat: ChatId) -> bool {
        self.group.load(Ordering::Relaxed) == chat.0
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
            self.watch().say_moved = true;
        }
    }

    /// False when alerts would go where others can read them; a doubt is settled before the first.
    pub async fn may_start(&self, bot: &Bot) -> bool {
        let group = ChatId(self.group.load(Ordering::Relaxed));
        let answer = tokio::time::timeout(SEND_LIMIT, is_private_group(bot, group)).await;
        match answer {
            Ok(Ok(is_private)) => {
                self.is_private.store(is_private, Ordering::Relaxed);
                is_private
            }
            Ok(Err(RequestError::MigrateToChatId(to))) => {
                self.migrate(group, to);
                true
            }
            _ => true,
        }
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
            watch.look(counts, now);
            watch.news(now)
        };
        let Some((text, news)) = news else {
            return;
        };
        if !self.is_private.load(Ordering::Relaxed) {
            self.may_start(bot).await;
        }
        let sent = match self.is_private.load(Ordering::Relaxed) {
            true => self.send(bot, text).await,
            false => Sent::No,
        };
        // Not counted as a reply that can't be sent, which would make an alert of its own.
        if sent != Sent::Yes {
            tracing::warn!("could not send an alert; trying again in a minute");
        }
        let mut watch = self.watch();
        if sent != Sent::No {
            watch.sent(&news, now);
        }
        if sent == Sent::Yes {
            watch.told(&news, now);
        }
    }

    async fn send(&self, bot: &Bot, text: String) -> Sent {
        let group = ChatId(self.group.load(Ordering::Relaxed));
        let sending = bot.send_message(group, text).into_future();
        match tokio::time::timeout(SEND_LIMIT, sending).await {
            Ok(Ok(_)) => Sent::Yes,
            Ok(Err(RequestError::MigrateToChatId(to))) => {
                self.migrate(group, to);
                Sent::No
            }
            Ok(Err(RequestError::Network(error))) if !error.is_connect() => Sent::Maybe,
            Ok(Err(RequestError::InvalidJson { .. })) | Err(_) => Sent::Maybe,
            Ok(Err(_)) => Sent::No,
        }
    }

    /// For a reviewer's `/alerts` in a group: how things are, or the id to put in the setting.
    pub fn answer(&self, chat: ChatId, readings: &Readings, now: DateTime<Utc>) -> String {
        let set = format!("set TEAM_GROUP={chat} and restart the bot.");
        if !self.is_team(chat) {
            return format!("To get alerts in this group, {set}");
        }
        let status = self.watch().status(&readings.daily, now);
        match self.moved.load(Ordering::Relaxed) {
            true => format!("{status}\n\nThis group has a new id: {set}"),
            false => status,
        }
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

/// Its errors are fixed words, since Telegram's hold the address, which has the token.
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
            ensure!(
                is_private,
                "TEAM_GROUP must be a private group; nothing was sent"
            );
            tracing::info!("told the team that the bot is down");
            Ok(())
        }
        Err(_) | Ok(Err(RequestError::Network(_))) if local_server => bail!(
            "the local Bot API server doesn't answer, and Telegram's own doesn't know a bot that uses one; nothing was sent"
        ),
        Err(_) | Ok(Err(RequestError::Network(_))) => {
            bail!("Telegram doesn't answer; nothing was sent")
        }
        Ok(Err(_)) => bail!("Telegram refused the alert; is the bot in the group?"),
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
            assert_eq!(team.minute(&[(rule.problem, limit - 1)]), None);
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
        let status = team.watch.status(&[], team.now);
        assert!(
            status.contains("The AI (Gemini or Claude) fails"),
            "{status}"
        );
        team.counts.add_well(Problem::Model, 1);
        assert!(team.minute(&[]).unwrap().contains("again"));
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
        assert!(over.starts_with("🟢 Working again: The database"), "{over}");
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
        let status = team.watch.status(&[], team.now);
        assert_eq!(
            status,
            "CheckSen runs since 3:30 PM.\n\nWrong now:\n🔴 The database fails or hangs, since 3:31 PM, 5 times\n\nUsed today, until 7:00 AM:"
        );
        team.minutes(10, &[]);
        assert!(
            team.watch
                .status(&[], team.now)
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
        let mut told = vec![team.minute(&all).unwrap()];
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
        assert!(hour.concat().contains(RULES[20].what), "{hour:?}");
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
    fn a_limit_near_its_end_is_told_once_a_day() {
        let mut team = Team::new();
        let near = [(Problem::VoiceNear, 1)];
        let told = team.minutes(300, &near);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(team.minutes(60, &[]).is_empty());
        assert_eq!(team.minutes(300, &near).len(), 1);
    }

    #[test]
    fn a_crowd_is_told_at_most_once_a_day() {
        let mut team = Team::new();
        let crowd = [(Problem::NewPeople, 60)];
        let told = team.minutes(12 * 60, &crowd);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("\n540 in 10 minutes."), "{}", told[0]);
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
