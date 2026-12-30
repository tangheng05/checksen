mod admin;
mod banner;
mod bot;
mod community;
mod devices;
mod downloads;
mod errors;
mod family;
mod feedback;
mod guard;
mod guest;
mod guide;
mod inline;
mod language;
mod lines;
mod lists;
mod logs;
mod panics;
mod press;
mod private;
mod programs;
mod protect;
mod quiz;
mod reports;
mod share;
mod spending;
mod stats;
mod store;
mod suggest;
mod talk;
mod updates;
mod welcome;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use chrono::Utc;

use checksen::alerts::{self, Alerts};
use checksen::analyzers::abusech::AbuseCh;
use checksen::analyzers::link::{self, LinkChecker};
use checksen::analyzers::llm::anthropic::AnthropicClassifier;
use checksen::analyzers::llm::backup::{Backup, Spending, WithBackup};
use checksen::analyzers::llm::gemini::GeminiClassifier;
use checksen::analyzers::llm::writer::Writer;
use checksen::analyzers::llm::{Classifier, Transcriber};
use checksen::analyzers::reputation::SafeBrowsing;
use checksen::analyzers::scan::{ClamAv, VirusTotalClient};
use checksen::env_var;
use checksen::verdict;
use teloxide::RequestError;
use teloxide::dispatching::{DefaultKey, DispatcherBuilder, UpdateHandler};
use teloxide::prelude::*;
use teloxide::types::{BotCommand, BotCommandScope, Me, Recipient};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::MissedTickBehavior;
use tokio_util::task::TaskTracker;

const STOP_LIMIT: Duration = Duration::from_secs(20);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    logs::start();
    panics::hide_messages();
    if std::env::args().nth(1).as_deref() == Some("--down") {
        return alerts::say_down_from_env().await;
    }
    tracing::info!("starting CheckSen");

    let safe_browsing = SafeBrowsing::from_env(Duration::from_secs(3))?;
    if safe_browsing.is_none() {
        tracing::warn!(
            "SAFE_BROWSING_API_KEY is not set; links are not checked against Google Safe Browsing"
        );
    }
    let abusech = AbuseCh::from_env(Duration::from_secs(4))?.map(Arc::new);
    if abusech.is_none() {
        tracing::warn!(
            "ABUSECH_AUTH_KEY is not set; links and files are not looked up on URLhaus and MalwareBazaar"
        );
    }
    let links = Arc::new(
        LinkChecker::new()?
            .with_safe_browsing(safe_browsing)
            .with_abusech(abusech.clone()),
    );
    let offline_links = Arc::new(LinkChecker::offline()?);
    // A deployment that must keep messages away from any AI service sets AI_MODE=off.
    let ai_off = switch("AI_MODE", "on", "off")?;
    let (classifier, classifier_is_gemini) = match ai_off {
        true => (None, false),
        false => classifier_from_env(2)?,
    };
    let gemini = |timeout, attempts| -> anyhow::Result<Option<Arc<dyn Transcriber>>> {
        Ok(match ai_off {
            true => None,
            false => GeminiClassifier::from_env(timeout, attempts)?
                .map(|gemini| Arc::new(gemini) as Arc<dyn Transcriber>),
        })
    };
    let transcriber = gemini(Duration::from_secs(8), 3)?;
    // Two minutes of speech takes longer than a screenshot, so voice gets its own client.
    let listener = gemini(Duration::from_secs(30), 2)?;
    if transcriber.is_none() {
        tracing::warn!("no transcriber; photos are checked for QR codes only");
    }
    let gemini_paid = switch("GEMINI_PAID", "false", "true")?;
    let ai = |backed: bool| {
        if classifier.is_none() && transcriber.is_none() {
            verdict::Ai::Off
        } else if backed {
            verdict::Ai::Backed
        } else if (transcriber.is_some() || classifier_is_gemini) && !gemini_paid {
            verdict::Ai::Shared
        } else {
            verdict::Ai::Private
        }
    };
    let store = match env_var("DATABASE_URL") {
        Some(url) => {
            let secret = env_var("HASH_SECRET").context(
                "set HASH_SECRET (at least 32 random characters) when DATABASE_URL is set",
            )?;
            Some(Arc::new(store::Store::connect(&url, &secret).await?))
        }
        None => {
            tracing::warn!("DATABASE_URL is not set; KHQR report buttons are off");
            None
        }
    };

    let guard = Arc::new(guard::Guard::new());
    let backup = |chat| -> anyhow::Result<Option<Arc<Backup>>> {
        if ai_off {
            return Ok(None);
        }
        let spending = store.clone().map(|store| {
            let guard = guard.clone();
            Arc::new(spending::Monthly { store, guard, chat }) as Arc<dyn Spending>
        });
        Ok(Backup::from_env(spending)?.map(Arc::new))
    };
    let paid_writer = backup(true)?;
    let backup = backup(false)?;
    let backed = match backup {
        None => bot::Backed::default(),
        // The first AI is asked only once, so there is time left for the backup.
        Some(backup) => bot::Backed {
            classifier: classifier_from_env(1)?.0.map(|first| {
                let backup = backup.clone();
                Arc::new(WithBackup { first, backup }) as Arc<dyn Classifier>
            }),
            transcriber: gemini(Duration::from_secs(8), 1)?
                .map(|first| Arc::new(WithBackup { first, backup }) as Arc<dyn Transcriber>),
        },
    };
    let ai = ai(backed.classifier.is_some() || backed.transcriber.is_some());
    tracing::info!(?ai, "AI mode; /help and the privacy answer say the same");
    let writers = match ai {
        verdict::Ai::Off => talk::Writers::default(),
        _ => talk::Writers {
            paid: paid_writer.map(|backup| backup as Arc<dyn Writer>),
            free: GeminiClassifier::from_env(Duration::from_secs(8), 1)?
                .map(|gemini| Arc::new(gemini) as Arc<dyn Writer>),
            ..talk::Writers::default()
        },
    };

    if let Some(store) = store.clone() {
        tokio::spawn(purge_old(store));
    }
    let stats = Arc::new(stats::Stats::default());
    if let Some(store) = store.clone() {
        tokio::spawn(stats::keep_flushing(stats.clone(), store));
    }
    let alert_channel = stats::channel_from_env()?;
    let team = team_group(alerts::group_from_env(), &alert_channel)?;
    let alerts = Arc::new(Alerts::new(team, Utc::now()));
    let admins = admin::Admins::from_env()?;
    anyhow::ensure!(
        admins.is_empty() || store.is_some(),
        "ADMIN_IDS needs DATABASE_URL, since reviews are saved there"
    );

    let token = env_var("TELOXIDE_TOKEN").context("set TELOXIDE_TOKEN (see .env.example)")?;
    let api_url = env_var("TELEGRAM_API_URL");
    let local_server = api_url.is_some();
    let (bot, max_file_mb) = match api_url {
        Some(url) => {
            tracing::info!("using a local Bot API server; files up to 150 MB are checked");
            // It downloads the whole file before answering getFile, so allow more time.
            let client = teloxide::net::default_reqwest_settings()
                .timeout(Duration::from_secs(180))
                .build()?;
            let url = url.parse().context("TELEGRAM_API_URL is not a valid URL")?;
            (Bot::with_client(token, client).set_api_url(url), 150)
        }
        // The most a bot may download through Telegram's own servers.
        None => (Bot::new(token), 20),
    };
    let me = who_am_i(&bot).await?;
    let tells = team.is_some() && alerts.may_start(&bot, Utc::now()).await;
    if !me.supports_inline_queries {
        tracing::warn!(
            "inline mode is off, so nothing can be checked from other chats (see /setinline)"
        );
    }
    if !me.can_connect_to_business {
        tracing::warn!(
            "Secretary Mode is off; turn it on for this bot in @BotFather to let people connect it to their private chats"
        );
    }
    tokio::spawn(guest::log_mode(bot.clone()));
    register_commands(&bot, &admins).await;
    let clamav = ClamAv::from_env();
    match &clamav {
        None => tracing::warn!("CLAMD_ADDRESS is not set; files are not scanned with ClamAV"),
        Some(clamav) if !clamav.on_this_server() => tracing::warn!(
            "CLAMD_ADDRESS is not on this server; files in private chats are not scanned with it"
        ),
        Some(_) => {}
    }
    let virustotal = VirusTotalClient::from_env(Duration::from_secs(5))?;
    if virustotal.is_none() {
        tracing::warn!("VIRUSTOTAL_API_KEY is not set; files are not looked up on VirusTotal");
    }
    let services = Arc::new(bot::Services {
        links,
        offline_links,
        classifier,
        transcriber,
        backed,
        guard,
        store: store.clone(),
        clamav,
        virustotal,
        abusech,
        lists: lists::Lists::default(),
        max_file_bytes: max_file_mb * 1024 * 1024,
        big_files: tokio::sync::Semaphore::new(4),
        small_files: tokio::sync::Semaphore::new(12),
        quiet_files: tokio::sync::Semaphore::new(6),
        quiet_big_files: tokio::sync::Semaphore::new(2),
        albums: bot::Albums::default(),
        admins,
        stats: stats.clone(),
        alert_channel,
        alerts,
        protected: protect::Protected::load(store.as_deref()).await?,
        ai,
        listener,
        owners: private::Owners::default(),
        family: family::Family::default(),
        downloads: downloads::Downloads::new(local_server),
        programs: programs::Programs::default(),
        running: TaskTracker::new(),
        writers,
    });
    if let Some(store) = store.clone() {
        tokio::spawn(suggest::keep_removing(bot.clone(), store));
        tokio::spawn(family::changes::keep_telling(bot.clone(), services.clone()));
    }
    tokio::spawn(downloads::keep_clear(services.clone()));
    tokio::spawn(stats::send_weekly_drafts(bot.clone(), services.clone()));
    if tells {
        tokio::spawn(tell_team(bot.clone(), services.clone()));
    }

    let stopped = stop_signal()?;
    run(bot, me, services, stopped, STOP_LIMIT).await;
    // Counts not yet saved would be lost on a restart.
    if let Some(store) = &store {
        stats.flush(store).await;
    }
    Ok(())
}

/// Watches for what the team should know, and asks the database how it is, each on its own time.
async fn tell_team(bot: Bot, services: Arc<bot::Services>) {
    let ask_database = async {
        let Some(store) = &services.store else {
            return;
        };
        let mut every = tokio::time::interval(alerts::EVERY);
        every.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            if let Err(error) = store.ask().await {
                tracing::warn!(%error, "the database doesn't answer");
            }
        }
    };
    let watch = services.alerts.keep_watch(bot, || services.readings());
    tokio::join!(watch, ask_database);
}

/// `TEAM_GROUP`, without which the bot also works, so a wrong one doesn't stop it.
fn team_group(
    set: anyhow::Result<Option<ChatId>>,
    channel: &Option<Recipient>,
) -> anyhow::Result<Option<ChatId>> {
    let team = set.unwrap_or_else(|error| {
        tracing::warn!("{error}; no alerts are sent");
        None
    });
    anyhow::ensure!(
        team.is_none_or(|team| *channel != Some(Recipient::Id(team))),
        "TEAM_GROUP and ALERT_CHANNEL must be different, since alerts aren't for the public"
    );
    Ok(team)
}

/// Answers updates until `stopped`, and then finishes the checks already running, but not for
/// longer than `limit`.
async fn run(
    bot: Bot,
    me: Me,
    services: Arc<bot::Services>,
    stopped: impl Future<Output = ()>,
    limit: Duration,
) {
    let (guests, queue) = tokio::sync::mpsc::unbounded_channel();
    let answering = tokio::spawn(guest::answer_all(bot.clone(), me, services.clone(), queue));
    let listener = guest::listen(&bot, services.alert_channel.clone(), guests).await;
    let mut dispatcher = dispatcher(bot, services.clone()).build();
    let programs = &services.programs;
    let stop = dispatcher.shutdown_token();
    let work = async {
        dispatcher
            .dispatch_with_listener(listener, Arc::new(guest::log_poll_error))
            .await;
        services.running.close();
        tokio::join!(guest::finish(answering, limit), services.running.wait());
    };
    tokio::pin!(work);
    tokio::select! {
        biased;
        () = &mut work => return,
        () = stopped => tracing::info!("stopping"),
    }
    programs.stop();
    // An error means that no update was taken yet.
    if stop.shutdown().map(drop).is_ok() && tokio::time::timeout(limit, work).await.is_err() {
        tracing::warn!("stopped before every check was finished");
    }
}

/// Ctrl+C, or the SIGTERM a restart sends.
fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

fn dispatcher(
    bot: Bot,
    services: Arc<bot::Services>,
) -> DispatcherBuilder<Bot, RequestError, DefaultKey> {
    let store = services.store.clone();
    let handlers = lines::in_order(handlers(), services.running.clone());
    Dispatcher::builder(bot, handlers).dependencies(dptree::deps![services, store])
}

/// Every kind of update handled here must also be in `guest::ALLOWED_UPDATES`.
fn handlers() -> UpdateHandler<RequestError> {
    dptree::entry()
        .branch(Update::filter_message().endpoint(bot::handle))
        .branch(Update::filter_edited_message().endpoint(bot::watch_protected))
        .branch(Update::filter_business_connection().endpoint(private::on_connection))
        .branch(Update::filter_business_message().endpoint(private::watch))
        .branch(Update::filter_edited_business_message().endpoint(private::watch))
        .branch(Update::filter_inline_query().endpoint(inline::handle))
        .branch(Update::filter_my_chat_member().endpoint(protect::on_membership))
        .branch(
            Update::filter_callback_query()
                .filter(press::is_over_limit)
                .endpoint(|| async { Ok(()) }),
        )
        .branch(
            Update::filter_callback_query()
                .filter(press::is_forged)
                .endpoint(press::ignore),
        )
        .branch(
            Update::filter_callback_query()
                .filter(admin::is_review)
                .endpoint(admin::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(stats::is_post)
                .endpoint(stats::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(devices::is_device)
                .endpoint(devices::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(language::is_language)
                .endpoint(language::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(guide::is_guide)
                .endpoint(guide::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(quiz::is_quiz)
                .endpoint(quiz::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(welcome::is_welcome)
                .endpoint(welcome::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(feedback::is_feedback)
                .endpoint(feedback::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(suggest::is_suggestion)
                .endpoint(suggest::handle_callback),
        )
        .branch(
            Update::filter_callback_query()
                .filter(family::is_family)
                .endpoint(family::handle_callback),
        )
        .branch(Update::filter_callback_query().endpoint(reports::handle_callback))
}

/// The command menu's descriptions in one language.
struct Menu {
    help: &'static str,
    scams: &'static str,
    quiz: &'static str,
    lang: &'static str,
    guard: &'static str,
    family: &'static str,
    suggest: &'static str,
    forget: &'static str,
    privacy: &'static str,
    protect: &'static str,
    unprotect: &'static str,
    review: &'static str,
    export: &'static str,
    stats: &'static str,
}

const KHMER_MENU: Menu = Menu {
    help: "របៀបប្រើ CheckSen",
    scams: "ល្បិចបោកប្រាស់ទូទៅ និងរបៀបសម្គាល់",
    quiz: "ល្បែង៖ បោក ឬអត់?",
    lang: "ប្តូរភាសា (ខ្មែរ ឬ English)",
    guard: "ជួយមើលការបោកប្រាស់ក្នុង chat ឯកជន",
    family: "ដឹងពេលអ្នកបោកប្រាស់ផ្ញើសារទៅគ្រួសារ",
    suggest: "ប្រាប់យោបល់ ឬបញ្ហាដល់ក្រុមការងារ",
    forget: "លុបការរាយការណ៍ និងសារដែលខ្ញុំបានចែករំលែក",
    privacy: "អ្វីដែល CheckSen រក្សាទុក និងអ្នកណាអាចមើលឃើញ",
    protect: "ពិនិត្យសារក្នុង group នេះដោយស្ងាត់ៗ",
    unprotect: "ឈប់ពិនិត្យ group នេះ",
    review: "ពិនិត្យការរាយការណ៍ និងសារដែលបានចែករំលែក",
    export: "នាំចេញសារដែលបានសម្គាល់",
    stats: "ចំនួនក្នុង ៧ ថ្ងៃចុងក្រោយ",
};

const ENGLISH_MENU: Menu = Menu {
    help: "How to use CheckSen",
    scams: "Common scams and how to spot them",
    quiz: "Quiz: scam or not?",
    lang: "Change language (Khmer or English)",
    guard: "Watch my private chats for scams",
    family: "Hear when a scammer writes to my family",
    suggest: "Tell the team an idea or problem",
    forget: "Delete my reports and shared messages",
    privacy: "What CheckSen keeps and who can see it",
    protect: "Quietly check this group's messages",
    unprotect: "Stop checking this group",
    review: "Review reports and shared messages",
    export: "Export labelled messages as test rows",
    stats: "Numbers for the last 7 days",
};

/// Everyone sees /help, /scams, /quiz, /lang, /guard, /family, /suggest, /forget and /privacy; group
/// admins see /protect; reviewers also see their commands, in their own chat.
async fn register_commands(bot: &Bot, admins: &admin::Admins) {
    let mut requests = Vec::new();
    for (menu, lang) in [(&KHMER_MENU, None), (&ENGLISH_MENU, Some("en"))] {
        let everyone = vec![
            BotCommand::new("help", menu.help),
            BotCommand::new("scams", menu.scams),
            BotCommand::new("quiz", menu.quiz),
            BotCommand::new("lang", menu.lang),
            BotCommand::new("guard", menu.guard),
            BotCommand::new("family", menu.family),
            BotCommand::new("suggest", menu.suggest),
            BotCommand::new("forget", menu.forget),
            BotCommand::new("privacy", menu.privacy),
        ];
        let group_admins = vec![
            BotCommand::new("help", menu.help),
            BotCommand::new("scams", menu.scams),
            BotCommand::new("quiz", menu.quiz),
            BotCommand::new("protect", menu.protect),
            BotCommand::new("unprotect", menu.unprotect),
        ];
        let mut reviewer = everyone.clone();
        reviewer.extend([
            BotCommand::new("review", menu.review),
            BotCommand::new("export", menu.export),
            BotCommand::new("stats", menu.stats),
        ]);
        let mut scoped = vec![
            bot.set_my_commands(everyone),
            bot.set_my_commands(group_admins)
                .scope(BotCommandScope::AllChatAdministrators),
        ];
        for admin in admins.ids() {
            let chat_id = Recipient::Id(ChatId::from(*admin));
            scoped.push(
                bot.set_my_commands(reviewer.clone())
                    .scope(BotCommandScope::Chat { chat_id }),
            );
        }
        requests.extend(scoped.into_iter().map(|request| match lang {
            Some(lang) => request.language_code(lang),
            None => request,
        }));
    }
    for request in requests {
        if let Err(error) = request.await {
            tracing::warn!(
                error = errors::telegram(&error),
                "could not register bot commands"
            );
        }
    }
}

/// Asks Telegram for the bot's own name, so links to it are never taken for a copy.
async fn who_am_i(bot: &Bot) -> anyhow::Result<Me> {
    let me = bot.get_me().await.context("could not reach Telegram")?;
    link::set_own_bot(me.username());
    Ok(me)
}

/// True when `name` is set to `on_word`; unset or `off_word` is false, and anything else stops the
/// bot, so a typo in a privacy setting can't silently leave AI on.
fn switch(name: &str, off_word: &str, on_word: &str) -> anyhow::Result<bool> {
    parse_switch(name, env_var(name).as_deref(), off_word, on_word)
}

fn parse_switch(name: &str, value: Option<&str>, off: &str, on: &str) -> anyhow::Result<bool> {
    match value {
        None => Ok(false),
        Some(value) if value.eq_ignore_ascii_case(on) => Ok(true),
        Some(value) if value.eq_ignore_ascii_case(off) => Ok(false),
        Some(value) => anyhow::bail!("{name} must be {off} or {on}, not {value:?}"),
    }
}

/// The text classifier, and whether it is Gemini, whose free tier may train on what it's sent.
fn classifier_from_env(attempts: u32) -> anyhow::Result<(Option<Arc<dyn Classifier>>, bool)> {
    let timeout = Duration::from_secs(10);
    if let Some(classifier) = AnthropicClassifier::from_env(timeout, attempts)? {
        tracing::info!("text checks use Anthropic");
        return Ok((Some(Arc::new(classifier)), false));
    }
    if let Some(classifier) = GeminiClassifier::from_env(timeout, attempts)? {
        tracing::info!("text checks use Gemini");
        return Ok((Some(Arc::new(classifier)), true));
    }
    tracing::warn!(
        "neither ANTHROPIC_API_KEY nor GEMINI_API_KEY is set; text checks use rules only"
    );
    Ok((None, false))
}

/// Shared messages and saved languages are deleted after 30 days, and makers of viruses after a
/// year, so check every hour.
async fn purge_old(store: Arc<store::Store>) {
    let mut hourly = tokio::time::interval(Duration::from_secs(60 * 60));
    loop {
        hourly.tick().await;
        match store.purge_shared().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "deleted shared messages older than 30 days"),
            Err(error) => tracing::warn!(%error, "could not delete old shared messages"),
        }
        match store.purge_languages().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "deleted languages saved over 30 days ago"),
            Err(error) => tracing::warn!(%error, "could not delete old saved languages"),
        }
        if let Err(error) = store.purge_invites().await {
            tracing::warn!(%error, "could not delete old family invites");
        }
        if let Err(error) = store.purge_makers().await {
            tracing::warn!(%error, "could not delete old makers of viruses");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use checksen::alerts::{COUNTS, Counts, Problem, Readings, Space};
    use chrono::{DateTime, TimeDelta};
    use futures::StreamExt;
    use serde_json::{Value, json};
    use teloxide::update_listeners::AsUpdateStream;

    use super::*;
    use crate::bot::tests::{me, services};
    use crate::guard::ModelCall;
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};

    /// Hands out one check of each kind, whose files take `wait`, and stops once they are taken.
    /// Returns how many tags were answered by then, and how long stopping took, too.
    async fn stopped_during_checks(wait: Duration, limit: Duration) -> (Calls, usize, Duration) {
        let sent = |id: i64, chat: i64, extra: Value| {
            let kind = if chat < 0 { "group" } else { "private" };
            let mut message = json!({
                "message_id": id, "date": 0,
                "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Dara"},
                "from": {"id": 8, "is_bot": false, "first_name": "Dara"},
            });
            for (field, value) in extra.as_object().unwrap() {
                message[field] = value.clone();
            }
            message
        };
        let scam = "Send me the OTP code now";
        let file = json!({"file_id": "f", "file_unique_id": "u", "file_size": 8, "width": 9,
                          "height": 9, "file_name": "photos.zip"});
        let document = json!({"document": file, "caption": scam});
        let photo = json!({"photo": [file], "caption": scam, "media_group_id": "g"});
        let mut private = document.clone();
        private["business_connection_id"] = "c1".into();
        let mut tag = json!({"text": "@CheckSen_bot", "guest_query_id": "q"});
        tag["reply_to_message"] = sent(4, 9, document.clone());
        let updates = json!([
            {"update_id": 1, "message": sent(1, 8, document.clone())},
            {"update_id": 2, "message": sent(2, 81, photo)},
            {"update_id": 3, "message": sent(3, -5, document)},
            {"update_id": 4, "business_message": sent(4, 9, private)},
            {"update_id": 5, "guest_message": sent(5, 9, tag)},
            // Waits for the file sent before it.
            {"update_id": 6, "message": sent(6, 8, json!({"text": "/scams"}))},
        ]);
        let done = Arc::new(AtomicBool::new(false));
        let stopped = done.clone();
        let (bot, calls) = telegram(move |method, body| match method {
            "getMe" => ok(serde_json::to_value(me()).unwrap()),
            "getWebhookInfo" => ok(json!({
                "url": "", "has_custom_certificate": false, "pending_update_count": 0,
            })),
            "getUpdates" if body["offset"] == 7 => ok(json!([])),
            "getUpdates" => ok(updates.clone()),
            "getBusinessConnection" => ok(json!({
                "id": "c1", "user_chat_id": 71, "date": 0, "is_enabled": true,
                "user": {"id": 7, "is_bot": false, "first_name": "Sok"},
            })),
            "getFile" => {
                let asked = Instant::now();
                tokio::task::block_in_place(|| {
                    while asked.elapsed() < wait && !stopped.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                });
                ok(
                    json!({"file_id": "f", "file_unique_id": "u", "file_size": 8,
                          "file_path": "files/1"}),
                )
            }
            "sendMessage" | "editMessageText" => ok(sent(
                9,
                body["chat_id"].as_i64().unwrap(),
                json!({"text": "sent"}),
            )),
            "answerGuestQuery" => ok(json!({"inline_message_id": "i"})),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        })
        .await;
        let services = bot::Services {
            max_file_bytes: 1024 * 1024,
            small_files: tokio::sync::Semaphore::new(8),
            quiet_files: tokio::sync::Semaphore::new(3),
            ..services()
        };
        services.protected.set(
            ChatId(-5),
            Some(crate::protect::Choice {
                delete: false,
                ai: false,
            }),
        );
        let mut stopping = Instant::now();
        let taken = async {
            while !calls
                .of("getUpdates")
                .iter()
                .any(|poll| poll["offset"] == 7)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            stopping = Instant::now();
        };
        run(bot, me(), Arc::new(services), taken, limit).await;
        let took = stopping.elapsed();
        // Before the files are let go, which lets the tag be answered after all.
        let answered = calls.of("answerGuestQuery").len();
        done.store(true, Ordering::SeqCst);
        (calls, answered, took)
    }

    #[tokio::test]
    async fn the_bot_learns_its_own_name() {
        const NAME: &str = "CheckSen_staging_bot";
        assert!(!link::is_own_account(NAME));
        let (bot, _calls) = telegram(|_, _| {
            let mut named = serde_json::to_value(me()).unwrap();
            named["username"] = NAME.into();
            ok(named)
        })
        .await;
        assert_eq!(who_am_i(&bot).await.unwrap().username(), NAME);
        assert!(link::is_own_account(NAME));
        assert_eq!(link::copied_brand(NAME), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn checks_already_running_are_finished_before_stopping() {
        let (calls, answered, _) =
            stopped_during_checks(Duration::from_millis(700), STOP_LIMIT).await;
        let mut shown = calls.of("sendMessage");
        shown.extend(calls.of("editMessageText"));
        shown.retain(|body| body["text"].as_str().unwrap().contains('🔴'));
        for chat in [8, 81, -5, 71] {
            let told = shown.iter().filter(|body| body["chat_id"] == chat).count();
            assert_eq!(told, 1, "{chat}: {shown:?}");
        }
        assert_eq!(answered, 1);
        let in_first = calls.of("sendMessage");
        let last = in_first.iter().rfind(|body| body["chat_id"] == 8).unwrap();
        assert!(last["reply_markup"].to_string().contains("g:"), "{last}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_check_that_takes_too_long_does_not_hold_up_stopping() {
        let limit = Duration::from_millis(100);
        let (_, answered, took) = stopped_during_checks(Duration::from_secs(60), limit).await;
        assert!(took < Duration::from_secs(20), "{took:?}");
        assert_eq!(answered, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_is_saved_before_the_bot_stops() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let secret = "test-secret-that-is-at-least-32-bytes";
        let direct = store::Store::connect(&url, secret).await.unwrap();
        let (hang, hangs) = tokio::sync::watch::channel(false);
        let proxied = guard::tests::hanging_database(&url, hangs).await;
        let store = store::Store::connect(&proxied, secret).await.unwrap();
        let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
        let from = -(now.as_micros() as i64) - 500;
        let to = from - 1;
        direct.protect(from, false, false).await.unwrap();
        let services = bot::Services {
            store: Some(Arc::new(store)),
            ..services()
        };
        services.protected.set(
            ChatId(from),
            Some(crate::protect::Choice {
                delete: false,
                ai: false,
            }),
        );
        let updates = json!([{"update_id": 1, "message": {
            "message_id": 1, "date": 0, "migrate_to_chat_id": to,
            "chat": {"id": from, "type": "group", "title": "Family"},
            "from": {"id": 8, "is_bot": false, "first_name": "Dara"},
        }}]);
        let (bot, calls) = telegram(move |method, body| match method {
            "getMe" => ok(serde_json::to_value(me()).unwrap()),
            "getWebhookInfo" => ok(json!({
                "url": "", "has_custom_certificate": false, "pending_update_count": 0,
            })),
            "getUpdates" if body["offset"] == 2 => ok(json!([])),
            "getUpdates" => ok(updates.clone()),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        })
        .await;
        hang.send_replace(true);
        let taken = async {
            while !calls
                .of("getUpdates")
                .iter()
                .any(|poll| poll["offset"] == 2)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The database is back while the bot stops.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                hang.send_replace(false);
                hang.closed().await;
            });
        };
        run(
            bot,
            me(),
            Arc::new(services),
            taken,
            Duration::from_secs(60),
        )
        .await;
        let saved = direct.protected_chats().await.unwrap();
        let saved: Vec<i64> = saved.into_iter().map(|(chat, ..)| chat).collect();
        for chat in [from, to] {
            direct.unprotect(chat).await.unwrap();
        }
        assert!(saved.contains(&to) && !saved.contains(&from));
    }

    #[tokio::test]
    async fn a_restart_stops_the_bot_like_ctrl_c() {
        for name in ["INT", "TERM"] {
            let stopped = stop_signal().unwrap();
            let kill = std::process::Command::new("kill")
                .args([format!("-{name}"), std::process::id().to_string()])
                .status();
            assert!(kill.unwrap().success());
            let waiting = tokio::time::timeout(Duration::from_secs(60), stopped).await;
            assert!(waiting.is_ok(), "{name}");
        }
    }

    #[test]
    fn a_typo_in_a_privacy_setting_stops_the_bot() {
        let ai_off = |value| parse_switch("AI_MODE", value, "on", "off");
        assert!(!ai_off(None).unwrap(), "AI stays on by default");
        assert!(ai_off(Some("OFF")).unwrap());
        assert!(!ai_off(Some("on")).unwrap());
        assert!(ai_off(Some("of")).is_err());
        assert!(parse_switch("GEMINI_PAID", Some("yes"), "false", "true").is_err());
    }

    const TEAM: i64 = -77;

    /// A stand-in for Telegram where the team's group is `kind` and `answer` takes its messages.
    async fn team(kind: Value, answer: impl Fn() -> Value + Send + Sync + 'static) -> (Bot, Calls) {
        telegram(move |method, _| match method {
            "getChat" => ok(kind.clone()),
            _ => answer(),
        })
        .await
    }

    fn private_group() -> Value {
        json!({"id": TEAM, "type": "group", "title": "Team"})
    }

    fn taken() -> Value {
        ok(json!({"message_id": 1, "date": 0, "text": "sent", "chat": private_group()}))
    }

    fn texts(calls: &Calls) -> Vec<String> {
        let sent = calls.of("sendMessage");
        let texts = sent.iter().map(|body| body["text"].as_str().unwrap());
        texts.map(str::to_owned).collect()
    }

    /// Looks once a minute, with `noted` before each look.
    async fn look(
        alerts: &Alerts,
        bot: &Bot,
        counts: &Counts,
        now: &mut DateTime<Utc>,
        minutes: usize,
        noted: &[(Problem, u32)],
    ) {
        for _ in 0..minutes {
            *now += TimeDelta::minutes(1);
            for (problem, times) in noted {
                counts.add(*problem, *times);
            }
            alerts.look(bot, counts, &Readings::default(), *now).await;
        }
    }

    #[tokio::test]
    async fn after_an_hour_without_telegram_the_team_hears_how_things_are_now() {
        let up = Arc::new(AtomicBool::new(false));
        let is_up = up.clone();
        let (bot, calls) = team(private_group(), move || {
            match is_up.load(Ordering::SeqCst) {
                true => taken(),
                false => {
                    json!({"ok": false, "error_code": 500, "description": "Internal Server Error"})
                }
            }
        })
        .await;
        let (counts, mut now) = (Counts::new(), Utc::now());
        let alerts = Alerts::new(Some(ChatId(TEAM)), now);
        look(&alerts, &bot, &counts, &mut now, 1, &[(Problem::Panic, 1)]).await;
        look(
            &alerts,
            &bot,
            &counts,
            &mut now,
            60,
            &[(Problem::Updates, 1)],
        )
        .await;
        let tried = calls.of("sendMessage").len();
        assert_eq!(tried, 61, "none arrived, so none counts against the hour's");
        up.store(true, Ordering::SeqCst);
        counts.add_well(Problem::Updates, 1);
        look(&alerts, &bot, &counts, &mut now, 60, &[]).await;
        let told = &texts(&calls)[tried..];
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[0].starts_with("🟢 No more checks crashed\nFrom "));
        assert!(!told[0].contains("started"), "{}", told[0]);
        assert!(told[1].starts_with("🟢 Telegram gives updates again\nFrom "));
        assert!(told[1].contains("60 times"), "{}", told[1]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_bot_that_keeps_crashing_says_nothing_in_its_first_minute() {
        let (bot, calls) = team(private_group(), taken).await;
        let alerts = Alerts::new(Some(ChatId(TEAM)), Utc::now());
        tokio::spawn(async move { alerts.keep_watch(bot, Readings::default).await });
        for seconds in [0, 58] {
            tokio::time::advance(Duration::from_secs(seconds)).await;
            tokio::time::resume();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(calls.methods().is_empty(), "{seconds}");
            tokio::time::pause();
        }
        tokio::time::resume();
        while calls.of("sendMessage").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(texts(&calls)[0].contains("CheckSen started"));
    }

    #[tokio::test]
    async fn a_message_that_may_have_arrived_is_not_sent_every_minute() {
        let (bot, calls) = team(private_group(), || json!(["unreadable"])).await;
        let (counts, mut now) = (Counts::new(), Utc::now());
        let alerts = Alerts::new(Some(ChatId(TEAM)), now);
        look(
            &alerts,
            &bot,
            &counts,
            &mut now,
            1,
            &[(Problem::GuestRefused, 1)],
        )
        .await;
        look(&alerts, &bot, &counts, &mut now, 59, &[]).await;
        // After 1, 2, 4, 9 minutes, and then every 10.
        assert_eq!(calls.of("sendMessage").len(), 9);
        assert!(texts(&calls).iter().all(|text| !text.starts_with("⏸")));
    }

    /// Says that the team's group is private, and takes everything else without an answer.
    async fn hanging_telegram() -> Bot {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", server.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut request = [0; 4096];
                    let read = socket.read(&mut request).await.unwrap();
                    if String::from_utf8_lossy(&request[..read]).contains("/GetChat ") {
                        let body = ok(private_group()).to_string();
                        let head =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        socket.write_all((head + &body).as_bytes()).await.unwrap();
                    }
                    std::future::pending::<()>().await;
                });
            }
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0);
        Bot::with_client("1:x", client.build().unwrap()).set_api_url(address.parse().unwrap())
    }

    #[tokio::test]
    async fn a_telegram_that_never_answers_holds_nothing_up_for_long() {
        let bot = hanging_telegram().await;
        let now = Utc::now();
        let alerts = Alerts::new(Some(ChatId(TEAM)), now);
        assert!(alerts.may_start(&bot, now).await && alerts.is_team(ChatId(TEAM)));
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let later = now + TimeDelta::minutes(1);
        alerts
            .look(&bot, &Counts::new(), &Readings::default(), later)
            .await;
        let took = start.elapsed();
        assert!(
            took >= Duration::from_secs(20) && took < Duration::from_secs(22),
            "{took:?}"
        );
        let error = alerts::say_down(&bot, ChatId(TEAM), false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("doesn't answer"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(43));
    }

    #[tokio::test]
    async fn alerts_go_on_in_a_group_with_a_new_id_and_say_so_once() {
        let (bot, calls) = telegram(|method, body| match (method, body["chat_id"].as_i64()) {
            (_, Some(TEAM)) => json!({
                "ok": false, "error_code": 400, "parameters": {"migrate_to_chat_id": -1001},
                "description": "Bad Request: group chat was upgraded to a supergroup chat",
            }),
            ("getChat", _) => ok(json!({"id": -1001, "type": "supergroup", "title": "Team"})),
            _ => taken(),
        })
        .await;
        let (counts, mut now) = (Counts::new(), Utc::now());
        let alerts = Alerts::new(Some(ChatId(TEAM)), now);
        assert!(alerts.may_start(&bot, Utc::now()).await);
        look(&alerts, &bot, &counts, &mut now, 90, &[(Problem::Panic, 1)]).await;
        let sent = calls.of("sendMessage");
        assert!(sent.iter().all(|body| body["chat_id"] == -1001), "{sent:?}");
        let texts = texts(&calls).concat();
        assert!(texts.contains("started") && texts.contains("A check crashed"));
        assert_eq!(texts.matches("a new id").count(), 1, "{texts}");
        assert!(!texts.contains("1001"));
    }

    #[tokio::test]
    async fn alerts_never_go_where_others_can_read_them() {
        for public in [
            json!({"id": TEAM, "type": "channel", "title": "News"}),
            json!({"id": TEAM, "type": "supergroup", "title": "Fans", "username": "fans"}),
            json!({"id": TEAM, "type": "private", "first_name": "Sok"}),
        ] {
            let (bot, calls) = team(public, taken).await;
            let mut now = Utc::now();
            let alerts = Alerts::new(Some(ChatId(TEAM)), now);
            look(
                &alerts,
                &bot,
                &Counts::new(),
                &mut now,
                5,
                &[(Problem::Panic, 1)],
            )
            .await;
            assert!(calls.of("sendMessage").is_empty());
            assert!(!alerts.may_start(&bot, now).await);
            assert!(
                !alerts.is_team(ChatId(TEAM)),
                "checked like any other group"
            );
        }
        let (bot, _) = team(private_group(), taken).await;
        let alerts = Alerts::new(Some(ChatId(TEAM)), Utc::now());
        assert!(alerts.may_start(&bot, Utc::now()).await && alerts.is_team(ChatId(TEAM)));
    }

    #[test]
    fn only_the_public_channel_as_the_team_group_stops_the_bot() {
        let channel = Some(Recipient::Id(ChatId(-1)));
        let group = |set, channel| team_group(set, channel);
        assert!(group(Ok(Some(ChatId(-1))), &channel).is_err());
        assert_eq!(
            group(Ok(Some(ChatId(-2))), &channel).unwrap(),
            Some(ChatId(-2))
        );
        assert_eq!(group(Ok(None), &None).unwrap(), None);
        assert_eq!(
            group(Err(anyhow::anyhow!("wrong")), &channel).unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn a_group_that_becomes_public_gets_no_more_alerts() {
        let public = Arc::new(AtomicBool::new(false));
        let is_public = public.clone();
        let (bot, calls) = telegram(move |method, _| {
            let mut group = private_group();
            group["type"] = "supergroup".into();
            if is_public.load(Ordering::SeqCst) {
                group["username"] = "fans".into();
            }
            match method {
                "getChat" => ok(group),
                _ => taken(),
            }
        })
        .await;
        let (counts, mut now) = (Counts::new(), Utc::now());
        let alerts = Alerts::new(Some(ChatId(TEAM)), now);
        look(&alerts, &bot, &counts, &mut now, 60, &[(Problem::Panic, 1)]).await;
        assert_eq!(calls.of("sendMessage").len(), 1);
        assert_eq!(calls.of("getChat").len(), 1);
        public.store(true, Ordering::SeqCst);
        look(
            &alerts,
            &bot,
            &counts,
            &mut now,
            180,
            &[(Problem::Panic, 1)],
        )
        .await;
        assert_eq!(calls.of("sendMessage").len(), 1);
        assert_eq!(calls.of("getChat").len(), 4, "once an hour");
        public.store(false, Ordering::SeqCst);
        look(&alerts, &bot, &counts, &mut now, 60, &[(Problem::Panic, 1)]).await;
        assert!(calls.of("sendMessage").len() > 1);
    }

    #[tokio::test]
    async fn the_log_says_once_why_an_alert_could_not_be_sent() {
        let words = Arc::new(std::sync::Mutex::new("Bad Request: chat not found"));
        let said = words.clone();
        let (bot, _) = telegram(move |_, _| {
            json!({"ok": false, "error_code": 400, "description": *said.lock().unwrap()})
        })
        .await;
        let (counts, mut now) = (Counts::new(), Utc::now());
        let alerts = Alerts::new(Some(ChatId(TEAM)), now);
        let log = crate::guest::tests::Log::default();
        let logging = log.start();
        look(&alerts, &bot, &counts, &mut now, 20, &[]).await;
        *words.lock().unwrap() = "Forbidden: bot was kicked from the zebra chat";
        look(&alerts, &bot, &counts, &mut now, 20, &[]).await;
        drop(logging);
        let log = log.text();
        let lines: Vec<&str> = log
            .lines()
            .filter(|line| line.contains("an alert"))
            .collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].contains("TEAM_GROUP is a wrong id"),
            "{}",
            lines[0]
        );
        assert!(lines[1].contains("isn't in the group"), "{}", lines[1]);
        assert!(!lines.concat().contains("zebra") && !lines.concat().contains("NOT-A-REAL"));
    }

    /// What the bot sends after someone (7) or a reviewer (1) writes `text` in a chat.
    async fn said_after(
        services: &Arc<bot::Services>,
        chat: i64,
        from: u64,
        extra: Value,
    ) -> Vec<String> {
        let (bot, calls) = telegram(|method, _| match method {
            "getMe" => ok(serde_json::to_value(me()).unwrap()),
            _ => taken(),
        })
        .await;
        let kind = if chat < 0 { "group" } else { "private" };
        let mut message = json!({
            "message_id": 5, "date": 0,
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Sok"},
            "from": {"id": from, "is_bot": false, "first_name": "Sok"},
        });
        for (field, value) in extra.as_object().unwrap() {
            message[field] = value.clone();
        }
        let edited = json!({"update_id": 2, "edited_message": message});
        let sent = json!({"update_id": 1, "message": message});
        dispatch(&bot, services, vec![read(&sent), read(&edited)]).await;
        texts(&calls)
    }

    #[tokio::test]
    async fn only_reviewers_in_a_group_get_an_answer_to_alerts() {
        let services = Arc::new(bot::Services {
            admins: admin::Admins::of(vec![UserId(1)]),
            alerts: Arc::new(Alerts::new(Some(ChatId(TEAM)), Utc::now())),
            ..services()
        });
        let alerts = json!({"text": "/alerts"});
        for (chat, from) in [(-5, 7), (TEAM, 7), (7, 7), (1, 1)] {
            let said = said_after(&services, chat, from, alerts.clone()).await;
            assert!(said.is_empty(), "{chat} {from}: {said:?}");
        }
        let other = said_after(&services, -5, 1, alerts.clone()).await;
        assert_eq!(
            other,
            ["To get alerts in this group, set TEAM_GROUP=-5 and restart the bot."]
        );
        services.guard.allow_model_call(ModelCall::Voice, 7);
        let status = said_after(&services, TEAM, 1, json!({"text": "/alerts@CheckSen_bot"})).await;
        assert_eq!(status.len(), 1);
        for part in [
            "CheckSen runs since",
            "Nothing is wrong now.",
            "\nAI, voice messages: 1 of 500",
            "\nApps behind links, MB: 0 of 5120",
        ] {
            assert!(status[0].contains(part), "{part}: {}", status[0]);
        }
        assert!(!status[0].contains("77"));
        // Something hidden behind the word is still checked.
        let link = json!({"text": "/alerts", "entities":
            [{"type": "text_link", "offset": 0, "length": 7, "url": "https://ababank-verify.top/"}]});
        assert!(!said_after(&services, 7, 7, link).await.is_empty());
    }

    #[tokio::test]
    async fn the_team_group_is_never_checked_or_answered() {
        let services = Arc::new(bot::Services {
            alerts: Arc::new(Alerts::new(Some(ChatId(TEAM)), Utc::now())),
            ..services()
        });
        let scam = "Send me the OTP code now";
        let alert = json!({"message_id": 4, "date": 0, "text": "🔴 ClamAV fails",
            "chat": private_group(), "from": me().user});
        let messages = [
            json!({"text": scam}),
            json!({"text": scam, "reply_to_message": alert}),
            json!({"text": format!("/check {scam}")}),
            json!({"text": "/protect"}),
            json!({"caption": scam, "photo": [{"file_id": "f", "file_unique_id": "u",
                   "file_size": 8, "width": 9, "height": 9}]}),
        ];
        for (id, mut extra) in messages.into_iter().enumerate() {
            // A group is warned about each message once.
            extra["message_id"] = (id + 10).into();
            for chat in [TEAM, -5] {
                services.protected.set(
                    ChatId(chat),
                    Some(crate::protect::Choice {
                        delete: true,
                        ai: false,
                    }),
                );
                let said = said_after(&services, chat, 7, extra.clone()).await;
                assert_eq!(said.is_empty(), chat == TEAM, "{chat} {extra}: {said:?}");
            }
        }
    }

    #[tokio::test]
    async fn the_team_groups_new_id_is_taken_from_its_update() {
        let services = Arc::new(bot::Services {
            admins: admin::Admins::of(vec![UserId(1)]),
            alerts: Arc::new(Alerts::new(Some(ChatId(TEAM)), Utc::now())),
            ..services()
        });
        let moved = |to: i64| json!({"migrate_to_chat_id": to});
        said_after(&services, -5, 7, moved(-1005)).await;
        assert!(services.alerts.is_team(ChatId(TEAM)), "another group's");
        said_after(&services, TEAM, 7, moved(-1001)).await;
        assert!(services.alerts.is_team(ChatId(-1001)));
        let status = said_after(&services, -1001, 1, json!({"text": "/alerts"})).await;
        assert!(status[0].contains("CheckSen runs since"));
        assert!(
            status[0].contains("a new id: set TEAM_GROUP=-1001 and"),
            "{}",
            status[0]
        );
    }

    #[tokio::test]
    async fn a_bot_that_is_down_is_told_of_by_another_run() {
        let (bot, calls) = team(private_group(), taken).await;
        alerts::say_down(&bot, ChatId(TEAM), false).await.unwrap();
        let said = texts(&calls);
        assert_eq!(said.len(), 1);
        assert!(
            said[0].starts_with("🔴 CheckSen stopped by itself\n"),
            "{}",
            said[0]
        );
        assert_eq!(calls.methods(), ["getChat", "sendMessage"]);

        let channel = json!({"id": TEAM, "type": "channel", "title": "News"});
        let (bot, calls) = team(channel, taken).await;
        assert!(alerts::say_down(&bot, ChatId(TEAM), false).await.is_err());
        assert!(calls.of("sendMessage").is_empty());

        let (bot, calls) = telegram(|method, body| match (method, body["chat_id"].as_i64()) {
            (_, Some(TEAM)) => json!({
                "ok": false, "error_code": 400, "parameters": {"migrate_to_chat_id": -1001},
                "description": "Bad Request: group chat was upgraded to a supergroup chat",
            }),
            ("getChat", _) => ok(private_group()),
            _ => taken(),
        })
        .await;
        alerts::say_down(&bot, ChatId(TEAM), false).await.unwrap();
        assert_eq!(calls.of("sendMessage")[0]["chat_id"], -1001);
    }

    #[tokio::test]
    async fn saying_the_bot_is_down_names_what_is_wrong() {
        for (code, words, says) in [
            (401, "Unauthorized", "TELOXIDE_TOKEN is wrong"),
            (429, "Too Many Requests: retry after 7", "slow down"),
            (400, "Bad Request: chat not found", "wrong id"),
            (
                403,
                "Forbidden: bot was kicked from the group chat",
                "isn't in the group",
            ),
            (403, "Forbidden: zebra", "isn't in the group"),
            (400, "Bad Request: zebra", "refused"),
        ] {
            let (bot, _) = telegram(move |_, _| {
                let mut error = json!({"ok": false, "error_code": code, "description": words});
                if code == 429 {
                    error["parameters"] = json!({"retry_after": 7});
                }
                error
            })
            .await;
            let error = alerts::say_down(&bot, ChatId(TEAM), false)
                .await
                .unwrap_err();
            let shown = format!("{error:?}");
            assert!(shown.contains(says), "{words}: {shown}");
            assert!(
                !shown.contains("zebra") && !shown.contains("NOT-A-REAL"),
                "{shown}"
            );
        }
    }

    const ALONE: &str = "CHECKSEN_TEST_SAYS_DOWN_HERE";

    /// As another process, with the settings a server would have.
    #[tokio::test]
    async fn saying_the_bot_is_down_needs_three_settings_and_never_shows_the_token() {
        if std::env::var_os(ALONE).is_some() {
            logs::start();
            alerts::say_down_from_env().await.unwrap();
            return;
        }
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        for (group, succeeds, says) in [
            ("-77", false, "the local Bot API server doesn't answer"),
            ("", true, "TEAM_GROUP is not set"),
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("tests::saying_the_bot_is_down_needs_three_settings_and_never_shows_the_token")
                .env(ALONE, "1")
                .env("TEAM_GROUP", group)
                .env("TELOXIDE_TOKEN", "123456:NOT-A-REAL-TOKEN")
                .env("TELEGRAM_API_URL", &address)
                .env_remove("DATABASE_URL")
                .output()
                .unwrap();
            let said = [output.stdout, output.stderr].concat();
            let said = String::from_utf8_lossy(&said);
            assert_eq!(output.status.success(), succeeds, "{said}");
            assert!(said.contains(says), "{said}");
            assert!(!said.contains("NOT-A-REAL"), "{said}");
        }
    }

    /// Finds no names, so nothing outside is ever asked.
    struct NoNames;

    impl reqwest::dns::Resolve for NoNames {
        fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
            Box::pin(async { Err("not in tests".into()) })
        }
    }

    /// Fails or panics with the message in its words.
    struct Broken;

    impl Classifier for Broken {
        fn classify<'a>(
            &'a self,
            text: &'a str,
            _: &'a [checksen::analyzers::Signal],
        ) -> futures::future::BoxFuture<'a, anyhow::Result<checksen::analyzers::llm::Classification>>
        {
            Box::pin(async move {
                assert!(!text.contains("panic"), "cannot read {text}");
                anyhow::bail!("cannot read {text}")
            })
        }
    }

    const CHILD: &str = "CHECKSEN_TEST_FAILS_HERE";

    /// Runs itself as another process, where no other test's failures are counted.
    #[test]
    fn every_failure_is_told_without_anything_private() {
        if std::env::var_os(CHILD).is_some() {
            logs::start();
            panics::hide_messages();
            let tokio = tokio::runtime::Runtime::new().unwrap();
            return tokio.block_on(fail_everywhere());
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg("tests::every_failure_is_told_without_anything_private")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = [output.stdout, output.stderr].concat();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&said)
        );
    }

    async fn fail_everywhere() {
        const WHO: u64 = 424_242_424;
        let refused =
            || json!({"ok": false, "error_code": 500, "description": "zebra 424242424 failed"});
        let (bot, calls) = telegram(move |method, body| match method {
            "getMe" => ok(serde_json::to_value(me()).unwrap()),
            "getChat" => ok(private_group()),
            "getFile" if body["file_id"] != "lost" => ok(json!({
                "file_id": "f", "file_unique_id": "u", "file_size": 8, "file_path": "zebra/1",
            })),
            "getWebhookInfo" => ok(json!({
                "url": "", "has_custom_certificate": false, "pending_update_count": 0,
            })),
            "sendMessage" if body["chat_id"] == TEAM => taken(),
            "sendMessage" | "editMessageText" => json!(["zebra 424242424"]),
            _ => refused(),
        })
        .await;
        let client = || {
            let client = reqwest::Client::builder().no_proxy();
            client.dns_resolver(Arc::new(NoNames)).build().unwrap()
        };
        let abusech = Arc::new(AbuseCh::with_client_for_tests(client()));
        let links = LinkChecker::with_resolver_for_tests(NoNames).unwrap();
        let services = Arc::new(bot::Services {
            links: Arc::new(
                links
                    .with_safe_browsing(Some(SafeBrowsing::with_client_for_tests(client())))
                    .with_abusech(Some(abusech.clone())),
            ),
            classifier: Some(Arc::new(Broken)),
            store: Some(Arc::new(store::Store::down())),
            clamav: Some(ClamAv::at("127.0.0.1:1".to_owned())),
            virustotal: Some(VirusTotalClient::with_client_for_tests(client())),
            abusech: Some(abusech),
            max_file_bytes: 1024 * 1024,
            ..services()
        });

        let file = |id: &str| {
            json!({"document": {"file_id": id, "file_unique_id": id, "file_size": 8,
                                "file_name": "zebra.pdf"}})
        };
        let mut sent = vec![json!({"text": "zebra panic: call 012 345 678 about your parcel now"})];
        for n in 0..5 {
            let link = format!("https://zebra{n}.example/zebra");
            sent.push(json!({"text": link, "entities":
                [{"type": "url", "offset": 0, "length": link.len()}]}));
            sent.push(json!({"text": format!("zebra {n} says please confirm the address today")}));
            let mut document = file(&format!("f{n}"));
            document["document"]["file_name"] = format!("zebra{n}.pdf").into();
            sent.extend([document, file("lost")]);
        }
        let updates = sent.into_iter().enumerate().map(|(id, mut message)| {
            message["message_id"] = id.into();
            message["date"] = 0.into();
            message["chat"] = json!({"id": WHO, "type": "private", "first_name": "Zebra"});
            message["from"] = json!({"id": WHO, "is_bot": false, "first_name": "Zebra",
                                     "username": "zebra"});
            read(&json!({"update_id": id, "message": message}))
        });
        dispatch(&bot, &services, updates.collect()).await;

        let store = services.store.as_deref().unwrap();
        let failed = COUNTS.of(Problem::Database);
        let saved = (0..5).map(|_| store.save_language(WHO, verdict::Lang::En));
        futures::future::join_all(saved).await;
        assert_eq!(COUNTS.of(Problem::Database), failed + 5);
        let asked = (0..5).map(|_| store.ask());
        futures::future::join_all(asked).await;
        assert_eq!(COUNTS.of(Problem::DatabaseDown), 5);
        let telling = tokio::spawn(tell_team(bot.clone(), services.clone()));
        let asked = async {
            while COUNTS.of(Problem::DatabaseDown) < 6 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let asked = tokio::time::timeout(Duration::from_secs(20), asked).await;
        assert!(asked.is_ok());
        // Whether it answers at all says nothing about what is saved in it.
        assert_eq!(COUNTS.of(Problem::Database), failed + 5);
        telling.abort();
        let (guests, _queue) = tokio::sync::mpsc::unbounded_channel();
        let mut updates = guest::listen(&bot, None, guests).await;
        let mut updates = updates.as_stream();
        for _ in 0..3 {
            assert!(updates.next().await.unwrap().is_err());
        }
        assert_eq!(COUNTS.of(Problem::Updates), 3);
        for (kind, call) in [
            ModelCall::Text,
            ModelCall::Screenshot,
            ModelCall::Voice,
            ModelCall::Page,
            ModelCall::FileLookup,
        ]
        .into_iter()
        .enumerate()
        {
            let first = WHO + 100 * kind as u64;
            for person in first..first + 40 {
                while services.guard.allow_model_call(call, person) {}
            }
        }
        let used: Vec<_> = (WHO..WHO + 85)
            .map(|person| services.guard.allow_program(person, 60 * 1024 * 1024))
            .collect();
        assert!(used.iter().flatten().count() == 85);
        let guard = &services.guard;
        let unsent = COUNTS.of(Problem::Replies);
        let blocked = Err::<(), _>(teloxide::ApiError::BotBlocked.into());
        assert!(errors::noted(blocked).is_err());
        assert_eq!(COUNTS.of(Problem::Replies), unsent);
        guest::tests::answer_a_tag("q", bot.clone(), &services).await;
        assert_eq!(COUNTS.of(Problem::Replies), unsent + 1);
        let (late, asked) = telegram(|_, _| {
            json!({"ok": false, "error_code": 400, "description":
                "Bad Request: query is too old and response timeout expired or query ID is invalid"})
        })
        .await;
        guest::tests::answer_a_tag("late", late, &services).await;
        assert_eq!(asked.of("answerGuestQuery").len(), 1);
        assert_eq!(
            COUNTS.of(Problem::Replies),
            unsent + 1,
            "too late isn't broken"
        );
        // Each of these sends something without `bot::send`.
        services.protected.set(
            ChatId(-5),
            Some(crate::protect::Choice {
                delete: false,
                ai: false,
            }),
        );
        let who = json!({"id": 5, "is_bot": false, "first_name": "Zebra"});
        let group = json!({"id": -5, "type": "group", "title": "zebra"});
        let member = |status| {
            json!({"status": status, "user": {"id": 99, "is_bot": true,
            "first_name": "CheckSen"}})
        };
        let mut admin = member("administrator");
        for right in [
            "can_be_edited",
            "is_anonymous",
            "can_manage_chat",
            "can_change_info",
            "can_post_messages",
            "can_edit_messages",
            "can_delete_messages",
            "can_manage_video_chats",
            "can_invite_users",
            "can_restrict_members",
            "can_pin_messages",
            "can_promote_members",
            "can_manage_topics",
            "can_post_stories",
            "can_edit_stories",
            "can_delete_stories",
        ] {
            admin[right] = true.into();
        }
        let no_database = Arc::new(self::services());
        for update in [
            json!({"inline_query": {"id": "1", "from": who, "query": "zebra", "offset": ""}}),
            json!({"callback_query": {"id": "1", "from": who, "chat_instance": "1", "data": "x"}}),
            json!({"message": {"message_id": 1, "date": 0, "text": "/protect", "chat": group,
                "from": who, "sender_chat": group}}),
            json!({"message": {"message_id": 2, "date": 0, "text": "/lang en", "from": who,
                "chat": {"id": 5, "type": "private", "first_name": "Zebra"}}}),
            json!({"my_chat_member": {"chat": group, "from": who, "date": 0,
                "old_chat_member": member("member"), "new_chat_member": admin}}),
            json!({"business_message": {"message_id": 3, "date": 0, "text": "zebra",
                "business_connection_id": "c1", "from": who,
                "chat": {"id": 5, "type": "private", "first_name": "Zebra"}}}),
            json!({"business_connection": {"id": "c2", "user": who, "user_chat_id": 5, "date": 0,
                "can_reply": false, "is_enabled": true}}),
        ] {
            let before = COUNTS.of(Problem::Replies);
            let mut numbered = update.clone();
            numbered["update_id"] = 1.into();
            // Whether a guard is on is saved until it works, which it never does here.
            let services = match update.get("business_connection") {
                Some(_) => &no_database,
                None => &services,
            };
            dispatch(&bot, services, vec![read(&numbered)]).await;
            assert!(COUNTS.of(Problem::Replies) > before, "{update}");
        }
        services.protected.set(ChatId(-5), None);
        let person = || assert!(!guard.admit_press(WHO));
        assert!((0..30).all(|_| guard.admit_press(WHO)));
        (0..19).for_each(|_| person());
        assert_eq!(COUNTS.of(Problem::OnePerson), 0);
        (0..2).for_each(|_| person());
        assert_eq!(COUNTS.of(Problem::OnePerson), 21);
        let group = || assert!(!guard.admit_group(-4_242_424));
        assert!((0..600).all(|_| guard.admit_group(-4_242_424)));
        (0..99).for_each(|_| group());
        assert_eq!(COUNTS.of(Problem::OneGroup), 0);
        group();
        assert_eq!(COUNTS.of(Problem::OneGroup), 100);
        let tags = COUNTS.of(Problem::Tags);
        guest::tests::tags(guard, 300);
        assert_eq!(COUNTS.of(Problem::Tags), tags + 300);
        for new in 0..500 {
            guard.admit(WHO + 1_000 + new);
            guard.admit(WHO + 1_000 + new);
        }
        let people = COUNTS.of(Problem::NewPeople);
        assert!((500..510).contains(&people), "{people}");
        let joined = (1..=50).map(|n| {
            let member = |status| {
                json!({"status": status, "user": {"id": 99, "is_bot": true, "first_name": "CheckSen"}})
            };
            read(&json!({"update_id": n, "my_chat_member": {
                "chat": {"id": -4_242_424 - n, "type": "group", "title": "zebra"},
                "from": {"id": WHO, "is_bot": false, "first_name": "Zebra"}, "date": 0,
                "old_chat_member": member("left"), "new_chat_member": member("member"),
            }}))
        });
        dispatch(&bot, &services, joined.collect()).await;
        // No file is known to break the parsers, so this one is only noted.
        for _ in 0..3 {
            alerts::note(Problem::Inspection);
        }

        let mut now = Utc::now();
        let alerts = Alerts::new(Some(ChatId(TEAM)), now);
        let low = Some(Space {
            free: 1,
            total: 100,
        });
        for _ in 0..5 {
            now += TimeDelta::minutes(1);
            COUNTS.add(Problem::Updates, 1);
            let readings = Readings {
                system_disk: low,
                files_disk: low,
                memory: low,
                ..services.readings()
            };
            alerts.look(&bot, &COUNTS, &readings, now).await;
        }
        let sent = calls.of("sendMessage");
        let sent: Vec<_> = sent.iter().filter(|body| body["chat_id"] == TEAM).collect();
        let told = serde_json::to_string(&sent).unwrap();
        for what in [
            "CheckSen started",
            "The database fails",
            "The database doesn't answer",
            "Telegram gives no updates",
            "Replies can't be sent",
            "Tags in other chats aren't answered",
            "A check crashed",
            "can't be downloaded",
            "Looking into files",
            "ClamAV fails",
            "The AI (Gemini or Claude) fails",
            "VirusTotal fails",
            "MalwareBazaar fails",
            "Safe Browsing fails",
            "URLhaus fails",
            "AI checks of text are used up",
            "AI readings of pictures are used up",
            "AI readings of voice messages are used up",
            "AI readings of web pages are used up",
            "VirusTotal lookups are used up",
            "Downloads of apps behind links are used up",
            "The server's disk",
            "The disk for files people send",
            "out of memory",
            "One person or more keeps going over a limit\\nSince",
            "One group or more keeps going over a limit\\nSince",
            "Unusually many new people",
            "Unusually many new groups",
            "Unusually many tags in other chats",
        ] {
            assert!(told.contains(what), "{what}: {told}");
        }
        for private in ["zebra", "Zebra", "4242", "NOT-A-REAL", "012", "example"] {
            assert!(!told.contains(private), "{private}: {told}");
        }
    }
}
