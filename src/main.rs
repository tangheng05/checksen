mod admin;
mod bot;
mod devices;
mod downloads;
mod errors;
mod feedback;
mod guard;
mod guest;
mod guide;
mod inline;
mod language;
mod lines;
mod logs;
mod panics;
mod press;
mod private;
mod programs;
mod protect;
mod quiz;
mod reports;
mod share;
mod stats;
mod store;
mod updates;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;

use checksen::analyzers::abusech::AbuseCh;
use checksen::analyzers::link::{self, LinkChecker};
use checksen::analyzers::llm::anthropic::AnthropicClassifier;
use checksen::analyzers::llm::gemini::GeminiClassifier;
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
use tokio_util::task::TaskTracker;

const STOP_LIMIT: Duration = Duration::from_secs(20);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    logs::start();
    panics::hide_messages();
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
    let (classifier, classifier_is_gemini) = if ai_off { (None, false) } else { classifier()? };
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
    let ai = if classifier.is_none() && transcriber.is_none() {
        verdict::Ai::Off
    } else if (transcriber.is_some() || classifier_is_gemini) && !gemini_paid {
        verdict::Ai::Shared
    } else {
        verdict::Ai::Private
    };
    tracing::info!(?ai, "AI mode; /help and the privacy answer say the same");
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

    if let Some(store) = store.clone() {
        tokio::spawn(purge_old(store));
    }
    let stats = Arc::new(stats::Stats::default());
    if let Some(store) = store.clone() {
        tokio::spawn(stats::keep_flushing(stats.clone(), store));
    }
    let alert_channel = stats::channel_from_env()?;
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
    let inline = me.supports_inline_queries;
    if !inline {
        tracing::warn!("inline mode is off; no \"Warn my family\" button (see /setinline)");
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
        guard: Arc::new(guard::Guard::new()),
        store: store.clone(),
        clamav,
        virustotal,
        abusech,
        max_file_bytes: max_file_mb * 1024 * 1024,
        big_files: tokio::sync::Semaphore::new(3),
        small_files: tokio::sync::Semaphore::new(8),
        quiet_files: tokio::sync::Semaphore::new(3),
        albums: bot::Albums::default(),
        admins,
        stats: stats.clone(),
        alert_channel,
        protected: protect::Protected::load(store.as_deref()).await?,
        ai,
        listener,
        inline,
        owners: private::Owners::default(),
        downloads: downloads::Downloads::new(local_server),
        programs: programs::Programs::default(),
        running: TaskTracker::new(),
    });
    tokio::spawn(downloads::keep_clear(services.clone()));
    tokio::spawn(stats::send_weekly_drafts(bot.clone(), services.clone()));

    let stopped = stop_signal()?;
    run(bot, me, services, stopped, STOP_LIMIT).await;
    // Counts not yet saved would be lost on a restart.
    if let Some(store) = &store {
        stats.flush(store).await;
    }
    Ok(())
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
                .filter(feedback::is_feedback)
                .endpoint(feedback::handle_callback),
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
    forget: &'static str,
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
    guard: "ជួយមើលការបោកប្រាស់ក្នុងឆាតឯកជន",
    forget: "លុបការរាយការណ៍ និងសារដែលខ្ញុំបានចែករំលែក",
    protect: "ពិនិត្យសារក្នុងក្រុមនេះដោយស្ងាត់ៗ",
    unprotect: "ឈប់ពិនិត្យក្រុមនេះ",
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
    forget: "Delete my reports and shared messages",
    protect: "Quietly check this group's messages",
    unprotect: "Stop checking this group",
    review: "Review reports and shared messages",
    export: "Export labelled messages as test rows",
    stats: "Numbers for the last 7 days",
};

/// Everyone sees /help, /scams, /quiz, /lang, /guard and /forget; group admins see /protect; reviewers also see
/// their commands, in their own chat.
async fn register_commands(bot: &Bot, admins: &admin::Admins) {
    let mut requests = Vec::new();
    for (menu, lang) in [(&KHMER_MENU, None), (&ENGLISH_MENU, Some("en"))] {
        let everyone = vec![
            BotCommand::new("help", menu.help),
            BotCommand::new("scams", menu.scams),
            BotCommand::new("quiz", menu.quiz),
            BotCommand::new("lang", menu.lang),
            BotCommand::new("guard", menu.guard),
            BotCommand::new("forget", menu.forget),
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
fn classifier() -> anyhow::Result<(Option<Arc<dyn Classifier>>, bool)> {
    let timeout = Duration::from_secs(10);
    if let Some(classifier) = AnthropicClassifier::from_env(timeout, 2)? {
        tracing::info!("text checks use Anthropic");
        return Ok((Some(Arc::new(classifier)), false));
    }
    if let Some(classifier) = GeminiClassifier::from_env(timeout, 2)? {
        tracing::info!("text checks use Gemini");
        return Ok((Some(Arc::new(classifier)), true));
    }
    tracing::warn!(
        "neither ANTHROPIC_API_KEY nor GEMINI_API_KEY is set; text checks use rules only"
    );
    Ok((None, false))
}

/// Shared messages and saved languages are deleted after 30 days, so check every hour.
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
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use serde_json::{Value, json};

    use super::*;
    use crate::bot::tests::{me, services};
    use crate::guest::tests::{Calls, ok, telegram};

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
        services.protected.set(ChatId(-5), true, Some(false));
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
        direct.set_protected(from, true).await.unwrap();
        let services = bot::Services {
            store: Some(Arc::new(store)),
            ..services()
        };
        services.protected.set(ChatId(from), true, Some(false));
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
        let saved: Vec<i64> = saved.into_iter().map(|(chat, _)| chat).collect();
        for chat in [from, to] {
            direct.set_protected(chat, false).await.unwrap();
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
}
