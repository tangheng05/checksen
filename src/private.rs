//! Watches the private chats people connected the bot to (Telegram's Chat Automation). The other
//! person never agreed to be checked, so nothing is ever done in their chat: only the owner of the
//! connection is told, in their own chat with the bot.

use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use moka::sync::Cache;
use teloxide::RequestError;
use teloxide::prelude::*;
use teloxide::types::{
    BusinessConnection, BusinessConnectionId, CopyTextButton, FileId, InlineKeyboardButton,
    InlineKeyboardMarkup, InputFile, Me, MessageId, MessageKind, ParseMode, ReplyParameters,
};
use tokio::sync::Mutex;
use url::Url;

use checksen::verdict::family as words;
use checksen::verdict::{self, Lang};

use crate::banner::Banner;
use crate::bot::{self, Services};
use crate::guard::{Claim, Reply, Warning};
use crate::{errors, family};

/// Telegram finds a bot only by its whole username.
const BOT_NAME: &str = "CheckSen_bot";
const KEPT_FOR: Duration = Duration::from_secs(60 * 60);
const MAX_KEPT: u64 = 100_000;

/// Goes under the steps, because half a name finds nothing.
fn guide(lang: Lang) -> &'static [u8] {
    match lang {
        Lang::Km => include_bytes!("../assets/guard-km.mp4"),
        Lang::En => include_bytes!("../assets/guard-en.mp4"),
    }
}

/// How to turn the guard on, as a silent video with the steps below it, or the steps alone when
/// the video can't be sent.
pub async fn send_steps(
    bot: &Bot,
    chat: ChatId,
    reply_to: Option<MessageId>,
    (lang, ask_family): (Lang, bool),
    owners: &Owners,
) -> ResponseResult<()> {
    let steps = verdict::GUARD_HOW.get(lang);
    let reply = reply_to.map(|id| ReplyParameters::new(id).allow_sending_without_reply());
    // Telegram may refuse the settings link, and the steps work without it. After any other error
    // the first may have arrived.
    for opens_settings in [true, false] {
        let video = match owners.videos.get(lang.code()) {
            Some(known) => InputFile::file_id(known),
            None => InputFile::memory(guide(lang)).file_name("guard.mp4"),
        };
        let mut shown = bot
            .send_animation(chat, video)
            .caption(steps)
            .reply_markup(step_buttons(lang, opens_settings, ask_family));
        shown.reply_parameters = reply.clone();
        match bot::send(shown).await {
            Ok(sent) => {
                if let Some(video) = sent.animation() {
                    owners.videos.insert(lang.code(), video.file.id.clone());
                }
                return Ok(());
            }
            Err(error) => {
                owners.videos.invalidate(lang.code());
                let was_refused = matches!(error, RequestError::Api(_));
                let error = errors::telegram(&error);
                tracing::debug!(error, "could not send the guard video");
                if !was_refused {
                    break;
                }
            }
        }
    }
    let mut plain = bot
        .send_message(chat, steps)
        .reply_markup(step_buttons(lang, false, ask_family));
    plain.reply_parameters = reply;
    bot::send(plain).await?;
    Ok(())
}

/// In the order they are tapped.
fn step_buttons(lang: Lang, opens_settings: bool, ask_family: bool) -> InlineKeyboardMarkup {
    let name = CopyTextButton {
        text: BOT_NAME.to_owned(),
    };
    let copy = verdict::GUARD_COPY_BUTTON.get(lang);
    let mut rows = vec![vec![InlineKeyboardButton::copy_text_button(copy, name)]];
    if opens_settings {
        let settings = Url::parse("tg://settings").expect("a valid link");
        let open = verdict::GUARD_SETTINGS_BUTTON.get(lang);
        rows.push(vec![InlineKeyboardButton::url(open, settings)]);
    }
    if ask_family {
        let ask = words::HELP_BUTTON.get(lang);
        rows.push(vec![InlineKeyboardButton::callback(ask, family::HELP)]);
    }
    InlineKeyboardMarkup::new(rows)
}

/// Whose chats a connection covers, and where to warn them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owner {
    id: UserId,
    chat: ChatId,
    is_enabled: bool,
}

impl From<&BusinessConnection> for Owner {
    fn from(connection: &BusinessConnection) -> Self {
        Self {
            id: connection.user.id,
            chat: connection.user_chat_id.into(),
            is_enabled: connection.is_enabled,
        }
    }
}

/// Connections heard of in the last hour; Telegram is asked about the others.
#[derive(Clone)]
pub struct Owners {
    connections: Cache<BusinessConnectionId, Owner>,
    /// The connection each owner turned on last, which ends the ones before it.
    latest: Cache<UserId, BusinessConnectionId>,
    /// Questions to Telegram that every message of the same connection waits for.
    asking: Cache<BusinessConnectionId, Shared<BoxFuture<'static, ()>>>,
    /// Whether each owner was last told that it's on, held while telling them.
    told: Cache<UserId, Arc<Mutex<Option<bool>>>>,
    /// The guide video in each language, once Telegram has it.
    videos: Cache<&'static str, FileId>,
}

impl Default for Owners {
    fn default() -> Self {
        fn cache<K: Hash + Eq + Send + Sync + 'static, V: Clone + Send + Sync + 'static>()
        -> Cache<K, V> {
            Cache::builder()
                .max_capacity(MAX_KEPT)
                .time_to_live(KEPT_FOR)
                .build()
        }
        Self {
            connections: cache(),
            latest: cache(),
            asking: cache(),
            told: cache(),
            videos: cache(),
        }
    }
}

impl Owners {
    /// Takes in what Telegram says about a connection. Returns whether that turned the guard on
    /// or off for its owner; changing which chats it covers doesn't.
    pub fn update(&self, connection: &BusinessConnection) -> bool {
        let now = Owner::from(connection);
        let before = self.get(&connection.id).map(|owner| owner.is_enabled);
        self.connections.insert(connection.id.clone(), now);
        if now.is_enabled {
            self.latest.insert(now.id, connection.id.clone());
        }
        let replaced = self
            .latest
            .get(&now.id)
            .is_some_and(|latest| latest != connection.id);
        !replaced && before != Some(now.is_enabled)
    }

    /// Takes in an answer to a question, which an update may have overtaken.
    fn found(&self, connection: &BusinessConnection) {
        self.connections
            .entry(connection.id.clone())
            .or_insert(connection.into());
    }

    /// Whether the connection an owner turned on last is still on, or None when none was seen
    /// lately.
    pub fn state(&self, owner: UserId) -> Option<bool> {
        let latest = self.latest.get(&owner).and_then(|id| self.get(&id))?;
        Some(latest.is_enabled)
    }

    fn is_on(&self, owner: UserId) -> bool {
        self.state(owner) == Some(true)
    }

    pub fn is_watching(&self, id: &BusinessConnectionId) -> bool {
        self.get(id).is_some_and(|owner| owner.is_enabled)
    }

    fn get(&self, id: &BusinessConnectionId) -> Option<Owner> {
        let owner = self.connections.get(id)?;
        let is_latest = self
            .latest
            .get(&owner.id)
            .is_none_or(|latest| latest == *id);
        Some(Owner {
            is_enabled: owner.is_enabled && is_latest,
            ..owner
        })
    }
}

pub async fn on_connection(
    bot: Bot,
    connection: BusinessConnection,
    services: Arc<Services>,
) -> ResponseResult<()> {
    // Before anything that waits, so no check goes on with the old state.
    if !services.owners.update(&connection) {
        return Ok(());
    }
    let owner = Owner::from(&connection);
    family::guard_changed(bot.clone(), owner.id, owner.is_enabled, services.clone());
    let lang = language(owner, &services).await;
    let owners = &services.owners;
    // One at a time and from the newest state, so the last word is never the opposite of it.
    let told = owners.told.get_with(owner.id, Arc::default);
    let mut told = told.lock().await;
    let is_on = owners.is_on(owner.id);
    if *told == Some(is_on) {
        return Ok(());
    }
    let text = match is_on {
        true => &verdict::GUARD_ON,
        false => &verdict::GUARD_OFF,
    };
    let still_so = async { owners.is_on(owner.id) == is_on };
    let mut request = bot.send_message(owner.chat, text.get(lang));
    if is_on {
        request = request.link_preview_options(Banner::Guard.above(lang));
    }
    if is_on && services.store.is_some() {
        request = request.reply_markup(InlineKeyboardMarkup::new([[family::button(lang)]]));
    }
    match bot::send_if(request, still_so).await {
        Ok(_) => *told = Some(is_on),
        Err(error) => {
            let error = errors::telegram(&error);
            tracing::debug!(error, "could not say the private chat guard is on or off");
        }
    }
    Ok(())
}

/// Checks a new or edited message off the update queue, so a slow file scan holds up nothing.
pub async fn watch(bot: Bot, msg: Message, me: Me, services: Arc<Services>) -> ResponseResult<()> {
    let running = services.running.clone();
    running.spawn(check(bot, msg, me, services));
    Ok(())
}

async fn check(bot: Bot, msg: Message, me: Me, services: Arc<Services>) {
    let MessageKind::Common(common) = &msg.kind else {
        return;
    };
    let (Some(id), Some(from)) = (&common.business_connection_id, &msg.from) else {
        return;
    };
    let own = bot::own_page(&msg)
        || bot::own_answer(&msg, &me).is_some()
        || bot::from_alerts(&msg, &services);
    if own || bot::sent_by_bot(&msg) || !bot::quietly_checkable(&msg) {
        return;
    }
    let Some(owner) = owner(&bot, id, &services.owners).await else {
        return;
    };
    let guard = &services.guard;
    if !should_check(&msg, owner.id, me.id) || !guard.admit_private(owner.id.0, from.id.0) {
        return;
    }
    family::guard_works(&bot, owner.id, id, &services);
    let lang = language(owner, &services).await;
    let Some(reply) = bot::check_private(&bot, &msg, owner.id.0, lang, &services).await else {
        return;
    };
    // An album arrives as separate messages.
    let about = bot::sent_as(&msg);
    let kind = match reply.is_high_risk() {
        true => Warning::HighRisk,
        false if reply.program => Warning::App,
        false => Warning::Suspicious,
    };
    let (to, by) = (owner.id.0, from.id.0);
    let Some(claim) = guard.claim_warning(to, by, about, kind, reply.only_name) else {
        return;
    };
    let alert = match kind {
        Warning::HighRisk => family::alert::claim(to, by, reply.scam, &services).await,
        _ => None,
    };
    let text = warning(&from.full_name(), &reply, alert.is_some(), lang);
    let mut request = bot
        .send_message(owner.chat, text)
        .parse_mode(ParseMode::Html);
    if let Some(keyboard) = bot::buttons(&services, &reply, true, lang) {
        request = request.reply_markup(keyboard);
    }
    let Some(sent) = warn(&bot, request, id, owner, &claim, &services).await else {
        guard.give_back(claim);
        if let Some(alert) = alert {
            family::alert::give_back(alert, &services);
        }
        return;
    };
    if let Some(summary) = &reply.summary {
        services.stats.count(summary);
    }
    if let Some(context) = &reply.context {
        guard.remember(owner.id.0, context.clone());
        guard.remember_answer(owner.id.0, sent, context.clone());
    }
    if let Some(alert) = alert {
        family::alert::send(&bot, alert, &services).await;
    }
}

/// Returns the warning if it was sent. The connection may be turned off while a file is
/// scanned, or while Telegram asks the bot to wait, when a bigger warning may also come first.
async fn warn(
    bot: &Bot,
    request: <Bot as Requester>::SendMessage,
    id: &BusinessConnectionId,
    to: Owner,
    claim: &Claim,
    services: &Arc<Services>,
) -> Option<MessageId> {
    let owners = &services.owners;
    // Turning it off and on again can give the connection a new id.
    let is_on = async || owners.is_on(to.id) || owner(bot, id, owners).await == Some(to);
    if !is_on().await {
        return None;
    }
    let still_wanted = async { is_on().await && !services.guard.outranked(claim) };
    let sent = bot::send_if(request, still_wanted).await;
    if let Err(error) = &sent {
        if errors::has_left(error) {
            family::changes::left(bot.clone(), to.id.0, services.clone());
        }
        let error = errors::telegram(error);
        tracing::debug!(error, "could not warn someone about a private chat");
    }
    Some(sent.ok()?.id)
}

/// The owner of a connection that is on.
async fn owner(bot: &Bot, id: &BusinessConnectionId, owners: &Owners) -> Option<Owner> {
    if owners.get(id).is_none() {
        let ask = || {
            let asking = look_up(bot.clone(), id.clone(), owners.clone());
            asking.boxed().shared()
        };
        owners.asking.get_with(id.clone(), ask).await;
    }
    owners.get(id).filter(|owner| owner.is_enabled)
}

/// Asks Telegram about a connection, up to three times when it asks the bot to slow down, since
/// many messages can be waiting for the answer.
async fn look_up(bot: Bot, id: BusinessConnectionId, owners: Owners) {
    let request = bot.get_business_connection(id.clone());
    let mut found = request.clone().await;
    let mut left = bot::MAX_WAIT;
    for _ in 0..2 {
        let Err(RequestError::RetryAfter(wait)) = &found else {
            break;
        };
        let Some(rest) = left.checked_sub(wait.duration()) else {
            break;
        };
        left = rest;
        tokio::time::sleep(wait.duration()).await;
        found = request.clone().await;
    }
    match errors::noted(found) {
        Ok(connection) => owners.found(&connection),
        Err(error) => {
            let error = errors::telegram(&error);
            tracing::debug!(error, "could not look up a private chat connection");
        }
    }
    // Later messages ask again.
    owners.asking.invalidate(&id);
}

async fn language(owner: Owner, services: &Services) -> Lang {
    let store = services.store.as_deref();
    services.guard.saved_language(owner.id.0, None, store).await
}

/// Only what another person sent. Telegram's own chat is where login codes arrive.
fn should_check(msg: &Message, owner: UserId, me: UserId) -> bool {
    let other = msg
        .from
        .as_ref()
        .is_some_and(|from| from.id != owner && from.id != me && !from.id.is_telegram());
    other && msg.sender_business_bot.is_none() && msg.chat.id != ChatId::from(me)
}

fn warning(name: &str, reply: &Reply, helper_told: bool, lang: Lang) -> String {
    let around = |verdict: &str| {
        let verdict = match helper_told {
            true => format!("{}\n\n{verdict}", words::HELPER_TOLD.get(lang)),
            false => verdict.to_owned(),
        };
        verdict::guard_warning(name, &verdict, reply.only_app, lang)
    };
    verdict::fit(&around(&reply.text)).unwrap_or_else(|| {
        let failed = verdict::escape(verdict::REPLY_FAILED.get(lang));
        around(&failed)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use serde_json::{Value, json};

    use super::*;
    use crate::bot::tests::{me, services, zipped};
    use crate::downloads::{Downloads, tests::folder};
    use crate::guest::tests::{Calls, Log, dispatch, ok, read, telegram};
    use crate::store::Store;

    const SCAM: &str = "Send me the OTP code now";
    const OWNER: u64 = 7;
    /// Really the owner's own id; different here so a mix-up shows.
    const OWNERS_CHAT: i64 = 71;
    const OTHER: u64 = 8;

    fn connection(id: &str, is_enabled: bool) -> Value {
        json!({
            "id": id, "user_chat_id": OWNERS_CHAT, "date": 0, "is_enabled": is_enabled,
            "user": {"id": OWNER, "is_bot": false, "first_name": "Sok"},
        })
    }

    fn connected(id: &str, is_enabled: bool) -> BusinessConnection {
        serde_json::from_value(connection(id, is_enabled)).unwrap()
    }

    /// What the other person (8) wrote in the owner's chat with them.
    fn sent(extra: Value) -> Value {
        let mut message = json!({
            "message_id": 40, "date": 0, "business_connection_id": "c1",
            "chat": {"id": OTHER, "type": "private", "first_name": "Dara"},
            "from": {"id": OTHER, "is_bot": false, "first_name": "Dara"},
        });
        for (field, value) in extra.as_object().unwrap() {
            message[field] = value.clone();
        }
        message
    }

    fn message(extra: Value) -> Message {
        serde_json::from_value(sent(extra)).unwrap()
    }

    fn answers(method: &str, _: &Value) -> Value {
        match method {
            "getMe" => ok(serde_json::to_value(me()).unwrap()),
            "getBusinessConnection" => ok(connection("c1", true)),
            "getFile" => ok(json!({
                "file_id": "f", "file_unique_id": "u", "file_size": 8, "file_path": "files/1",
            })),
            "sendMessage" => ok(json!({
                "message_id": 1, "date": 0, "text": "sent",
                "chat": {"id": OWNERS_CHAT, "type": "private", "first_name": "Sok"},
            })),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        }
    }

    /// Services whose owner reads English and has just connected the bot.
    async fn watching() -> (Bot, Calls, Arc<Services>) {
        let (bot, calls) = telegram(answers).await;
        let mut services = services();
        services.max_file_bytes = 1024 * 1024;
        services.guard.language(OWNER, Some(Lang::En));
        services.owners.update(&connected("c1", true));
        (bot, calls, Arc::new(services))
    }

    fn warnings(calls: &Calls) -> Vec<String> {
        let sent = calls.of("sendMessage");
        let texts = sent
            .iter()
            .map(|body| body["text"].as_str().unwrap().to_owned());
        texts.collect()
    }

    /// Everything the bot asked of Telegram may only reach the owner, in their chat with it.
    fn assert_only_the_owner_is_reached(calls: &Calls) {
        for method in calls.methods() {
            for body in calls.of(&method) {
                match method.as_str() {
                    // Only reads: who made the connection, and the message's own file.
                    "getBusinessConnection" | "getFile" => {}
                    "sendMessage" => {
                        assert_eq!(body["chat_id"], json!(OWNERS_CHAT), "{body}");
                        assert!(body.get("reply_parameters").is_none(), "{body}");
                        assert!(body.get("business_connection_id").is_none(), "{body}");
                    }
                    other => panic!("{other} was called: {body}"),
                }
            }
        }
    }

    /// Nothing about the message, its sender or the owner is in a log.
    fn assert_tells_nothing(log: &Log) {
        let log = log.text();
        for private in [
            "OTP",
            "See you",
            "ABA.apk",
            "012345678",
            "Dara",
            "Bopha",
            "Sok",
        ] {
            assert!(!log.contains(private), "{private}: {log}");
        }
    }

    #[test]
    fn only_what_another_person_sends_the_owner_is_checked() {
        let checked = |extra| should_check(&message(extra), UserId(OWNER), me().id);
        assert!(checked(json!({"text": SCAM})));
        let from = |id: u64| json!({"id": id, "is_bot": false, "first_name": "Telegram"});
        for skipped in [
            json!({"text": SCAM, "from": null}),
            json!({"text": SCAM, "from": from(OWNER)}),
            json!({"text": SCAM, "from": from(99)}),
            json!({"text": SCAM, "from": from(777_000)}),
            json!({"text": SCAM, "sender_business_bot": from(98)}),
            json!({"text": SCAM, "chat": {"id": 99, "type": "private", "first_name": "CheckSen"}}),
        ] {
            assert!(!checked(skipped.clone()), "{skipped}");
        }
    }

    #[test]
    fn an_update_replaces_what_is_known_and_an_answer_never_does() {
        let owners = Owners::default();
        let on = |id: &str| {
            let owner = owners.get(&BusinessConnectionId(id.to_owned()));
            owner.map(|owner| owner.is_enabled)
        };
        assert_eq!(on("c1"), None);
        assert!(owners.update(&connected("c1", true)));
        assert_eq!(on("c1"), Some(true));
        assert!(!owners.update(&connected("c1", true)), "nothing changed");
        assert!(owners.update(&connected("c1", false)));
        assert_eq!(on("c1"), Some(false));
        // Asked for before it was turned off, and answered after.
        owners.found(&connected("c1", true));
        assert_eq!(on("c1"), Some(false));

        assert!(owners.update(&connected("c2", true)));
        assert!(owners.update(&connected("c3", true)));
        assert_eq!((on("c2"), on("c3")), (Some(false), Some(true)));
        assert!(!owners.update(&connected("c2", false)), "c3 is still on");
        assert_eq!(on("c3"), Some(true));
    }

    fn sent_video(body: &Value) -> Value {
        json!({"message_id": 1, "date": 1, "chat": {"id": body["chat_id"].as_str().and_then(|id| id.parse::<i64>().ok()).or(body["chat_id"].as_i64()),
                "type": "private", "first_name": "Sok"},
            "animation": {"file_id": "known", "file_unique_id": "u", "file_size": 9, "mime_type": "video/mp4",
                "width": 720, "height": 960, "duration": 14}})
    }

    #[tokio::test]
    async fn the_guard_steps_come_with_the_video_uploaded_once() {
        let (bot, calls) = telegram(|_, body| ok(sent_video(body))).await;
        let owners = Owners::default();
        for lang in [Lang::Km, Lang::En, Lang::Km] {
            send_steps(&bot, ChatId(7), None, (lang, false), &owners)
                .await
                .unwrap();
        }
        let sent = calls.of("sendAnimation");
        let videos: Vec<_> = sent.iter().map(|body| body["animation"].clone()).collect();
        assert_eq!(videos[2], "known", "{videos:?}");
        assert!(videos[..2].iter().all(|video| *video != "known"));
        assert_eq!(sent[2]["caption"], verdict::GUARD_HOW.get(Lang::Km));
        assert!(
            sent[1]["caption"]
                .as_str()
                .unwrap()
                .contains("Paste CheckSen_bot")
        );
        assert!(calls.of("sendMessage").is_empty());
    }

    #[tokio::test]
    async fn without_the_video_the_steps_still_come() {
        let (bot, calls) = telegram(|method, body| match method {
            "sendAnimation" => {
                json!({"ok": false, "error_code": 400, "description": "Bad Request"})
            }
            _ => answers(method, body),
        })
        .await;
        let owners = Owners::default();
        send_steps(&bot, ChatId(7), None, (Lang::En, false), &owners)
            .await
            .unwrap();
        let sent = calls.of("sendMessage").remove(0);
        assert_eq!(sent["text"], verdict::GUARD_HOW.get(Lang::En));
        assert!(sent["reply_markup"].to_string().contains("CheckSen_bot"));
    }

    #[tokio::test]
    async fn the_buttons_copy_the_name_and_then_open_settings() {
        let (bot, calls) = telegram(|_, body| ok(sent_video(body))).await;
        let owners = Owners::default();
        for ask_family in [false, true] {
            let to = ChatId(7);
            send_steps(&bot, to, None, (Lang::En, ask_family), &owners)
                .await
                .unwrap();
            let sent = calls.of("sendAnimation").pop().unwrap();
            let markup = match sent["reply_markup"].as_str() {
                Some(markup) => serde_json::from_str(markup).unwrap(),
                None => sent["reply_markup"].clone(),
            };
            let rows = markup["inline_keyboard"].as_array().unwrap();
            assert_eq!(rows[0][0]["copy_text"]["text"], BOT_NAME);
            assert_eq!(rows[1][0]["url"], "tg://settings");
            assert_eq!(rows.len(), if ask_family { 3 } else { 2 });
        }
    }

    #[tokio::test]
    async fn a_refused_settings_button_costs_only_that_button() {
        let (bot, calls) = telegram(|_, body| match body.to_string().contains("tg://settings") {
            true => json!({"ok": false, "error_code": 400,
                "description": "Bad Request: BUTTON_URL_INVALID"}),
            false => ok(sent_video(body)),
        })
        .await;
        let owners = Owners::default();
        send_steps(&bot, ChatId(7), None, (Lang::En, true), &owners)
            .await
            .unwrap();
        let shown = calls.of("sendAnimation").pop().unwrap().to_string();
        assert!(shown.contains(BOT_NAME) && shown.contains(family::HELP));
        assert!(calls.of("sendMessage").is_empty());
    }

    #[test]
    fn the_videos_and_their_caption_fit() {
        for lang in [Lang::Km, Lang::En] {
            assert!(guide(lang).len() < 3 * 1024 * 1024);
            assert!(verdict::GUARD_HOW.get(lang).encode_utf16().count() <= 1024);
        }
    }

    #[tokio::test]
    async fn the_owner_is_told_when_the_guard_goes_on_or_off() {
        let (bot, calls) = telegram(answers).await;
        let services = Arc::new(services());
        for (lang, enabled) in [
            (Lang::En, true),
            (Lang::En, true),
            (Lang::En, false),
            (Lang::Km, true),
        ] {
            services.guard.language(OWNER, Some(lang));
            on_connection(bot.clone(), connected("c1", enabled), services.clone())
                .await
                .unwrap();
        }
        assert_eq!(
            warnings(&calls),
            [
                verdict::GUARD_ON.get(Lang::En),
                verdict::GUARD_OFF.get(Lang::En),
                verdict::GUARD_ON.get(Lang::Km),
            ]
        );
        assert_only_the_owner_is_reached(&calls);
    }

    #[tokio::test]
    async fn a_scam_from_someone_is_told_only_to_the_owner_through_the_real_dispatcher() {
        let (bot, calls) = telegram(answers).await;
        let services = Arc::new(services());
        services.guard.language(OWNER, Some(Lang::En));
        let log = Log::default();
        let logging = log.start();
        let update = read(&json!({"update_id": 1, "business_connection": connection("c1", true)}));
        dispatch(&bot, &services, vec![update]).await;
        let edited = json!({"text": SCAM, "message_id": 41, "edit_date": 1});
        let updates = [
            json!({"update_id": 2, "business_message": sent(json!({"text": SCAM}))}),
            json!({"update_id": 3, "edited_business_message": sent(edited)}),
        ];
        dispatch(&bot, &services, updates.iter().map(read).collect()).await;
        let all_sent = async {
            while calls.of("sendMessage").len() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), all_sent)
            .await
            .expect("two warnings");
        while services.stats.counted() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(logging);
        assert_tells_nothing(&log);
        let texts = warnings(&calls);
        assert_eq!(texts[0], verdict::GUARD_ON.get(Lang::En));
        for text in &texts[1..] {
            assert!(text.starts_with("🛡 <b>Careful with Dara</b>\n"), "{text}");
            assert!(text.contains("🔴 High risk"), "{text}");
        }
        for warning in &calls.of("sendMessage")[1..] {
            assert_eq!(warning["parse_mode"], "HTML");
        }
        // The dispatcher asks who the bot is when it starts.
        let calls = calls.without("getMe");
        assert_only_the_owner_is_reached(&calls);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_kind_of_message_makes_a_call_about_the_other_persons_chat() {
        let (bot, calls, services) = watching().await;
        let file = |name: &str, mime: &str| {
            json!({"file_id": "f", "file_unique_id": name, "file_size": 8, "file_name": name,
                   "mime_type": mime, "duration": 3, "width": 1, "height": 1})
        };
        let origin = json!({"type": "user", "date": 0,
            "sender_user": {"id": 9, "is_bot": false, "first_name": "Bopha"}});
        let kinds = [
            json!({"text": SCAM}),
            json!({"text": SCAM, "forward_origin": origin}),
            json!({"photo": [file("p", "image/png")], "caption": SCAM}),
            json!({"photo": [file("p2", "image/png")], "caption": SCAM, "media_group_id": "a"}),
            json!({"document": file("ABA.apk", "application/vnd.android.package-archive"),
                   "caption": SCAM}),
            json!({"voice": file("v", "audio/ogg"), "caption": SCAM}),
            json!({"audio": file("a.mp3", "audio/mpeg"), "caption": SCAM}),
            json!({"video": file("clip.mp4.apk", "video/mp4"), "caption": SCAM}),
        ];
        let expected = kinds.len();
        let log = Log::default();
        let logging = log.start();
        for (id, kind) in kinds.into_iter().enumerate() {
            let mut msg = sent(kind);
            msg["message_id"] = (100 + id).into();
            // One contact's warnings would reach the hour's limit.
            for whose in ["from", "chat"] {
                msg[whose]["id"] = (200 + id).into();
            }
            let msg = serde_json::from_value(msg).unwrap();
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(calls.of("sendMessage").len(), id + 1);
        }
        for quiet in [
            json!({"text": "See you at 6"}),
            json!({"contact": {"phone_number": "012345678", "first_name": "Dara"}}),
            json!({"video_note": {"file_id": "n", "file_unique_id": "n", "length": 1,
                                  "duration": 1, "file_size": 8}}),
            json!({"location": {"latitude": 1.0, "longitude": 1.0}}),
        ] {
            check(bot.clone(), message(quiet), me(), services.clone()).await;
        }
        drop(logging);
        assert_tells_nothing(&log);
        assert_eq!(calls.of("sendMessage").len(), expected);
        assert_only_the_owner_is_reached(&calls);
        assert!(calls.of("getBusinessConnection").is_empty(), "it is known");
    }

    #[tokio::test]
    async fn an_unknown_connection_is_asked_about_once_and_an_off_one_is_never_checked() {
        for (enabled, warned) in [(true, 2), (false, 0)] {
            let (bot, calls) = telegram(move |method, body| match method {
                "getBusinessConnection" => ok(connection("c1", enabled)),
                _ => answers(method, body),
            })
            .await;
            let services = Arc::new(services());
            let log = Log::default();
            let logging = log.start();
            for id in [40, 41] {
                let msg = message(json!({"text": SCAM, "message_id": id}));
                check(bot.clone(), msg, me(), services.clone()).await;
            }
            drop(logging);
            assert_tells_nothing(&log);
            assert_eq!(
                calls.of("getBusinessConnection"),
                [json!({"business_connection_id": "c1"})]
            );
            assert_eq!(calls.of("sendMessage").len(), warned);
            assert_only_the_owner_is_reached(&calls);
        }
        let (bot, calls) = telegram(|_, _| json!({"ok": false, "error_code": 400})).await;
        let msg = message(json!({"text": SCAM}));
        check(bot, msg, me(), Arc::new(services())).await;
        assert_eq!(calls.methods(), ["getBusinessConnection"]);
    }

    /// How many warnings there are when `changes` arrive while a file is fetched.
    async fn warned_after(changes: Vec<BusinessConnection>) -> usize {
        let running: Arc<OnceLock<Arc<Services>>> = Arc::default();
        let seen = running.clone();
        let (bot, calls) = telegram(move |method, body| {
            if method == "getFile" {
                let services = seen.get().unwrap();
                for change in &changes {
                    services.owners.update(change);
                }
            }
            answers(method, body)
        })
        .await;
        let services = Arc::new(services());
        assert!(running.set(services.clone()).is_ok());
        services.owners.update(&connected("c1", true));
        let photo = json!([{"file_id": "f", "file_unique_id": "u", "file_size": 8,
                            "width": 1, "height": 1}]);
        let msg = message(json!({"photo": photo, "caption": SCAM}));
        check(bot, msg, me(), services).await;
        assert_only_the_owner_is_reached(&calls);
        assert!(calls.of("getBusinessConnection").is_empty());
        calls.of("sendMessage").len()
    }

    #[tokio::test]
    async fn a_warning_follows_the_owner_to_a_new_connection() {
        let someone = |id: &str| {
            let mut connection = connection(id, true);
            connection["user"]["id"] = 9.into();
            serde_json::from_value::<BusinessConnection>(connection).unwrap()
        };
        let off = || connected("c1", false);
        for (changes, warned) in [
            (vec![], 1),
            (vec![off()], 0),
            (vec![off(), connected("c1", true)], 1),
            (vec![off(), connected("c2", true)], 1),
            (vec![connected("c2", true)], 1),
            (vec![connected("c2", true), connected("c2", false)], 0),
            (vec![off(), someone("c9")], 0),
            (vec![someone("c9")], 1),
        ] {
            let name = format!("{changes:?}");
            assert_eq!(warned_after(changes).await, warned, "{name}");
        }
    }

    #[tokio::test]
    async fn an_unknown_connection_is_asked_about_again_after_a_wait() {
        for (refusals, asked, warned) in [
            (vec![busy(1)], 2, true),
            (vec![busy(1), busy(1)], 3, true),
            (vec![busy(1), busy(1), busy(1)], 3, false),
            // Together over the 30 seconds.
            (vec![busy(1), busy(30)], 2, false),
        ] {
            let left = std::sync::Mutex::new(refusals.into_iter());
            let (bot, calls) = telegram(move |method, body| {
                let refusal = match method {
                    "getBusinessConnection" => left.lock().unwrap().next(),
                    _ => None,
                };
                refusal.unwrap_or_else(|| answers(method, body))
            })
            .await;
            let services = Arc::new(services());
            let says = |id: i32| {
                let msg = message(json!({"text": SCAM, "message_id": id}));
                check(bot.clone(), msg, me(), services.clone())
            };
            let burst = futures::future::join_all((100..300).map(says));
            let in_time = tokio::time::timeout(Duration::from_secs(10), burst).await;
            assert!(in_time.is_ok(), "{asked} questions");
            // One question for all of them.
            assert_eq!(calls.of("getBusinessConnection").len(), asked);
            // The most in an hour.
            assert_eq!(calls.of("sendMessage").len(), if warned { 3 } else { 0 });
            if !warned {
                says(300).await;
                assert_eq!(calls.of("getBusinessConnection").len(), asked + 1);
                assert_eq!(
                    calls.of("sendMessage").len(),
                    1,
                    "a later message asks again"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_last_word_about_the_guard_is_the_truth() {
        for round in 0..40 {
            let last = round % 2 == 0;
            let (bot, calls) = telegram(answers).await;
            let services = Arc::new(services());
            services.guard.language(OWNER, Some(Lang::En));
            for (id, states) in [(1, vec![last]), (2, vec![!last, last]), (4, vec![!last])] {
                let states = states.iter().zip(id..);
                let updates = states.map(|(is_enabled, id)| {
                    let change = connection("c1", *is_enabled);
                    read(&json!({"update_id": id, "business_connection": change}))
                });
                dispatch(&bot, &services, updates.collect()).await;
                let told = warnings(&calls);
                let now = if id == 4 { !last } else { last };
                let says = if now {
                    verdict::GUARD_ON
                } else {
                    verdict::GUARD_OFF
                };
                assert_eq!(told.last().unwrap(), says.get(Lang::En), "{told:?}");
            }
        }
    }

    #[tokio::test]
    async fn someone_is_never_told_it_is_on_after_turning_it_off() {
        let (bot, calls) = telegram(answers).await;
        let services = Arc::new(services());
        services.guard.language(OWNER, Some(Lang::En));
        let told = services.owners.told.get_with(UserId(OWNER), Arc::default);
        let telling = told.lock().await;
        let change = |on| on_connection(bot.clone(), connected("c1", on), services.clone());
        let turned_on = tokio::spawn(change(true));
        while !services.owners.is_on(UserId(OWNER)) {
            tokio::task::yield_now().await;
        }
        let turned_off = tokio::spawn(change(false));
        while services.owners.is_on(UserId(OWNER)) {
            tokio::task::yield_now().await;
        }
        drop(telling);
        for change in [turned_on, turned_off] {
            change.await.unwrap().unwrap();
        }
        assert_eq!(warnings(&calls), [verdict::GUARD_OFF.get(Lang::En)]);
    }

    #[tokio::test]
    async fn turning_it_off_during_a_check_stops_the_warning() {
        let running: Arc<OnceLock<Arc<Services>>> = Arc::default();
        let seen = running.clone();
        let (bot, calls) = telegram(move |method, body| {
            if method == "getFile" {
                let services = seen.get().unwrap();
                services.owners.update(&connected("c1", false));
            }
            answers(method, body)
        })
        .await;
        let services = Arc::new(services());
        assert!(running.set(services.clone()).is_ok());
        services.owners.update(&connected("c1", true));
        let photo = json!([{"file_id": "f", "file_unique_id": "u", "file_size": 8,
                            "width": 1, "height": 1}]);
        let msg = message(json!({"photo": photo, "caption": SCAM}));
        check(bot, msg, me(), services).await;
        assert_eq!(calls.methods(), ["getFile"]);
    }

    #[tokio::test]
    async fn a_slash_or_a_tag_never_hides_a_scam() {
        for start in [
            "/ ",
            "/\n",
            "/x ",
            "/check ",
            "/help ",
            "/roll@DiceBot ",
            "@CheckSen_bot ",
        ] {
            let (bot, calls, services) = watching().await;
            let msg = message(json!({"text": format!("{start}{SCAM}")}));
            check(bot, msg, me(), services).await;
            assert_eq!(calls.of("sendMessage").len(), 1, "{start:?}");
        }
    }

    #[tokio::test]
    async fn a_message_is_warned_about_once_and_can_be_asked_about() {
        let (bot, calls, services) = watching().await;
        let context = || services.guard.context(OWNER);
        assert!(context().is_none());
        for text in [SCAM, SCAM, "Send me the OTP code right now"] {
            let msg = message(json!({"text": text}));
            check(bot.clone(), msg, me(), services.clone()).await;
        }
        assert_eq!(calls.of("sendMessage").len(), 1);
        assert_eq!(services.stats.counted(), 1);
        let context = context().unwrap();
        assert!(services.guard.just_warned(OWNER));
        assert!(services.guard.answered(OWNER, MessageId(1)).is_some());
        for (lang, about) in [
            (Lang::Km, "↩️ ចំពោះសារដែលខ្ញុំបានព្រមានអ្នក៖\n"),
            (Lang::En, "↩️ About the message I warned you about:\n"),
        ] {
            let recap = context.recap(lang);
            assert!(recap.starts_with(about), "{recap}");
        }
        assert!(services.guard.context(OTHER).is_none());
    }

    fn person(id: u64, name: &str) -> Value {
        json!({"id": id, "is_bot": false, "first_name": name})
    }

    #[tokio::test]
    async fn a_chatty_contact_does_not_silence_a_warning_about_another() {
        let (bot, calls, services) = watching().await;
        for id in 100..350 {
            let msg = message(json!({"text": "hi", "message_id": id}));
            check(bot.clone(), msg, me(), services.clone()).await;
        }
        assert!(calls.methods().is_empty());
        let msg = message(json!({"text": SCAM, "from": person(9, "Bopha")}));
        check(bot, msg, me(), services).await;
        assert_eq!(warnings(&calls).len(), 1);
    }

    #[tokio::test]
    async fn a_contact_who_floods_is_warned_about_three_times_an_hour() {
        let (bot, calls, services) = watching().await;
        for id in 100..300 {
            let msg = message(json!({"text": SCAM, "message_id": id}));
            check(bot.clone(), msg, me(), services.clone()).await;
        }
        assert_eq!(warnings(&calls).len(), 3);
        let msg = message(json!({"text": SCAM, "from": person(9, "Bopha")}));
        check(bot, msg, me(), services).await;
        assert_eq!(warnings(&calls).len(), 4);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_album_is_warned_about_once() {
        let (bot, calls, services) = watching().await;
        let part = |id: i32, album: &str, chat: u64| {
            message(json!({
                "message_id": id, "media_group_id": album,
                "chat": {"id": chat, "type": "private", "first_name": "Dara"},
                "document": {"file_id": "f", "file_unique_id": id.to_string(), "file_size": 8,
                    "file_name": "ABA.apk",
                    "mime_type": "application/vnd.android.package-archive"},
            }))
        };
        for (id, album, chat, warned) in [
            (50, "a", OTHER, 1),
            (51, "a", OTHER, 1),
            (52, "a", OTHER, 1),
            (53, "b", OTHER, 2),
            (54, "a", 9, 3),
        ] {
            let msg = part(id, album, chat);
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(warnings(&calls).len(), warned, "{id}");
        }
    }

    const DECOY: &str = "Pay 10,000 riel to verify your bank account. Call 012 345 678";

    fn levels(calls: &Calls) -> Vec<&'static str> {
        let level = |text: &String| match text.contains("🔴 High risk") {
            true => "high",
            false if text.contains("🟠 Suspicious") => "suspicious",
            false => "none",
        };
        warnings(calls).iter().map(level).collect()
    }

    #[tokio::test]
    async fn suspicious_messages_do_not_hide_a_high_risk_one() {
        let (bot, calls, services) = watching().await;
        let decoys = (100..105).map(|id| (id, DECOY));
        let scams = (200..205).map(|id| (id, SCAM));
        for (id, text) in decoys.chain(scams).chain([(300, DECOY)]) {
            let msg = message(json!({"text": text, "message_id": id}));
            check(bot.clone(), msg, me(), services.clone()).await;
        }
        let expected = [["suspicious"; 3], ["high"; 3]].concat();
        assert_eq!(levels(&calls), expected);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn smaller_warnings_do_not_hide_an_app() {
        let app = |id: i32, size: u32| {
            message(json!({"message_id": id, "document": {"file_id": "f",
                "file_unique_id": size.to_string(), "file_size": size,
                "file_name": "Wedding invitation.apk"}}))
        };
        let decoy = |id: i32| message(json!({"text": DECOY, "message_id": id}));
        for size in [8, 60 * 1024 * 1024] {
            for before in [vec![decoy(1), decoy(2), decoy(3)], vec![decoy(4)]] {
                let (bot, calls, services) = watching().await;
                let warned = before.len() + 1;
                // The last one is an edit of the fourth message, or a new message.
                for msg in before.into_iter().chain([app(4, size), decoy(4)]) {
                    check(bot.clone(), msg, me(), services.clone()).await;
                }
                let texts = warnings(&calls);
                assert_eq!(texts.len(), warned, "{size}");
                let last = &texts[warned - 1];
                assert!(
                    last.contains("Wedding") && last.contains("Android"),
                    "{last}"
                );
            }
        }
    }

    #[tokio::test]
    async fn each_kind_of_warning_has_its_own_limit_and_only_a_bigger_one_follows() {
        let part = |id: i32, what: &str, album: bool| {
            let mut msg = sent(json!({"message_id": id}));
            let words = if what == "suspicious" { DECOY } else { SCAM };
            if what.starts_with("app") {
                msg["document"] = json!({"file_id": "f", "file_unique_id": id.to_string(),
                    "file_size": 60 * 1024 * 1024, "file_name": "Wedding invitation.apk"});
            } else if album {
                msg["photo"] = json!([{"file_id": "f", "file_unique_id": id.to_string(),
                    "file_size": 8, "width": 1, "height": 1}]);
            } else {
                msg["text"] = words.into();
            }
            if what == "app edited" || (album && what != "app") {
                msg["caption"] = words.into();
            }
            if album {
                msg["media_group_id"] = "a".into();
            }
            serde_json::from_value::<Message>(msg).unwrap()
        };
        let (low, app, high) = ("suspicious", "app", "high");
        let new = |kinds: &[&'static str]| (1..).zip(kinds.to_vec()).collect::<Vec<_>>();
        let same = |kinds: &[&'static str]| kinds.iter().map(|&kind| (1, kind)).collect();
        for (messages, album, expected) in [
            (
                new(&[app, app, app, app, high]),
                false,
                vec![app, app, app, high],
            ),
            (
                new(&[low, low, low, low, app, high]),
                false,
                vec![low, low, low, app, high],
            ),
            (
                new(&[high, high, high, high, app, low]),
                false,
                vec![high, high, high, app, low],
            ),
            (new(&[app; 200]), false, vec![app; 3]),
            (same(&[app, "app edited", app]), false, vec![app, high]),
            (
                same(&[low, app, low, high, app]),
                false,
                vec![low, app, high],
            ),
            (
                new(&[low, low, app, app, low, high, high, app]),
                true,
                vec![low, app, high],
            ),
            (new(&[high, app, low]), true, vec![high]),
            (new(&[app, low, high]), true, vec![app, high]),
        ] {
            let (bot, calls, services) = watching().await;
            for &(id, what) in &messages {
                let msg = part(id, what, album);
                check(bot.clone(), msg, me(), services.clone()).await;
            }
            let shown: Vec<_> = levels(&calls)
                .into_iter()
                .zip(warnings(&calls))
                .map(
                    |(level, text)| match text.contains("Wedding") && level == low {
                        true => app,
                        false => level,
                    },
                )
                .collect();
            assert_eq!(shown, expected, "{messages:?}");
        }
    }

    #[tokio::test]
    async fn an_edit_or_an_album_does_not_hide_a_high_risk_part() {
        let photo = |id: &str| {
            json!([{"file_id": "f", "file_unique_id": id, "file_size": 8,
                    "width": 1, "height": 1}])
        };
        let edit = |text: &str| message(json!({"text": text}));
        let part = |id: i32, text: &str| {
            message(
                json!({"message_id": id, "media_group_id": "a", "caption": text,
                           "photo": photo(&id.to_string())}),
            )
        };
        for messages in [
            [
                edit(DECOY),
                edit(DECOY),
                edit(SCAM),
                edit(DECOY),
                edit(SCAM),
            ],
            [
                part(1, DECOY),
                part(2, DECOY),
                part(3, SCAM),
                part(4, DECOY),
                part(5, SCAM),
            ],
        ] {
            let (bot, calls, services) = watching().await;
            for msg in messages {
                check(bot.clone(), msg, me(), services.clone()).await;
            }
            assert_eq!(levels(&calls), ["suspicious", "high"]);
        }
    }

    #[tokio::test]
    async fn a_high_risk_edit_that_failed_to_send_can_be_tried_again() {
        let refusal = json!({"ok": false, "error_code": 400, "description": "Bad Request"});
        let (bot, calls, services) = refusing(vec![refusal]).await;
        // The first is refused, and so leaves room for the suspicious one after it.
        for (text, sent, counted) in [
            (SCAM, 1, 0),
            (DECOY, 2, 1),
            (DECOY, 2, 1),
            (SCAM, 3, 2),
            (SCAM, 3, 2),
        ] {
            let msg = message(json!({"text": text}));
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(calls.of("sendMessage").len(), sent);
            assert_eq!(services.stats.counted(), counted);
        }
    }

    /// Telegram refuses the first warnings with `refusals`, then takes them.
    async fn refusing(refusals: Vec<Value>) -> (Bot, Calls, Arc<Services>) {
        let refusals = std::sync::Mutex::new(refusals.into_iter());
        let (bot, calls) = telegram(move |method, body| {
            let refusal = match method {
                "sendMessage" => refusals.lock().unwrap().next(),
                _ => None,
            };
            refusal.unwrap_or_else(|| answers(method, body))
        })
        .await;
        let services = Arc::new(services());
        services.owners.update(&connected("c1", true));
        (bot, calls, services)
    }

    fn busy(seconds: u32) -> Value {
        json!({"ok": false, "error_code": 429, "parameters": {"retry_after": seconds},
               "description": format!("Too Many Requests: retry after {seconds}")})
    }

    #[tokio::test]
    async fn an_edit_tries_again_after_a_warning_that_failed_to_send() {
        let refusal = json!({"ok": false, "error_code": 400, "description": "Bad Request"});
        // More failures than warnings in an hour: only the ones sent count.
        let (bot, calls, services) = refusing(vec![refusal; 4]).await;
        for tries in 1..=6 {
            check(
                bot.clone(),
                message(json!({"text": SCAM, "edit_date": tries})),
                me(),
                services.clone(),
            )
            .await;
            assert_eq!(calls.of("sendMessage").len(), tries.min(5));
            assert_eq!(services.stats.counted(), i64::from(tries >= 5));
        }
    }

    #[tokio::test]
    async fn a_warning_waits_once_when_telegram_is_briefly_busy() {
        for (refusals, sent, counted) in [
            (vec![busy(1)], 2, 1),
            (vec![busy(1), busy(1)], 2, 0),
            (vec![busy(31)], 1, 0),
        ] {
            let (bot, calls, services) = refusing(refusals).await;
            let msg = message(json!({"text": SCAM}));
            check(bot, msg, me(), services.clone()).await;
            assert_eq!(calls.of("sendMessage").len(), sent);
            assert_eq!(services.stats.counted(), counted);
            assert_only_the_owner_is_reached(&calls);
        }
    }

    async fn until_one_is_sent(calls: &Calls) {
        let sent = async {
            while calls.of("sendMessage").is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let in_time = tokio::time::timeout(Duration::from_secs(60), sent).await;
        in_time.expect("no warning was sent");
    }

    #[tokio::test]
    async fn a_smaller_warning_told_to_wait_never_follows_a_bigger_one() {
        let (bot, calls, services) = refusing(vec![busy(2)]).await;
        services.guard.language(OWNER, Some(Lang::En));
        let edit = |text: &str| {
            let msg = message(json!({"text": text}));
            check(bot.clone(), msg, me(), services.clone())
        };
        let while_waiting = async {
            until_one_is_sent(&calls).await;
            edit(SCAM).await;
        };
        tokio::join!(edit(DECOY), while_waiting);
        // The first is the one Telegram refused.
        assert_eq!(levels(&calls), ["suspicious", "high"]);
        assert_eq!(services.stats.counted(), 1);
    }

    #[tokio::test]
    async fn turning_it_off_while_waiting_for_telegram_stops_the_warning() {
        let (bot, calls, services) = refusing(vec![busy(1)]).await;
        let msg = message(json!({"text": SCAM}));
        let checking = check(bot, msg, me(), services.clone());
        let off = async {
            until_one_is_sent(&calls).await;
            services.owners.update(&connected("c1", false));
        };
        tokio::join!(checking, off);
        assert_eq!(calls.of("sendMessage").len(), 1);
        assert_eq!(services.stats.counted(), 0);
    }

    #[tokio::test]
    async fn an_account_named_like_a_bank_counts_without_being_called_forwarded() {
        let (bot, calls, services) = watching().await;
        for (id, name) in [(40, "Dara"), (41, "ABA Bank Support")] {
            for (id, text) in [(id, "Call 012 345 678"), (id + 10, "See you at 6")] {
                let from = json!({"id": OTHER, "is_bot": false, "first_name": name});
                let msg = message(json!({"text": text, "from": from, "message_id": id}));
                check(bot.clone(), msg, me(), services.clone()).await;
            }
        }
        let texts = warnings(&calls);
        let [text] = texts.as_slice() else {
            panic!("{texts:?}");
        };
        assert!(
            text.starts_with("🛡 <b>Careful with ABA Bank Support</b>"),
            "{text}"
        );
        assert!(
            text.contains(
                "This account is named like ABA, but ABA never messages people from personal accounts."
            ),
            "{text}"
        );
        assert!(!text.to_lowercase().contains("forwarded"), "{text}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_program_is_warned_about_and_an_ordinary_file_is_not() {
        let folder = folder("app");
        let path = folder.join("file");
        let served = path.clone();
        // A local Bot API server hands out paths.
        let (bot, calls) = telegram(move |method, body| match method {
            "getFile" => ok(
                json!({"file_id": "f", "file_unique_id": "u", "file_size": 8,
                                   "file_path": served}),
            ),
            _ => answers(method, body),
        })
        .await;
        let mut services = services();
        services.max_file_bytes = 1024 * 1024;
        services.downloads = Downloads::new(true);
        services.guard.language(OWNER, Some(Lang::En));
        services.owners.update(&connected("c1", true));
        let services = Arc::new(services);
        let zip = zipped(&[("Wedding invitation.apk", b"app")]);
        let photos = zipped(&[("1.jpg", b"photo"), ("2.jpg", b"photo")]);
        for (id, name, bytes, warned) in [
            (1, "Wedding invitation.apk", b"PK\x03\x04".as_slice(), 1),
            (2, "Wedding invitation.zip", &zip, 2),
            (3, "Menu.pdf", b"%PDF-1.4", 2),
            (4, "Wedding.zip", &photos, 2),
            (5, "Wedding invitation.exe", b"MZ", 3),
        ] {
            std::fs::write(&path, bytes).unwrap();
            let msg = message(json!({"message_id": id, "document": {"file_id": "f",
                "file_unique_id": name, "file_size": 8, "file_name": name}}));
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(warnings(&calls).len(), warned, "{name}");
        }
        std::fs::write(&path, b"photo").unwrap();
        let photo = json!([{"file_id": "f", "file_unique_id": "u", "file_size": 8,
                            "width": 1, "height": 1}]);
        check(bot, message(json!({"photo": photo})), me(), services).await;
        let texts = warnings(&calls);
        assert_eq!(texts.len(), 3);
        for text in texts {
            assert!(text.contains("🟠 Suspicious"), "{text}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_big_archive_is_opened_like_a_small_one() {
        let folder = crate::downloads::tests::folder("private-big");
        let path = folder.join("1");
        let shown = path.to_str().unwrap().to_owned();
        let (bot, calls) = telegram(move |method, body| match method {
            "getFile" => ok(
                json!({"file_id": "f", "file_unique_id": "u", "file_size": 8,
                                   "file_path": shown}),
            ),
            _ => answers(method, body),
        })
        .await;
        let mut services = services();
        services.max_file_bytes = 150 * 1024 * 1024;
        services.downloads = crate::downloads::Downloads::new(true);
        services.guard.language(OWNER, Some(Lang::En));
        services.owners.update(&connected("c1", true));
        let services = Arc::new(services);
        let fake = zipped(&[("បញ្ជីឈ្មោះ.xlsx.exe", b"MZ")]);
        let photos = zipped(&[("1.jpg", b"\xff\xd8\xff")]);
        let mb = 1024 * 1024;
        let caption = "២០២៦ - កំណែសម្រាប់កុំព្យូទ័រ\n\nបើកនៅលើកុំព្យូទ័រ\n\nមើលបញ្ជីអ្នកចូលរួមព្រឹត្តិការណ៍";
        for (id, name, size, bytes, warns) in [
            (1, "បញ្ជីអញ្ជើញសប្បុរសធម៌_xlsx.rar", 26 * mb, &fake, true),
            (2, "photos.zip", 26 * mb, &photos, false),
            (3, "list.zip", 151 * mb, &fake, false),
        ] {
            std::fs::write(&path, bytes).unwrap();
            let msg = message(json!({"message_id": id, "from": person(200 + id, "Dara"),
                "caption": caption, "document": {"file_id": "f",
                "file_unique_id": id.to_string(), "file_size": size, "file_name": name}}));
            let before = warnings(&calls).len();
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(warnings(&calls).len() > before, warns, "{id} {name}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_over_the_limit_is_judged_by_its_name_and_type_without_fetching_it() {
        let (bot, calls) = telegram(answers).await;
        let mut services = services();
        services.max_file_bytes = 150 * 1024 * 1024;
        services.guard.language(OWNER, Some(Lang::En));
        services.owners.update(&connected("c1", true));
        let services = Arc::new(services);
        let android = "application/vnd.android.package-archive";
        for (id, size, field, name, mime, caption, warned) in [
            (1, 151, "document", "Wedding invitation.apk", None, None, 1),
            (2, 151, "document", "", Some(android), None, 2),
            (3, 60, "video", "", Some("video/mp4"), None, 2),
            (4, 60, "document", "Wedding.mp4", Some("video/mp4"), None, 2),
            (
                5,
                60,
                "document",
                "Menu.pdf",
                Some("application/pdf"),
                None,
                2,
            ),
            (6, 60, "document", "Menu.pdf", None, Some("See you at 6"), 2),
            (7, 151, "video", "Party.apk", Some("video/mp4"), None, 3),
        ] {
            let mut file = json!({"file_id": "f", "file_unique_id": id.to_string(),
                "file_size": size * 1024 * 1024, "file_name": name,
                "width": 1, "height": 1, "duration": 3});
            if let Some(mime) = mime {
                file["mime_type"] = mime.into();
            }
            let mut msg = sent(json!({"message_id": id}));
            msg[field] = file;
            if let Some(caption) = caption {
                msg["caption"] = caption.into();
            }
            let msg = serde_json::from_value(msg).unwrap();
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(warnings(&calls).len(), warned, "{id}");
        }
        for text in warnings(&calls) {
            assert!(text.contains("🟠 Suspicious"), "{text}");
        }
        assert!(calls.of("getFile").is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_warning_names_the_app_when_nothing_else_is_wrong() {
        let (bot, calls, services) = watching().await;
        for (id, name, file, caption, only_app) in [
            (1, "Dara", "Wedding.apk", "", true),
            (2, "Dara", "Wedding.apk", "Join us! Call 012 345 678", true),
            (3, "Dara", "Wedding.apk", DECOY, false),
            (4, "Dara", "ABA.apk", "", false),
            (5, "ABA Bank Support", "Wedding.apk", "", false),
        ] {
            let msg = message(json!({"message_id": id, "from": person(200 + id, name),
                "caption": caption, "document": {"file_id": "f",
                "file_unique_id": id.to_string(), "file_size": 8, "file_name": file}}));
            check(bot.clone(), msg, me(), services.clone()).await;
            let texts = warnings(&calls);
            assert_eq!(texts.len() as u64, id);
            let text = texts.last().unwrap();
            let says = text.contains("They just sent you an Android app.");
            assert_eq!(says, only_app, "{text}");
            assert_eq!(text.contains("with scam signs"), !only_app, "{text}");
        }
    }

    #[tokio::test]
    async fn people_who_work_at_a_bank_are_not_warned_about() {
        let (bot, calls, services) = watching().await;
        for (id, name) in [(40, "Dara Wing Agent"), (41, "Srey Neang ABA Team")] {
            let text = "Call 012 345 678";
            let msg = message(json!({"text": text, "message_id": id, "from": person(OTHER, name)}));
            check(bot.clone(), msg, me(), services.clone()).await;
        }
        assert!(warnings(&calls).is_empty());
    }

    #[tokio::test]
    async fn a_name_alone_is_warned_about_once_a_day() {
        let refusal = json!({"ok": false, "error_code": 400, "description": "Bad Request"});
        // The first try fails, so it doesn't count as the day's.
        let (bot, calls, services) = refusing(vec![refusal]).await;
        for (id, from, text, sent) in [
            (40, OTHER, "Call 012 345 678", 1),
            (41, OTHER, "Call 012 345 678", 2),
            (42, OTHER, "Call 012 345 679", 2),
            (43, OTHER, SCAM, 3),
            (44, 9, "Call 012 345 678", 4),
        ] {
            let from = person(from, "ABA Bank Support");
            let msg = message(json!({"text": text, "from": from, "message_id": id}));
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(calls.of("sendMessage").len(), sent, "{id}");
        }
    }

    #[tokio::test]
    async fn advice_for_people_who_were_scammed_is_not_given_for_someone_elses_words() {
        let (bot, calls, services) = watching().await;
        let text = "I got scammed. Send me the OTP code now";
        check(bot, message(json!({"text": text})), me(), services).await;
        let texts = warnings(&calls);
        assert_eq!(texts.len(), 1);
        assert!(!texts[0].contains("Do this now"), "{}", texts[0]);
    }

    #[tokio::test]
    async fn bots_and_checksens_own_words_are_skipped_without_using_the_limit() {
        let (bot, calls, services) = watching().await;
        // One check left.
        for _ in 0..199 {
            assert!(services.guard.admit_private(OWNER, OTHER));
        }
        let user = |id: u64| json!({"id": id, "is_bot": true, "first_name": "CheckSen"});
        for own in [
            json!({"text": SCAM, "from": user(98)}),
            json!({"text": SCAM, "via_bot": user(99)}),
            json!({"text": SCAM, "forward_origin":
                   {"type": "user", "date": 0, "sender_user": user(99)}}),
            json!({"text": verdict::Scam::Codes.warning(Lang::En)}),
        ] {
            check(bot.clone(), message(own), me(), services.clone()).await;
        }
        assert!(calls.methods().is_empty());
        for id in [50, 51] {
            let msg = message(json!({"text": SCAM, "message_id": id}));
            check(bot.clone(), msg, me(), services.clone()).await;
        }
        assert_eq!(
            calls.of("sendMessage").len(),
            1,
            "then the limit is reached"
        );
    }

    #[tokio::test]
    async fn posts_from_our_own_channel_are_not_checked() {
        use teloxide::types::Recipient;
        for (channel, warned) in [
            (Recipient::ChannelUsername("@CheckSenAlerts".to_owned()), 0),
            (Recipient::Id(ChatId(-1005)), 0),
            (Recipient::ChannelUsername("@Other".to_owned()), 1),
            (Recipient::Id(ChatId(-1006)), 1),
        ] {
            let (bot, calls) = telegram(answers).await;
            let mut services = services();
            services.alert_channel = Some(channel);
            services.owners.update(&connected("c1", true));
            let origin = json!({"type": "channel", "date": 0, "message_id": 3,
                "chat": {"id": -1005, "type": "channel", "title": "CheckSen",
                         "username": "checksenalerts"}});
            let msg = message(json!({"text": SCAM, "forward_origin": origin}));
            check(bot, msg, me(), Arc::new(services)).await;
            assert_eq!(calls.of("sendMessage").len(), warned);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_file_is_fetched_for_a_private_check_while_files_cannot_be_deleted() {
        let folder = folder("kept");
        // A folder can't be deleted as a file.
        std::fs::create_dir_all(folder.join("file")).unwrap();
        let served = folder.join("file");
        let (bot, calls) = telegram(move |method, body| match method {
            "getFile" => ok(
                json!({"file_id": "f", "file_unique_id": "u", "file_size": 8,
                                   "file_path": served}),
            ),
            _ => answers(method, body),
        })
        .await;
        let mut services = services();
        services.max_file_bytes = 1024 * 1024;
        services.downloads = Downloads::new(true);
        services.owners.update(&connected("c1", true));
        let services = Arc::new(services);
        let photo = json!([{"file_id": "f", "file_unique_id": "u", "file_size": 8,
                            "width": 1, "height": 1}]);
        let app = json!({"file_id": "f", "file_unique_id": "a", "file_size": 8,
                         "file_name": "Wedding.apk"});
        let fetched = || calls.of("getFile").len();
        for (id, extra) in [
            json!({"photo": photo}),
            json!({"photo": photo}),
            json!({"document": app}),
        ]
        .into_iter()
        .enumerate()
        {
            let mut msg = sent(extra);
            msg["message_id"] = id.into();
            let msg = serde_json::from_value(msg).unwrap();
            check(bot.clone(), msg, me(), services.clone()).await;
            assert_eq!(fetched(), 1, "only the first");
        }
        assert_eq!(warnings(&calls).len(), 1, "an app's name says enough");

        // Someone who asks still gets their check.
        let mut asked = sent(json!({"photo": photo}));
        asked
            .as_object_mut()
            .unwrap()
            .remove("business_connection_id");
        let asked = serde_json::from_value(asked).unwrap();
        bot::handle(bot.clone(), asked, me(), services.clone())
            .await
            .unwrap();
        assert_eq!(fetched(), 2);

        std::fs::remove_dir(folder.join("file")).unwrap();
        check(bot, message(json!({"photo": photo})), me(), services).await;
        assert_eq!(fetched(), 3, "files can be deleted again");
    }

    #[tokio::test]
    async fn a_warning_offers_to_warn_family() {
        let (bot, calls) = telegram(answers).await;
        check(
            bot,
            message(json!({"text": SCAM})),
            me(),
            Arc::new(services()),
        )
        .await;
        let warning = calls.of("sendMessage").remove(0);
        let button = &warning["reply_markup"]["inline_keyboard"][0][0];
        assert_eq!(button["text"], verdict::WARN_BUTTON.get(Lang::Km));
    }

    #[tokio::test]
    async fn a_failed_warning_logs_nothing_about_the_message() {
        let description = format!("Bad Request: can't parse \"{SCAM}\" from Dara");
        let refused = json!({"ok": false, "error_code": 400, "description": description});
        let garbled = ok(json!({"text": SCAM, "from": "Dara"}));
        for (answer, says) in [(refused, "Telegram said"), (garbled, "unreadable answer")] {
            let (bot, _) = telegram(move |_, _| answer.clone()).await;
            let services = Arc::new(services());
            services.owners.update(&connected("c1", true));
            let photo = json!([{"file_id": "f", "file_unique_id": "u", "file_size": 8,
                                "width": 1, "height": 1}]);
            let msg = message(json!({"photo": photo, "caption": SCAM}));
            let log = Log::default();
            let logging = log.start();
            check(bot, msg, me(), services.clone()).await;
            drop(logging);
            let log = log.text();
            let line = log.lines().find(|line| line.contains("could not warn"));
            let line = line.unwrap_or_else(|| panic!("{log}"));
            assert!(line.contains("DEBUG") && line.contains(says), "{line}");
            assert!(!log.contains("OTP") && !log.contains("Dara"), "{log}");
            assert!(services.guard.context(OWNER).is_none(), "nothing was shown");
            assert_eq!(services.stats.counted(), 0);
        }
    }

    #[tokio::test]
    async fn rating_a_warning_wrong_never_offers_to_share_the_message() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        let (bot, calls) = telegram(|method, body| match method {
            "answerCallbackQuery" => ok(true.into()),
            "editMessageReplyMarkup" => answers("sendMessage", body),
            _ => answers(method, body),
        })
        .await;
        let mut services = services();
        services.store = Some(Arc::new(store));
        services.guard.language(OWNER, Some(Lang::En));
        let services = Arc::new(services);
        check(
            bot.clone(),
            message(json!({"text": SCAM})),
            me(),
            services.clone(),
        )
        .await;
        let warning = calls.of("sendMessage").remove(0);
        let rows = warning["reply_markup"]["inline_keyboard"]
            .as_array()
            .unwrap();
        // The last row warns family.
        let wrong = rows[rows.len() - 2][1]["callback_data"].clone();
        // Telegram's date 0 means the message can't be read any more.
        let shown = json!({
            "message_id": 1, "date": 1, "text": warning["text"],
            "chat": {"id": OWNERS_CHAT, "type": "private", "first_name": "Sok"},
            "reply_markup": warning["reply_markup"],
        });
        let rater = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let query = serde_json::from_value(json!({
            "id": "q", "chat_instance": "i", "data": wrong, "message": shown,
            "from": {"id": rater, "is_bot": false, "first_name": "Sok"},
        }))
        .unwrap();
        crate::feedback::handle_callback(bot, query, services)
            .await
            .unwrap();
        assert_eq!(
            calls.of("sendMessage").len(),
            1,
            "no question about sharing"
        );
        let toast = &calls.of("answerCallbackQuery")[0]["text"];
        assert_eq!(toast, verdict::FEEDBACK_THANKS.get(Lang::En));
    }

    #[test]
    fn this_file_reaches_no_outside_service() {
        let code = include_str!("private.rs")
            .split("\n#[cfg(test)]")
            .next()
            .unwrap();
        for client in ["Client::new", "Client::builder", "reqwest", ".links"] {
            assert!(!code.contains(client), "{client}");
        }
    }
}
