//! Watches the private chats people connected the bot to (Telegram's Chat Automation). The other
//! person never agreed to be checked, so nothing is ever done in their chat: only the owner of the
//! connection is told, in their own chat with the bot.

use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache;
use teloxide::prelude::*;
use teloxide::types::{BusinessConnection, BusinessConnectionId, Me, MessageKind, ParseMode};

use checksen::verdict::{self, Lang};

use crate::bot::{self, Services};
use crate::errors;
use crate::guard::Reply;

const KEPT_FOR: Duration = Duration::from_secs(60 * 60);
const MAX_KEPT: u64 = 100_000;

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
pub struct Owners {
    connections: Cache<BusinessConnectionId, Owner>,
    /// The connection each owner turned on last, which ends the ones before it.
    latest: Cache<UserId, BusinessConnectionId>,
}

impl Default for Owners {
    fn default() -> Self {
        Self {
            connections: Cache::builder()
                .max_capacity(MAX_KEPT)
                .time_to_live(KEPT_FOR)
                .build(),
            latest: Cache::builder()
                .max_capacity(MAX_KEPT)
                .time_to_live(KEPT_FOR)
                .build(),
        }
    }
}

impl Owners {
    /// Takes in what Telegram says about a connection. Returns whether that turned the guard on
    /// or off for its owner; changing which chats it covers doesn't.
    fn update(&self, connection: &BusinessConnection) -> bool {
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
    let text = match owner.is_enabled {
        true => &verdict::GUARD_ON,
        false => &verdict::GUARD_OFF,
    };
    let lang = language(owner, &services).await;
    if let Err(error) = bot.send_message(owner.chat, text.get(lang)).await {
        let error = errors::telegram(&error);
        tracing::debug!(error, "could not say the private chat guard is on or off");
    }
    Ok(())
}

/// Checks a new or edited message off the update queue, so a slow file scan holds up nothing.
pub async fn watch(bot: Bot, msg: Message, me: Me, services: Arc<Services>) -> ResponseResult<()> {
    tokio::spawn(check(bot, msg, me, services));
    Ok(())
}

async fn check(bot: Bot, msg: Message, me: Me, services: Arc<Services>) {
    let MessageKind::Common(common) = &msg.kind else {
        return;
    };
    let (Some(id), Some(from)) = (&common.business_connection_id, &msg.from) else {
        return;
    };
    let own = bot::own_page(&msg) || bot::own_answer(&msg, &me).is_some();
    if own || bot::sent_by_bot(&msg) || !bot::quietly_checkable(&msg) {
        return;
    }
    let Some(owner) = owner(&bot, id, &services.owners).await else {
        return;
    };
    let guard = &services.guard;
    if !should_check(&msg, owner.id, me.id) || !guard.admit_private(owner.id.0) {
        return;
    }
    let lang = language(owner, &services).await;
    let Some(reply) = bot::check_private(&bot, &msg, owner.id.0, lang, &services).await else {
        return;
    };
    // It may have been turned off while a file was scanned.
    if self::owner(&bot, id, &services.owners).await != Some(owner)
        || !guard.first_warning(owner.id.0 as i64, msg.id.0)
    {
        return;
    }
    let text = warning(&from.full_name(), &reply, lang);
    let mut request = bot
        .send_message(owner.chat, text)
        .parse_mode(ParseMode::Html);
    if let Some(keyboard) = bot::buttons(&services, &reply, true, lang) {
        request = request.reply_markup(keyboard);
    }
    if let Err(error) = request.await {
        let error = errors::telegram(&error);
        tracing::debug!(error, "could not warn someone about a private chat");
        return;
    }
    if let Some(summary) = &reply.summary {
        services.stats.count(summary);
    }
    if let Some(context) = &reply.context {
        guard.remember(owner.id.0, context.clone());
    }
}

/// The owner of a connection that is on.
async fn owner(bot: &Bot, id: &BusinessConnectionId, owners: &Owners) -> Option<Owner> {
    if owners.get(id).is_none() {
        match bot.get_business_connection(id.clone()).await {
            Ok(connection) => owners.found(&connection),
            Err(error) => {
                let error = errors::telegram(&error);
                tracing::debug!(error, "could not look up a private chat connection");
            }
        }
    }
    owners.get(id).filter(|owner| owner.is_enabled)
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

fn warning(name: &str, reply: &Reply, lang: Lang) -> String {
    let whole = verdict::guard_warning(name, &reply.text, lang);
    verdict::fit(&whole).unwrap_or_else(|| {
        let failed = verdict::escape(verdict::REPLY_FAILED.get(lang));
        verdict::guard_warning(name, &failed, lang)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use serde_json::{Value, json};

    use super::*;
    use crate::bot::tests::{me, services};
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
        tokio::time::timeout(Duration::from_secs(10), all_sent)
            .await
            .expect("two warnings");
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
        for (id, kind) in kinds.into_iter().enumerate() {
            let mut msg = sent(kind);
            msg["message_id"] = (100 + id).into();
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
            for id in [40, 41] {
                let msg = message(json!({"text": SCAM, "message_id": id}));
                check(bot.clone(), msg, me(), services.clone()).await;
            }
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
        assert!(context().is_some());
        assert!(services.guard.context(OTHER).is_none());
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
            text.contains("ABA never messages people from personal accounts."),
            "{text}"
        );
        assert!(!text.to_lowercase().contains("forwarded"), "{text}");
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
            assert!(services.guard.admit_private(OWNER));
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
    async fn only_with_inline_mode_on_does_a_warning_offer_to_warn_family() {
        for inline in [true, false] {
            let (bot, calls) = telegram(answers).await;
            let mut services = services();
            services.inline = inline;
            let services = Arc::new(services);
            check(bot, message(json!({"text": SCAM})), me(), services).await;
            let warning = calls.of("sendMessage").remove(0);
            assert_eq!(warning.get("reply_markup").is_some(), inline, "{warning}");
        }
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
        let wrong = rows.last().unwrap()[1]["callback_data"].clone();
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
