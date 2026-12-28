//! `/suggest`: what someone wants to tell the team goes to its private group, without who sent it.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use teloxide::prelude::*;
use teloxide::types::{
    CallbackQuery, ForceReply, InlineKeyboardButton, InlineKeyboardMarkup, Me, MessageId, ParseMode,
};
use teloxide::{ApiError, RequestError};

use checksen::verdict::{self, Lang};

use crate::bot::{self, Services};
use crate::store::Store;
use crate::{errors, press};

const PREFIX: &str = "i:";
const ASK: &str = "i:ask";
const SEND: &str = "i:send:";
const CANCEL: &str = "i:cancel:";
const MAX_CHARS: usize = 1_000;
const HOUR: Duration = Duration::from_secs(60 * 60);

pub fn is_suggestion(query: CallbackQuery) -> bool {
    query.data.is_some_and(|data| data.starts_with(PREFIX))
}

/// Asks for a suggestion.
pub fn button(lang: Lang) -> InlineKeyboardButton {
    InlineKeyboardButton::callback(verdict::SUGGEST_BUTTON.get(lang), ASK)
}

/// What someone typed in reply to the question. Anything else they send is checked as usual.
pub fn typed<'a>(msg: &'a Message, me: &Me) -> Option<&'a str> {
    let question = msg.reply_to_message()?;
    let asks = |lang| question.text() == Some(verdict::SUGGEST_ASK.get(lang));
    let ours = question.from.as_ref().is_some_and(|user| user.id == me.id);
    let typed = msg.chat.is_private() && msg.forward_origin().is_none();
    msg.text()
        .filter(|_| typed && ours && [Lang::Km, Lang::En].into_iter().any(asks))
}

/// Shows someone what the team would get, or asks for it when there is no text yet.
pub async fn command(
    bot: &Bot,
    to: &Message,
    text: Option<&str>,
    (sender, lang): (u64, Lang),
    services: &Services,
) -> ResponseResult<()> {
    let text = text.filter(|text| text.contains(char::is_alphanumeric));
    let refused = if !to.chat.is_private() {
        Some(&verdict::SUGGEST_IN_GROUP)
    } else if services.store.is_none() || services.alerts.private_group(bot).await.is_none() {
        Some(&verdict::SUGGEST_OFF)
    } else if !services.guard.may_suggest(sender) {
        Some(&verdict::SUGGEST_LIMIT)
    } else if text.is_some_and(|text| text.chars().count() > MAX_CHARS) {
        Some(&verdict::SUGGEST_TOO_LONG)
    } else {
        None
    };
    let reply = match (refused, text) {
        (Some(why), _) => bot::answer(bot, to, why.get(lang)),
        (None, None) => {
            let hint = verdict::SUGGEST_HINT.get(lang).to_owned();
            bot::answer(bot, to, verdict::SUGGEST_ASK.get(lang))
                .reply_markup(ForceReply::new().input_field_placeholder(hint))
        }
        (None, Some(text)) => {
            let id = services.guard.draft((sender, to.id), text);
            let button = |text: &verdict::Text, does| {
                InlineKeyboardButton::callback(text.get(lang), format!("{does}{id:016x}"))
            };
            bot::answer(bot, to, verdict::suggestion_preview(text, lang))
                .parse_mode(ParseMode::Html)
                .reply_markup(InlineKeyboardMarkup::new([
                    [button(&verdict::SUGGEST_SEND_BUTTON, SEND)],
                    [button(&verdict::SUGGEST_CANCEL_BUTTON, CANCEL)],
                ]))
        }
    };
    bot::send(reply).await?;
    Ok(())
}

pub async fn handle_callback(
    bot: Bot,
    query: CallbackQuery,
    services: Arc<Services>,
) -> ResponseResult<()> {
    let stop_waiting = || bot.answer_callback_query(query.id.clone());
    let (Some(message), Some(data)) = (query.regular_message(), query.data.as_deref()) else {
        press::answer(stop_waiting()).await;
        return Ok(());
    };
    let (guard, user) = (&services.guard, query.from.id.0);
    let store = services.store.as_deref();
    let lang = guard.saved_language(user, None, store).await;
    if data == ASK {
        press::answer(stop_waiting()).await;
        return command(&bot, message, None, (user, lang), &services).await;
    }
    let (send, id) = match (data.strip_prefix(SEND), data.strip_prefix(CANCEL)) {
        (Some(id), _) => (true, id),
        (None, id) => (false, id.unwrap_or_default()),
    };
    let id = u64::from_str_radix(id, 16).unwrap_or_default();
    let Some(text) = guard.take_draft(id) else {
        press::answer(stop_waiting().text(verdict::FEEDBACK_EXPIRED.get(lang))).await;
        return Ok(());
    };
    let done = if !send {
        &verdict::SUGGEST_CANCELLED
    } else if !guard.allow_suggestion(user) {
        &verdict::SUGGEST_LIMIT
    } else if let Err(error) = deliver(&bot, &services, user, &text).await {
        tracing::warn!(error = errors::any(&error), "could not send a suggestion");
        guard.give_back_suggestion(user);
        guard.keep_draft(id, text);
        press::answer(stop_waiting().text(verdict::SUGGEST_FAILED.get(lang))).await;
        return Ok(());
    } else {
        &verdict::SUGGESTED
    };
    press::answer(stop_waiting()).await;
    let edit = bot.edit_message_text(message.chat.id, message.id, done.get(lang));
    bot::send(edit).await?;
    Ok(())
}

/// Sends a suggestion to the team, but only while it can also be deleted again.
async fn deliver(bot: &Bot, services: &Services, user: u64, text: &str) -> anyhow::Result<()> {
    let store = services.store.as_deref().context("no database")?;
    let team = services.alerts.private_group(bot).await;
    let team = team.context("no private team group")?;
    let message = bot.send_message(team, verdict::suggestion(text));
    let sent = bot::send(message.parse_mode(ParseMode::Html)).await?;
    let saved = store.save_suggestion(user, team.0, sent.id.0).await;
    if saved.is_err() {
        take_back(bot, team, sent.id).await;
    }
    saved
}

/// Removes one of the bot's messages. True when nothing is left to do.
async fn take_back(bot: &Bot, chat: ChatId, message: MessageId) -> bool {
    match bot.delete_message(chat, message).await {
        Ok(_) => return true,
        Err(error) if is_gone(&error) => return true,
        Err(_) => {}
    }
    // Telegram deletes nothing older than two days, but bots can always change their own words.
    let edit = bot.edit_message_text(chat, message, verdict::SUGGESTION_REMOVED);
    match edit.await {
        Ok(_) => true,
        Err(error) if is_gone(&error) => true,
        Err(error) => {
            let error = errors::telegram(&error);
            tracing::warn!(error, "could not remove a suggestion, and will try again");
            false
        }
    }
}

fn is_gone(error: &RequestError) -> bool {
    use ApiError::{
        MessageIdInvalid, MessageNotModified, MessageToDeleteNotFound, MessageToEditNotFound,
    };
    match error {
        RequestError::Api(error) => matches!(
            error,
            MessageIdInvalid | MessageNotModified | MessageToDeleteNotFound | MessageToEditNotFound
        ),
        // A bot can't reach what was sent before a group became a supergroup.
        RequestError::MigrateToChatId(_) => {
            tracing::warn!(
                "a suggestion from before the team's group got a new id must be deleted by hand"
            );
            true
        }
        _ => false,
    }
}

/// Removes the suggestions that are 30 days old or whose senders sent /forget.
pub async fn remove_due(bot: &Bot, store: &Store) -> anyhow::Result<()> {
    let mut unreachable = HashSet::new();
    for (id, chat, message) in store.due_suggestions().await? {
        if unreachable.contains(&chat) {
            continue;
        }
        if take_back(bot, ChatId(chat), MessageId(message)).await {
            store.drop_suggestion(id).await?;
        } else {
            unreachable.insert(chat);
        }
    }
    Ok(())
}

pub async fn keep_removing(bot: Bot, store: Arc<Store>) {
    let mut hourly = tokio::time::interval(HOUR);
    loop {
        hourly.tick().await;
        if let Err(error) = remove_due(&bot, &store).await {
            tracing::warn!(%error, "could not look up old suggestions");
        }
    }
}

#[cfg(test)]
mod tests {
    use checksen::alerts::Alerts;
    use chrono::Utc;
    use serde_json::{Value, json};

    use super::*;
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};

    const SECRET: &str = "test-secret-that-is-at-least-32-bytes";
    const IDEA: &str = "Please check Facebook links too";

    /// Different in every test, which share a database.
    fn unique() -> i64 {
        std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_nanos() as i64
            / 1_000
    }

    /// With a database and a team, or None without TEST_DATABASE_URL.
    async fn with_team(team: i64) -> Option<Arc<Services>> {
        let url = std::env::var("TEST_DATABASE_URL").ok()?;
        let store = Store::connect(&url, SECRET).await.unwrap();
        Some(Arc::new(Services {
            store: Some(Arc::new(store)),
            alerts: Arc::new(Alerts::new(Some(ChatId(team)), Utc::now())),
            ..bot::tests::services()
        }))
    }

    fn group(team: i64) -> Value {
        json!({"id": team, "type": "group", "title": "Team"})
    }

    /// Telegram, where every message gets the id 60.
    fn accepts(team: i64) -> impl Fn(&str, &Value) -> Value + Send + Sync + 'static {
        move |method, body| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "getChat" => ok(group(team)),
            "sendMessage" | "editMessageText" | "editMessageReplyMarkup" => ok(json!({
                "message_id": 60, "date": 1, "text": body["text"].as_str().unwrap_or("x"),
                "chat": {"id": body["chat_id"], "type": "private", "first_name": "Sok"},
            })),
            _ => ok(true.into()),
        }
    }

    fn message(chat: i64, extra: Value) -> Value {
        let kind = if chat < 0 { "group" } else { "private" };
        let mut message = json!({
            "message_id": 5, "date": 1,
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Sok"},
            "from": {"id": chat.abs(), "is_bot": false, "first_name": "Sokha", "username": "sokha99"},
        });
        for (field, value) in extra.as_object().unwrap() {
            message[field] = value.clone();
        }
        message
    }

    async fn says(bot: &Bot, services: &Arc<Services>, chat: i64, extra: Value) {
        let update = read(&json!({"update_id": 1, "message": message(chat, extra)}));
        dispatch(bot, services, vec![update]).await;
    }

    /// A tap on a button of the message the bot sent last.
    async fn taps(bot: &Bot, services: &Arc<Services>, calls: &Calls, chat: i64, button: usize) {
        let sent = calls.of("sendMessage");
        let to_person = |body: &&Value| body["chat_id"] == chat && body["reply_markup"].is_object();
        let last = sent.iter().rfind(to_person).unwrap();
        let rows = last["reply_markup"]["inline_keyboard"].as_array().unwrap();
        let buttons: Vec<&Value> = rows
            .iter()
            .flat_map(|row| row.as_array().unwrap())
            .collect();
        let update = read(&json!({"update_id": 2, "callback_query": {
            "id": "q", "chat_instance": "i", "data": buttons[button]["callback_data"],
            "from": {"id": chat, "is_bot": false, "first_name": "Sokha", "username": "sokha99"},
            "message": {
                "message_id": 60, "date": 1, "text": last["text"],
                "chat": {"id": chat, "type": "private", "first_name": "Sok"},
                "from": bot::tests::me().user, "reply_markup": last["reply_markup"],
            },
        }}));
        dispatch(bot, services, vec![update]).await;
    }

    fn sent_to(calls: &Calls, chat: i64) -> Vec<String> {
        let sent = calls.of("sendMessage");
        let to_chat = sent.iter().filter(|body| body["chat_id"] == chat);
        to_chat
            .map(|body| body["text"].as_str().unwrap().to_owned())
            .collect()
    }

    fn edited(calls: &Calls) -> Vec<String> {
        let edits = calls.of("editMessageText");
        let texts = edits.iter().map(|body| body["text"].as_str().unwrap());
        texts.map(str::to_owned).collect()
    }

    const TO_SEND: usize = 0;
    const TO_CANCEL: usize = 1;

    #[tokio::test]
    async fn a_suggestion_reaches_the_team_only_after_a_tap_and_without_its_sender() {
        let (user, team) = (unique(), -unique() / 2);
        let Some(services) = with_team(team).await else {
            return;
        };
        let (bot, calls) = telegram(accepts(team)).await;
        let text = "/suggest Block <b>scam.example.com</b>\nand @badguy";
        says(&bot, &services, user, json!({"text": text})).await;
        let shown = sent_to(&calls, user);
        assert!(shown[0].contains("scam[.]example[.]com"), "{shown:?}");
        assert!(sent_to(&calls, team).is_empty(), "not before the tap");

        taps(&bot, &services, &calls, user, TO_SEND).await;
        let sent = sent_to(&calls, team);
        assert_eq!(
            sent,
            [
                "💡 <b>Suggestion</b>\n<blockquote>Block &lt;b&gt;scam[.]example[.]com&lt;/b&gt;\nand ＠badguy</blockquote>"
            ]
        );
        let all = calls.of("sendMessage");
        let to_team = all.iter().find(|body| body["chat_id"] == team).unwrap();
        let to_team = to_team.to_string();
        for private in ["Sokha", "sokha99", &user.to_string()] {
            assert!(!to_team.contains(private), "{to_team}");
        }
        assert_eq!(edited(&calls), [verdict::SUGGESTED.get(Lang::Km)]);
    }

    #[tokio::test]
    async fn a_second_tap_or_a_cancel_sends_nothing() {
        let (user, team) = (unique(), -unique());
        let Some(services) = with_team(team).await else {
            return;
        };
        for (first, sent) in [(TO_SEND, 1), (TO_CANCEL, 0)] {
            let (bot, calls) = telegram(accepts(team)).await;
            let text = format!("/suggest {IDEA}");
            says(&bot, &services, user, json!({"text": text})).await;
            taps(&bot, &services, &calls, user, first).await;
            taps(&bot, &services, &calls, user, TO_SEND).await;
            assert_eq!(sent_to(&calls, team).len(), sent);
            let toasts = calls.of("answerCallbackQuery");
            let expired = verdict::FEEDBACK_EXPIRED.get(Lang::Km);
            assert_eq!(toasts[1]["text"], expired, "{toasts:?}");
        }
    }

    #[tokio::test]
    async fn only_a_reply_to_the_question_is_a_suggestion() {
        const SCAM: &str = "Send me the OTP code now or your account is closed";
        let (user, team) = (unique(), -unique());
        let Some(services) = with_team(team).await else {
            return;
        };
        let (bot, calls) = telegram(accepts(team)).await;
        says(&bot, &services, user, json!({"text": "/suggest"})).await;
        let asked = calls.of("sendMessage").remove(0);
        assert_eq!(asked["text"], verdict::SUGGEST_ASK.get(Lang::Km));
        assert_eq!(asked["reply_markup"]["force_reply"], true);
        let hint = asked["reply_markup"]["input_field_placeholder"].as_str();
        assert!(hint.unwrap().chars().count() <= 64);

        let question = json!({
            "message_id": 60, "date": 1, "text": asked["text"],
            "chat": message(user, json!({}))["chat"], "from": bot::tests::me().user,
        });
        let origin = json!({"type": "hidden_user", "sender_user_name": "Bank", "date": 1});
        for (extra, suggestion) in [
            (json!({"text": IDEA, "reply_to_message": question}), true),
            (json!({"text": SCAM}), false),
            (
                json!({"text": SCAM, "reply_to_message": question, "forward_origin": origin}),
                false,
            ),
        ] {
            let (bot, calls) = telegram(accepts(team)).await;
            says(&bot, &services, user, extra.clone()).await;
            let shown = [sent_to(&calls, user), edited(&calls)].concat().concat();
            assert_eq!(
                shown.contains("CheckSen team?"),
                suggestion,
                "{extra}: {shown}"
            );
            assert_eq!(shown.contains('🔴'), !suggestion, "{extra}: {shown}");
        }
    }

    #[tokio::test]
    async fn a_group_is_sent_to_the_private_chat() {
        let team = -unique();
        let Some(services) = with_team(team).await else {
            return;
        };
        let (bot, calls) = telegram(accepts(team)).await;
        let text = format!("/suggest {IDEA}");
        says(&bot, &services, -7, json!({"text": text})).await;
        assert_eq!(
            sent_to(&calls, -7),
            [verdict::SUGGEST_IN_GROUP.get(Lang::Km)]
        );
    }

    #[tokio::test]
    async fn nothing_is_taken_without_a_private_team_group() {
        let (user, team) = (unique(), -unique());
        let mut all = vec![(Arc::new(bot::tests::services()), group(team))];
        if let Some(services) = with_team(team).await {
            let mut public = group(team);
            public["type"] = "supergroup".into();
            public["username"] = "fans".into();
            all.push((services, public));
        }
        for (services, chat) in all {
            let answers = accepts(team);
            let (bot, calls) = telegram(move |method, body| match method {
                "getChat" => ok(chat.clone()),
                _ => answers(method, body),
            })
            .await;
            for text in ["/suggest".to_owned(), format!("/suggest {IDEA}")] {
                says(&bot, &services, user, json!({"text": text})).await;
            }
            let off = verdict::SUGGEST_OFF.get(Lang::Km);
            assert_eq!(sent_to(&calls, user), [off, off]);
        }
    }

    #[tokio::test]
    async fn a_group_that_became_public_since_gets_no_suggestion() {
        let (user, team) = (unique(), -unique());
        let Some(services) = with_team(team).await else {
            return;
        };
        let answers = accepts(team);
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let (bot, calls) = telegram(move |method, body| {
            let mut chat = group(team);
            if method != "getChat" {
                return answers(method, body);
            }
            if asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                chat["type"] = "supergroup".into();
                chat["username"] = "fans".into();
            }
            ok(chat)
        })
        .await;
        let text = format!("/suggest {IDEA}");
        says(&bot, &services, user, json!({"text": text})).await;
        taps(&bot, &services, &calls, user, TO_SEND).await;
        assert!(sent_to(&calls, team).is_empty());
        let toast = calls.of("answerCallbackQuery").remove(0);
        assert_eq!(toast["text"], verdict::SUGGEST_FAILED.get(Lang::Km));
    }

    #[tokio::test]
    async fn long_or_too_many_suggestions_are_refused() {
        let (user, team) = (unique(), -unique());
        let Some(services) = with_team(team).await else {
            return;
        };
        let (bot, calls) = telegram(accepts(team)).await;
        let long = format!("/suggest {}", "ក".repeat(1_001));
        says(&bot, &services, user, json!({"text": long})).await;
        let too_long = verdict::SUGGEST_TOO_LONG.get(Lang::Km);
        assert_eq!(sent_to(&calls, user), [too_long]);

        for _ in 0..3 {
            let text = format!("/suggest {IDEA}");
            says(&bot, &services, user, json!({"text": text})).await;
            taps(&bot, &services, &calls, user, TO_SEND).await;
        }
        assert_eq!(sent_to(&calls, team).len(), 3);
        says(&bot, &services, user, json!({"text": "/suggest"})).await;
        let told = sent_to(&calls, user);
        assert_eq!(told.last().unwrap(), verdict::SUGGEST_LIMIT.get(Lang::Km));
    }

    /// Every test that removes what is due would also remove another's.
    static REMOVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn refused(words: &str) -> Value {
        json!({"ok": false, "error_code": 400, "description": format!("Bad Request: {words}")})
    }

    /// Someone's suggestion in the team's group, and what the bot asks Telegram after `/forget`.
    async fn forgotten(
        answer: impl Fn(&str) -> Option<Value> + Send + Sync + 'static,
    ) -> Option<(Calls, Arc<Services>, i64, i64)> {
        let (user, team) = (unique(), -unique());
        let services = with_team(team).await?;
        let answers = accepts(team);
        let (bot, calls) = telegram(move |method, body| {
            let ours =
                body["chat_id"] == team && matches!(method, "deleteMessage" | "editMessageText");
            let other = if ours { answer(method) } else { None };
            other.unwrap_or_else(|| answers(method, body))
        })
        .await;
        let text = format!("/suggest {IDEA}");
        says(&bot, &services, user, json!({"text": text})).await;
        taps(&bot, &services, &calls, user, TO_SEND).await;
        says(&bot, &services, user, json!({"text": "/forget"})).await;
        Some((calls, services, user, team))
    }

    fn of_team(calls: &Calls, method: &str, team: i64) -> Vec<Value> {
        let mut calls = calls.of(method);
        calls.retain(|body| body["chat_id"] == team);
        calls
    }

    async fn is_due(services: &Services, team: i64) -> bool {
        let due = services.store.as_ref().unwrap().due_suggestions().await;
        due.unwrap().iter().any(|(_, chat, _)| *chat == team)
    }

    #[tokio::test]
    async fn forget_deletes_a_suggestion_or_empties_one_too_old_to_delete() {
        let _alone = REMOVING.lock().await;
        let too_old = || refused("message can't be deleted for everyone");
        let gone = || refused("message to delete not found");
        for (refusal, edits) in [(None, 0), (Some(too_old()), 1), (Some(gone()), 0)] {
            let removed =
                forgotten(move |method| refusal.clone().filter(|_| method == "deleteMessage"));
            let Some((calls, services, _, team)) = removed.await else {
                return;
            };
            assert_eq!(of_team(&calls, "deleteMessage", team)[0]["message_id"], 60);
            let edited = of_team(&calls, "editMessageText", team);
            assert_eq!(edited.len(), edits);
            for edit in edited {
                assert_eq!(edit["text"], verdict::SUGGESTION_REMOVED);
            }
            assert!(!is_due(&services, team).await);
        }
    }

    #[tokio::test]
    async fn a_suggestion_that_could_not_be_removed_is_tried_again() {
        let _alone = REMOVING.lock().await;
        let removed = forgotten(|_| Some(refused("not enough rights"))).await;
        let Some((_, services, user, team)) = removed else {
            return;
        };
        assert!(is_due(&services, team).await);
        let store = services.store.as_ref().unwrap();
        assert!(
            store.suggestions_of(user as u64).await.is_empty(),
            "no longer theirs"
        );
        let (bot, calls) = telegram(accepts(team)).await;
        remove_due(&bot, store).await.unwrap();
        assert_eq!(of_team(&calls, "deleteMessage", team).len(), 1);
        assert!(!is_due(&services, team).await);
    }

    #[tokio::test]
    async fn a_suggestion_is_kept_for_30_days_unless_its_sender_forgets_it() {
        let _alone = REMOVING.lock().await;
        let (user, team) = (unique(), -unique());
        let Some(services) = with_team(team).await else {
            return;
        };
        let store = services.store.as_ref().unwrap();
        store.save_suggestion(user as u64, team, 60).await.unwrap();
        assert_eq!(store.suggestions_of(user as u64).await, [30]);
        let (bot, calls) = telegram(accepts(team)).await;
        remove_due(&bot, store).await.unwrap();
        assert!(of_team(&calls, "deleteMessage", team).is_empty());
        store.forget(user as u64).await.unwrap();
        remove_due(&bot, store).await.unwrap();
        assert_eq!(of_team(&calls, "deleteMessage", team).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_suggestion_that_forget_could_not_find_is_taken_back() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let (user, team) = (unique(), -unique());
        let (hang, hangs) = tokio::sync::watch::channel(false);
        let proxied = crate::guard::tests::hanging_database(&url, hangs).await;
        let store = Store::connect(&proxied, SECRET).await.unwrap();
        let mut services = Arc::into_inner(with_team(team).await.unwrap()).unwrap();
        services.store = Some(Arc::new(store));
        let services = Arc::new(services);
        let answers = accepts(team);
        let (bot, calls) = telegram(move |method, body| {
            if method == "sendMessage" && body["chat_id"] == team {
                hang.send_replace(true);
            }
            answers(method, body)
        })
        .await;
        let text = format!("/suggest {IDEA}");
        says(&bot, &services, user, json!({"text": text})).await;
        taps(&bot, &services, &calls, user, TO_SEND).await;
        assert_eq!(of_team(&calls, "deleteMessage", team).len(), 1);
        let toasts = calls.of("answerCallbackQuery");
        assert_eq!(toasts[0]["text"], verdict::SUGGEST_FAILED.get(Lang::Km));
        assert!(edited(&calls).is_empty(), "its buttons still work");
    }
}
