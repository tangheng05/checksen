//! What every button press goes through before its own handler.

use teloxide::prelude::*;
use teloxide::types::{CallbackQuery, InlineKeyboardButtonKind};

use crate::errors;

/// A modified app can send data the message never had, to make the bot edit any of its messages.
pub fn is_forged(query: CallbackQuery) -> bool {
    let (Some(message), Some(tapped)) = (query.regular_message(), query.data.as_ref()) else {
        return false;
    };
    let has = |kind: &InlineKeyboardButtonKind| matches!(kind, InlineKeyboardButtonKind::CallbackData(data) if data == tapped);
    !message.reply_markup().is_some_and(|markup| {
        let mut buttons = markup.inline_keyboard.iter().flatten();
        buttons.any(|button| has(&button.kind))
    })
}

pub async fn ignore(bot: Bot, query: CallbackQuery) -> ResponseResult<()> {
    answer(bot.answer_callback_query(query.id)).await;
    Ok(())
}

/// Stops the app's waiting sign. Telegram refuses this for an old press, which still does its work.
pub async fn answer(request: <Bot as Requester>::AnswerCallbackQuery) {
    if let Err(error) = request.await {
        tracing::debug!(
            error = errors::telegram(&error),
            "could not answer a button press"
        );
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::Arc;

    use chrono::NaiveDate;
    use serde_json::{Value, json};
    use teloxide::types::{ChatId, Update, UserId};

    use crate::admin::Admins;
    use crate::bot;
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};
    use crate::store::{Decision, Queue, Store};

    /// A tap on one of the bot's messages, which has only the buttons in `has`.
    pub fn press(id: i64, chat: i64, user: u64, data: &str, has: &[&str]) -> Update {
        let kind = if chat < 0 { "group" } else { "private" };
        let buttons = has
            .iter()
            .map(|data| json!([{"text": "a", "callback_data": data}]));
        let mut message = json!({
            "message_id": 50, "date": 1, "text": "🔴 High risk",
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Sok"},
            "from": {"id": 99, "is_bot": true, "first_name": "CheckSen"},
        });
        if !has.is_empty() {
            message["reply_markup"] = json!({"inline_keyboard": buttons.collect::<Vec<_>>()});
        }
        read(&json!({"update_id": id, "callback_query": {
            "id": id.to_string(), "chat_instance": "i", "data": data, "message": message,
            "from": {"id": user, "is_bot": false, "first_name": "Sok"},
        }}))
    }

    pub fn accepts(method: &str, body: &Value) -> Value {
        match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "sendMessage" | "editMessageText" | "editMessageReplyMarkup" => {
                let chat = body["chat_id"].as_i64().unwrap();
                ok(json!({
                    "message_id": 51, "date": 1, "text": body["text"].as_str().unwrap_or("x"),
                    "chat": {"id": chat, "type": "private", "first_name": "Sok"},
                }))
            }
            _ => ok(true.into()),
        }
    }

    /// Refuses to answer the press, as it does for one it held while the bot was away.
    fn too_late(method: &str, body: &Value) -> Value {
        match method {
            "answerCallbackQuery" => json!({"ok": false, "error_code": 400, "description":
                "Bad Request: query is too old and response timeout expired or query ID is invalid"}),
            _ => accepts(method, body),
        }
    }

    /// With a database and one reviewer, or None without TEST_DATABASE_URL.
    async fn with_store() -> Option<Arc<bot::Services>> {
        let url = std::env::var("TEST_DATABASE_URL").ok()?;
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        let mut services = bot::tests::services();
        services.store = Some(Arc::new(store));
        services.admins = Admins::of(vec![UserId(7)]);
        services.alert_channel = Some(ChatId(-100).into());
        Some(Arc::new(services))
    }

    /// A week no numbers were kept for.
    fn long_ago() -> NaiveDate {
        NaiveDate::from_ymd_opt(2020, 1, 6).unwrap()
    }

    fn asked(calls: &Calls) -> Vec<String> {
        let mut methods = calls.methods();
        methods.retain(|method| method != "getMe");
        methods
    }

    #[tokio::test]
    async fn a_press_the_message_has_no_button_for_is_answered_and_does_nothing() {
        let mut services = vec![Arc::new(bot::tests::services())];
        services.extend(with_store().await);
        for services in services {
            let mut forged: Vec<String> = ["q:1:0:0:q", "g:Codes", "g:list", "l:en", "d:Mac"]
                .map(str::to_owned)
                .into();
            if let Some(store) = &services.store {
                forged.extend(store.callback_data(true, "sok@abaa"));
                forged.push(store.report_callback(1));
                forged.push(store.feedback_callback(true, 1));
                forged.push(store.share_callback(false, 1));
                forged.push(store.review_callback(Queue::Contacts, Decision::Skip, 1, 0));
                forged.push(store.post_callback(long_ago()));
            }
            for data in forged {
                for has in [&["r:1", "f:1"][..], &[]] {
                    let (bot, calls) = telegram(accepts).await;
                    dispatch(&bot, &services, vec![press(1, -5, 7, &data, has)]).await;
                    assert_eq!(asked(&calls), ["answerCallbackQuery"], "{data} on {has:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_press_telegram_no_longer_wants_answered_still_does_its_work() {
        let mut services = vec![Arc::new(bot::tests::services())];
        services.extend(with_store().await);
        for services in services {
            let mut tapped: Vec<String> = ["q:1:0:0:s", "g:Codes", "l:en", "d:Mac"]
                .map(str::to_owned)
                .into();
            if let Some(store) = &services.store {
                tapped = vec![
                    store.callback_data(true, "sok@abaa").unwrap(),
                    store.share_callback(false, 1),
                    store.review_callback(Queue::Contacts, Decision::Skip, 1, 0),
                    store.post_callback(long_ago()),
                ];
            }
            for data in tapped {
                let (bot, calls) = telegram(too_late).await;
                dispatch(&bot, &services, vec![press(1, 7, 7, &data, &[&data])]).await;
                let asked = asked(&calls);
                assert!(
                    asked.iter().any(|method| method.starts_with("edit")),
                    "{data}: {asked:?}"
                );
            }
        }
    }
}
