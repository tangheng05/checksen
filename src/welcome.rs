//! The buttons under the welcome, for someone with nothing to check yet.

use std::sync::Arc;

use teloxide::prelude::*;
use teloxide::types::{CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, ParseMode};

use checksen::analyzers::intent::Intent;
use checksen::verdict::{self, Lang};

use crate::bot::Services;
use crate::family::told;
use crate::{bot, family, press, quiz};

const PREFIX: &str = "w:";
const EXAMPLE: &str = "w:example";
const SCAMMED: &str = "w:scammed";
const QUIZ: &str = "w:quiz";
const SCAMS: &str = "w:scams";

pub fn keyboard(lang: Lang) -> InlineKeyboardMarkup {
    let button =
        |text: &verdict::Text, data| vec![InlineKeyboardButton::callback(text.get(lang), data)];
    InlineKeyboardMarkup::new([
        button(&verdict::EXAMPLE_BUTTON, EXAMPLE),
        button(&verdict::SCAMMED_BUTTON, SCAMMED),
        button(&verdict::TRY_QUIZ_BUTTON, QUIZ),
        button(&verdict::COMMON_SCAMS_BUTTON, SCAMS),
        vec![family::button(lang)],
    ])
}

pub fn is_welcome(query: CallbackQuery) -> bool {
    query.data.is_some_and(|data| data.starts_with(PREFIX))
}

/// Answers in a new message, so the welcome stays.
pub async fn handle_callback(
    bot: Bot,
    query: CallbackQuery,
    services: Arc<Services>,
) -> ResponseResult<()> {
    press::answer(bot.answer_callback_query(query.id.clone())).await;
    let Some(message) = query.regular_message() else {
        return Ok(());
    };
    let lang = message.text().and_then(Lang::of).unwrap_or(Lang::Km);
    match query.data.as_deref() {
        Some(EXAMPLE) => {
            let example = bot::answer(&bot, message, verdict::example(lang));
            bot::send(example.parse_mode(ParseMode::Html))
                .await
                .map(drop)
        }
        Some(SCAMMED) => {
            let steps = verdict::answer(Intent::AlreadyScammed, lang, verdict::Ai::Off);
            let mut steps = bot::answer(&bot, message, steps.unwrap_or_default());
            let own_chat = message.chat.is_private();
            if own_chat && told::has_helper(query.from.id.0, &services).await {
                let tell = InlineKeyboardMarkup::new([[told::scammed_button(lang)]]);
                steps = steps.reply_markup(tell);
            }
            bot::send(steps).await.map(drop)
        }
        Some(QUIZ) => quiz::send(&bot, message, lang).await,
        Some(SCAMS) => bot::send_guide(&bot, message, lang).await,
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::bot::tests::{me, services};
    use crate::guest::tests::{ok, telegram};

    fn sent(text: &str, chat: &str) -> Value {
        json!({
            "message_id": 1, "date": 1, "text": text,
            "chat": {"id": 7, "type": chat, "first_name": "Sok", "title": "Family"},
            "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
        })
    }

    #[tokio::test]
    async fn only_the_welcome_in_someones_own_chat_has_buttons() {
        for (text, chat, buttons) in [
            ("/start", "private", true),
            ("/start nonsense", "private", true),
            ("/start help", "private", false),
            ("/help", "private", false),
            ("/start", "group", false),
        ] {
            let message = sent(text, chat);
            let reply = message.clone();
            let (bot, calls) = telegram(move |_, _| ok(reply.clone())).await;
            let message = serde_json::from_value(message).unwrap();
            crate::bot::handle(bot, message, me(), Arc::new(services()))
                .await
                .unwrap();
            let shown = calls.of("sendMessage").remove(0);
            let keyboard = serde_json::to_value(keyboard(Lang::Km)).unwrap();
            let expected = if buttons { keyboard } else { Value::Null };
            assert_eq!(shown["reply_markup"], expected, "{text} in a {chat}");
        }
    }

    #[tokio::test]
    async fn a_tap_answers_below_and_keeps_the_welcome() {
        for lang in [Lang::Km, Lang::En] {
            let mut rows = keyboard(lang).inline_keyboard.concat();
            assert_eq!(rows.pop(), Some(family::button(lang)));
            assert_eq!(rows.len(), 4);
            let rows = serde_json::to_value(rows).unwrap();
            for (button, starts) in rows
                .as_array()
                .unwrap()
                .iter()
                .zip(["💬", "🆘", "❓", "📚"])
            {
                let mut message = sent(verdict::WELCOME.get(lang), "private");
                message["reply_markup"] = json!({"inline_keyboard": [[button]]});
                let query: CallbackQuery = serde_json::from_value(json!({
                    "id": "q", "chat_instance": "i", "data": button["callback_data"],
                    "from": message["from"], "message": message,
                }))
                .unwrap();
                assert!(is_welcome(query.clone()));
                let (bot, calls) = telegram(move |method, _| match method {
                    "answerCallbackQuery" => ok(true.into()),
                    _ => ok(message.clone()),
                })
                .await;
                handle_callback(bot, query, Arc::new(services()))
                    .await
                    .unwrap();
                assert_eq!(calls.methods(), ["answerCallbackQuery", "sendMessage"]);
                let shown = calls.of("sendMessage").remove(0);
                let text = shown["text"].as_str().unwrap();
                assert!(text.starts_with(starts) || starts == "🆘", "{text}");
                assert_eq!(
                    shown["parse_mode"] == "HTML",
                    text.contains("<b>"),
                    "{text}"
                );
                assert_eq!(Lang::of(text), Some(lang), "{text}");
            }
        }
    }
}
