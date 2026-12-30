use std::sync::Arc;

use teloxide::prelude::*;
use teloxide::types::{CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, ReplyParameters};

use checksen::verdict::{self, Lang, Level, Text};

use crate::bot::{self, Services};
use crate::community;
use crate::guard::Summary;
use crate::press;
use crate::store::Store;
use crate::suggest;

/// How many 👍 someone has given by then.
const JOIN_AFTER: i64 = 1;
const SUGGEST_AFTER: i64 = 3;

pub fn is_feedback(query: CallbackQuery) -> bool {
    query
        .data
        .is_some_and(|data| data.starts_with("f:") || data.starts_with("s:"))
}

pub async fn handle_callback(
    bot: Bot,
    query: CallbackQuery,
    services: Arc<Services>,
) -> ResponseResult<()> {
    let (Some(store), Some(message), Some(data)) = (
        services.store.as_deref(),
        query.regular_message(),
        query.data.as_deref(),
    ) else {
        press::answer(bot.answer_callback_query(query.id.clone())).await;
        return Ok(());
    };
    let lang = message.text().and_then(Lang::of).unwrap_or(Lang::Km);
    if let Some((helpful, id)) = store.verify_feedback_callback(data) {
        rate(&bot, &query, message, store, &services, helpful, id, lang).await
    } else if let Some((share, feedback)) = store.verify_share_callback(data) {
        press::answer(bot.answer_callback_query(query.id.clone())).await;
        answer_share(&bot, &query, message, store, share, feedback, lang).await
    } else {
        press::answer(bot.answer_callback_query(query.id.clone())).await;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn rate(
    bot: &Bot,
    query: &CallbackQuery,
    message: &Message,
    store: &Store,
    services: &Services,
    helpful: bool,
    id: u64,
    lang: Lang,
) -> ResponseResult<()> {
    let toast = |text: &Text| {
        bot.answer_callback_query(query.id.clone())
            .text(text.get(lang))
    };
    let Some(summary) = services.guard.rated_by_button(id) else {
        press::answer(toast(&verdict::FEEDBACK_EXPIRED)).await;
        return Ok(());
    };
    let feedback = match store
        .record_feedback(query.from.id.0, helpful, &summary)
        .await
    {
        Ok(Some(feedback)) => feedback,
        Ok(None) => {
            press::answer(toast(&verdict::FEEDBACK_LIMIT)).await;
            return Ok(());
        }
        Err(error) => {
            tracing::warn!(%error, "could not save feedback");
            press::answer(toast(&verdict::FEEDBACK_FAILED)).await;
            return Ok(());
        }
    };
    let invited = if helpful {
        invite(query, message, store, services, &summary, feedback, lang).await
    } else {
        None
    };
    let (button, thanks) = match invited {
        Some((button, thanks)) => (Some(button), thanks),
        None => (None, &verdict::FEEDBACK_THANKS),
    };
    // In a group the buttons stay, so one tap can't take them from everyone.
    if let Some(data) = query.data.as_ref().filter(|_| message.chat.is_private()) {
        bot::replace_row(bot, message, data, button).await;
    }
    // Only the person who sent it can agree to share it, so only in their own chat.
    let original = message
        .reply_to_message()
        .filter(|original| !helpful && message.chat.is_private() && shareable(original).is_some());
    let Some(original) = original else {
        press::answer(toast(thanks)).await;
        return Ok(());
    };
    press::answer(bot.answer_callback_query(query.id.clone())).await;
    let keyboard = InlineKeyboardMarkup::new([[
        InlineKeyboardButton::callback(
            verdict::SHARE_BUTTON.get(lang),
            store.share_callback(true, feedback),
        ),
        InlineKeyboardButton::callback(
            verdict::NO_SHARE_BUTTON.get(lang),
            store.share_callback(false, feedback),
        ),
    ]]);
    // Replying to the original lets the Share button read it then, so nothing is held before.
    let question = bot
        .send_message(message.chat.id, verdict::SHARE_ASK.get(lang))
        .reply_parameters(ReplyParameters::new(original.id))
        .reply_markup(keyboard);
    bot::send(question).await?;
    Ok(())
}

/// The button to join the community or, later, to suggest something: each once per person, and
/// never under a red warning.
async fn invite(
    query: &CallbackQuery,
    message: &Message,
    store: &Store,
    services: &Services,
    summary: &Summary,
    feedback: i64,
    lang: Lang,
) -> Option<(InlineKeyboardButton, &'static Text)> {
    // A /guard warning answers no message, and nobody asked for it.
    let asked = message.chat.is_private() && message.reply_to_message().is_some();
    if !asked || summary.level == Level::HighRisk.name() {
        return None;
    }
    match store.thumbs_up_so_far(query.from.id.0, feedback).await {
        Ok(JOIN_AFTER) => {
            let button = community::button(services.alert_channel.as_ref(), lang)?;
            Some((button, &verdict::JOIN_THANKS))
        }
        Ok(SUGGEST_AFTER) if services.alerts.has_team() => {
            Some((suggest::button(lang), &verdict::SUGGEST_THANKS))
        }
        Ok(_) => None,
        Err(error) => {
            tracing::warn!(%error, "could not look up earlier feedback");
            None
        }
    }
}

async fn answer_share(
    bot: &Bot,
    query: &CallbackQuery,
    message: &Message,
    store: &Store,
    share: bool,
    feedback: i64,
    lang: Lang,
) -> ResponseResult<()> {
    let reply = if !share {
        &verdict::NOT_SHARED
    } else {
        match message.reply_to_message().and_then(shareable) {
            Some((text, photo)) => {
                match store.share(feedback, query.from.id.0, text, photo).await {
                    Ok(true) => &verdict::SHARED,
                    Ok(false) => &verdict::FEEDBACK_EXPIRED,
                    Err(error) => {
                        tracing::warn!(%error, "could not save a shared message");
                        &verdict::SHARE_FAILED
                    }
                }
            }
            // The message was deleted.
            None => &verdict::FEEDBACK_EXPIRED,
        }
    };
    let edit = bot.edit_message_text(message.chat.id, message.id, reply.get(lang));
    bot::send(edit).await?;
    Ok(())
}

/// The text and photo a message can be shared with; files never are.
fn shareable(message: &Message) -> Option<(Option<&str>, Option<&str>)> {
    if message.document().is_some() {
        return None;
    }
    let text = message.text().or(message.caption());
    let photo = bot::largest_photo(message).map(|photo| photo.file.id.0.as_str());
    (text.is_some() || photo.is_some()).then_some((text, photo))
}

#[cfg(test)]
mod tests {
    use checksen::alerts::Alerts;
    use chrono::Utc;
    use serde_json::{Value, json};
    use teloxide::types::Recipient;

    use super::*;
    use crate::guest::tests::{ok, telegram};

    /// Rates a reply, and returns the buttons left under it and the toast shown.
    async fn rated(
        user: u64,
        helpful: bool,
        level: &'static str,
        chat: &str,
        replying: bool,
    ) -> Option<(Value, Value)> {
        let url = std::env::var("TEST_DATABASE_URL").ok()?;
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        let (bot, calls) = telegram(|method, _| match method {
            "answerCallbackQuery" => ok(true.into()),
            _ => ok(json!({
                "message_id": 1, "date": 1, "text": "x",
                "chat": {"id": 7, "type": "private", "first_name": "Sok"},
            })),
        })
        .await;
        let mut services = bot::tests::services();
        services.alert_channel = Some(Recipient::ChannelUsername("@CheckSenAlerts".to_owned()));
        services.alerts = Arc::new(Alerts::new(Some(ChatId(-77)), Utc::now()));
        let id = services.guard.feedback_button(&Summary {
            level,
            subject: "text",
            category: "",
            signals: vec![],
        });
        let data = store.feedback_callback(helpful, id);
        services.store = Some(Arc::new(store));
        let chat = json!({"id": 7, "type": chat, "first_name": "Sok", "title": "Family"});
        let mut message = json!({
            "message_id": 2, "date": 1, "chat": chat, "text": "No scam signs found",
            "reply_markup": {"inline_keyboard": [
                [{"text": "Report", "callback_data": "r:1"}],
                [{"text": "Right", "callback_data": data}],
            ]},
        });
        if replying {
            message["reply_to_message"] =
                json!({"message_id": 1, "date": 1, "chat": message["chat"], "text": "hello"});
        }
        let shown = message.clone();
        let query = serde_json::from_value(json!({
            "id": "q", "chat_instance": "i", "data": data, "message": message,
            "from": {"id": user, "is_bot": false, "first_name": "Sok"},
        }));
        handle_callback(bot, query.unwrap(), Arc::new(services))
            .await
            .unwrap();
        let edits = calls.of("editMessageReplyMarkup");
        let left = edits.into_iter().next().unwrap_or(shown);
        let toast = calls.of("answerCallbackQuery").remove(0);
        Some((
            left["reply_markup"]["inline_keyboard"].clone(),
            toast["text"].clone(),
        ))
    }

    fn someone() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64
    }

    #[tokio::test]
    async fn the_first_thumbs_up_invites_and_later_ones_only_thank() {
        let user = someone();
        let Some((buttons, toast)) = rated(user, true, "no_known_signals", "private", true).await
        else {
            return;
        };
        assert_eq!(buttons[0][0]["callback_data"], "r:1", "{buttons}");
        assert_eq!(buttons[1][0]["url"], "https://t.me/CheckSenAlerts");
        assert_eq!(toast, verdict::JOIN_THANKS.get(Lang::En));
        let (buttons, toast) = rated(user, true, "no_known_signals", "private", true)
            .await
            .unwrap();
        assert_eq!(buttons.as_array().unwrap().len(), 1, "{buttons}");
        assert_eq!(toast, verdict::FEEDBACK_THANKS.get(Lang::En));
    }

    #[tokio::test]
    async fn only_the_third_thumbs_up_asks_for_a_suggestion() {
        let user = someone();
        for number in 1..=4 {
            // Neither counts.
            for (helpful, level) in [(false, "no_known_signals"), (true, Level::HighRisk.name())] {
                let rated = rated(user, helpful, level, "private", true).await;
                let Some((buttons, _)) = rated else {
                    return;
                };
                assert!(!buttons.to_string().contains("i:ask"), "{buttons}");
            }
            let rated = rated(user, true, "no_known_signals", "private", true).await;
            let (buttons, toast) = rated.unwrap();
            let asks = buttons.to_string().contains("i:ask");
            assert_eq!(asks, number == 3, "{number}: {buttons}");
            assert_eq!(toast == verdict::SUGGEST_THANKS.get(Lang::En), number == 3);
        }
    }

    #[tokio::test]
    async fn no_invite_under_a_red_warning_in_a_group_or_after_a_thumbs_down() {
        for (n, (helpful, level, chat, replying)) in [
            (true, Level::HighRisk.name(), "private", true),
            (true, "no_known_signals", "group", true),
            // A /guard warning answers no message.
            (true, "suspicious", "private", false),
            (false, "no_known_signals", "private", false),
        ]
        .into_iter()
        .enumerate()
        {
            let user = someone() + n as u64;
            let Some((buttons, _)) = rated(user, helpful, level, chat, replying).await else {
                return;
            };
            assert!(!buttons.to_string().contains("t.me"), "{n}: {buttons}");
            // One tap in a group doesn't take the buttons from everyone.
            let left = buttons.as_array().unwrap().len();
            assert_eq!(left, if chat == "group" { 2 } else { 1 }, "{n}: {buttons}");
        }
    }
}
