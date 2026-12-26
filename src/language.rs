//! `/lang`: choose Khmer or English, by button or `/lang km` / `/lang en`.

use teloxide::prelude::*;
use teloxide::types::{CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, ReplyParameters};

use checksen::verdict::{self, Lang};

use crate::bot::{self, Services};
use crate::{errors, press};

const PREFIX: &str = "l:";

fn data(lang: Lang) -> String {
    format!("{PREFIX}{}", lang.code())
}

pub fn keyboard() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new([[
        InlineKeyboardButton::callback("🇰🇭 ខ្មែរ", data(Lang::Km)),
        InlineKeyboardButton::callback("🇬🇧 English", data(Lang::En)),
    ]])
}

pub fn is_language(query: CallbackQuery) -> bool {
    query.data.is_some_and(|data| data.starts_with(PREFIX))
}

fn chosen(data: Option<&str>) -> Option<Lang> {
    data?.strip_prefix(PREFIX).and_then(Lang::from_code)
}

/// Sets the language at once when it was given, otherwise asks with buttons.
pub async fn command(
    bot: &Bot,
    to: &Message,
    sender: u64,
    chosen: Option<Lang>,
    lang: Lang,
    services: &Services,
) -> ResponseResult<()> {
    let (text, buttons) = match chosen {
        Some(chosen) => (
            set(services, sender, chosen, to.chat.is_private()).await,
            None,
        ),
        None => (verdict::LANG_ASK.get(lang), Some(keyboard())),
    };
    let mut reply = bot
        .send_message(to.chat.id, text)
        .reply_parameters(ReplyParameters::new(to.id).allow_sending_without_reply());
    if let Some(buttons) = buttons {
        reply = reply.reply_markup(buttons);
    }
    bot::send(reply).await?;
    Ok(())
}

pub async fn handle_callback(
    bot: Bot,
    query: CallbackQuery,
    services: std::sync::Arc<Services>,
) -> ResponseResult<()> {
    press::answer(bot.answer_callback_query(query.id.clone())).await;
    let (Some(lang), Some(message)) = (chosen(query.data.as_deref()), query.regular_message())
    else {
        return Ok(());
    };
    let private = message.chat.is_private();
    let text = set(&services, query.from.id.0, lang, private).await;
    let edit = bot.edit_message_text(message.chat.id, message.id, text);
    if let Err(error) = bot::send(edit).await {
        tracing::debug!(
            error = errors::telegram(&error),
            "language choice not shown"
        );
    }
    Ok(())
}

/// Only saved from a private chat, like the language people write in.
async fn set(services: &Services, sender: u64, lang: Lang, private: bool) -> &'static str {
    let store = services.store.as_deref().filter(|_| private);
    match services.guard.set_language(sender, lang, store).await {
        Ok(()) => verdict::LANG_SET.get(lang),
        Err(error) => {
            tracing::warn!(%error, "could not save a language");
            verdict::LANG_FAILED.get(lang)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teloxide::types::InlineKeyboardButtonKind;

    #[test]
    fn each_button_chooses_its_language() {
        let buttons = keyboard().inline_keyboard.concat();
        let chosen: Vec<Option<Lang>> = buttons
            .iter()
            .map(|button| match &button.kind {
                InlineKeyboardButtonKind::CallbackData(data) => chosen(Some(data)),
                _ => None,
            })
            .collect();
        assert_eq!(chosen, [Some(Lang::Km), Some(Lang::En)]);
        assert_eq!(super::chosen(Some("l:fr")), None);
        assert_eq!(super::chosen(Some("d:Mac")), None);
        for lang in [Lang::Km, Lang::En] {
            assert_eq!(Lang::of(verdict::LANG_SET.get(lang)), Some(lang));
        }
    }
}
