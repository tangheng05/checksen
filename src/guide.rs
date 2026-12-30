use teloxide::prelude::*;
use teloxide::types::{CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup};

use checksen::verdict::{self, Lang, Scam};

use crate::banner::Banner;
use crate::{bot, errors, press};

const PREFIX: &str = "g:";
const LIST: &str = "g:list";

fn data(scam: Scam) -> String {
    format!("{PREFIX}{scam:?}")
}

/// One button per scam, in the guide's language.
pub fn keyboard(lang: Lang) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(Scam::ALL.map(|scam| {
        vec![InlineKeyboardButton::callback(
            scam.button(lang),
            data(scam),
        )]
    }))
}

fn back(lang: Lang) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new([[InlineKeyboardButton::callback(
        verdict::SCAMS_BACK_BUTTON.get(lang),
        LIST,
    )]])
}

pub fn is_guide(query: CallbackQuery) -> bool {
    query.data.is_some_and(|data| data.starts_with(PREFIX))
}

/// Shows a card, or the list again, in place of the message tapped.
pub async fn handle_callback(bot: Bot, query: CallbackQuery) -> ResponseResult<()> {
    press::answer(bot.answer_callback_query(query.id.clone())).await;
    let Some(message) = query.regular_message() else {
        return Ok(());
    };
    let lang = message.text().and_then(Lang::of).unwrap_or(Lang::Km);
    let Some((text, keyboard)) = page(query.data.as_deref(), lang) else {
        return Ok(());
    };
    let mut edit = bot
        .edit_message_text(message.chat.id, message.id, text)
        .reply_markup(keyboard);
    if query.data.as_deref() == Some(LIST) {
        edit = edit.link_preview_options(Banner::Scams.above(lang));
    }
    if let Err(error) = bot::send(edit).await {
        tracing::debug!(error = errors::telegram(&error), "scam guide not shown");
    }
    Ok(())
}

fn page(tapped: Option<&str>, lang: Lang) -> Option<(String, InlineKeyboardMarkup)> {
    if tapped == Some(LIST) {
        return Some((verdict::scams_guide(lang), keyboard(lang)));
    }
    let scam = Scam::ALL
        .into_iter()
        .find(|&scam| tapped == Some(data(scam).as_str()))?;
    Some((scam.steps(lang), back(lang)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use teloxide::types::InlineKeyboardButtonKind;

    fn callback(button: &InlineKeyboardButton) -> &str {
        let InlineKeyboardButtonKind::CallbackData(data) = &button.kind else {
            panic!("not a callback button");
        };
        data
    }

    #[test]
    fn every_button_opens_its_card_and_the_card_leads_back() {
        for lang in [Lang::Km, Lang::En] {
            let buttons: Vec<_> = keyboard(lang).inline_keyboard.concat();
            assert_eq!(buttons.len(), Scam::ALL.len());
            for (button, scam) in buttons.iter().zip(Scam::ALL) {
                let data = callback(button);
                assert!(data.len() <= 64 && data.starts_with(PREFIX));
                let (text, back) = page(Some(data), lang).unwrap();
                assert_eq!(text, scam.steps(lang));
                let back = callback(&back.inline_keyboard[0][0]).to_owned();
                let (list, _) = page(Some(&back), lang).unwrap();
                assert_eq!(list, verdict::scams_guide(lang));
                // The card keeps the language of the list it replaced.
                assert_eq!(Lang::of(&text), Some(lang));
            }
            assert!(page(Some("g:Nope"), lang).is_none());
        }
    }
}
