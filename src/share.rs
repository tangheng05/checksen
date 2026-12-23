//! "Warn my family": a ready-made warning about a kind of scam, sent through inline mode. It
//! is built from the guide's card alone, so nothing from the checked message goes along.

use teloxide::types::{
    InlineKeyboardButton, InlineKeyboardMarkup, InlineQueryResult, InlineQueryResultArticle,
    InputMessageContent, InputMessageContentText,
};

use checksen::analyzers::llm::ScamCategory;
use checksen::verdict::{self, Lang, Level, Scam};

use crate::guard::Reply;

const WARN: &str = "warn:";

/// Adds the button under a High risk reply about a scam the guide covers.
pub fn add_button(
    keyboard: Option<InlineKeyboardMarkup>,
    reply: &Reply,
    lang: Lang,
) -> Option<InlineKeyboardMarkup> {
    let scam = reply
        .summary
        .as_ref()
        .filter(|summary| summary.level == Level::HighRisk.name())
        .and_then(|summary| ScamCategory::from_name(summary.category))
        .and_then(Scam::of);
    let Some(scam) = scam else {
        return keyboard;
    };
    let button = InlineKeyboardButton::switch_inline_query(
        verdict::WARN_BUTTON.get(lang),
        format!("{WARN}{scam:?}"),
    );
    Some(keyboard.unwrap_or_default().append_row([button]))
}

/// The warning an inline query from that button asks for.
pub fn result(query: &str, lang: Lang) -> Option<InlineQueryResult> {
    let name = query.strip_prefix(WARN)?;
    let scam = Scam::ALL
        .into_iter()
        .find(|scam| format!("{scam:?}") == name)?;
    let content = InputMessageContent::Text(InputMessageContentText::new(scam.warning(lang)));
    let article = InlineQueryResultArticle::new("warn", verdict::WARN_BUTTON.get(lang), content)
        .description(scam.button(lang));
    Some(InlineQueryResult::Article(article))
}

#[cfg(test)]
mod tests {
    use super::*;
    use teloxide::types::InlineKeyboardButtonKind;

    use crate::guard::Summary;

    fn reply(level: Level, category: &'static str) -> Reply {
        Reply {
            text: String::new(),
            account: None,
            reportable: Vec::new(),
            html: true,
            devices: false,
            context: None,
            summary: Some(Summary {
                level: level.name(),
                subject: "text",
                category,
                signals: Vec::new(),
            }),
        }
    }

    #[test]
    fn the_button_goes_last_and_carries_only_the_kind_of_scam() {
        let rated = InlineKeyboardMarkup::new([[InlineKeyboardButton::callback("👍", "f:1")]]);
        let high = reply(Level::HighRisk, ScamCategory::Otp.name());
        for (lang, label) in [
            (Lang::Km, "📣 ប្រាប់គ្រួសារឱ្យប្រយ័ត្ន"),
            (Lang::En, "📣 Warn my family"),
        ] {
            let rows = add_button(Some(rated.clone()), &high, lang)
                .unwrap()
                .inline_keyboard;
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0], rated.inline_keyboard[0]);
            assert_eq!(rows[1][0].text, label);
            assert_eq!(
                rows[1][0].kind,
                InlineKeyboardButtonKind::SwitchInlineQuery("warn:Codes".to_owned())
            );
            assert!(add_button(None, &high, lang).is_some());
        }
    }

    #[test]
    fn no_button_without_high_risk_and_a_known_scam() {
        for reply in [
            reply(Level::Suspicious, ScamCategory::Otp.name()),
            reply(Level::HighRisk, ""),
            reply(Level::HighRisk, ScamCategory::Loan.name()),
            Reply {
                summary: None,
                ..reply(Level::HighRisk, "")
            },
        ] {
            assert_eq!(add_button(None, &reply, Lang::En), None);
        }
    }

    #[test]
    fn a_warn_query_gives_that_warning_and_nothing_else_does() {
        for lang in [Lang::Km, Lang::En] {
            for scam in Scam::ALL {
                let Some(InlineQueryResult::Article(article)) =
                    result(&format!("warn:{scam:?}"), lang)
                else {
                    panic!("no article for {scam:?}");
                };
                let InputMessageContent::Text(content) = article.input_message_content else {
                    panic!("not a text message");
                };
                assert_eq!(content.message_text, scam.warning(lang));
                assert_eq!(content.parse_mode, None);
            }
            for query in ["warn:Nope", "warn:", "Codes", "warn:Codes my code is 1234"] {
                assert!(result(query, lang).is_none(), "{query}");
            }
        }
    }
}
