//! What people pass on through inline mode: "Warn my family", built from the guide's card
//! alone so nothing from the checked message goes along, and a quiz score.

use teloxide::types::{
    InlineKeyboardButton, InlineKeyboardMarkup, InlineQueryResult, InlineQueryResultArticle,
    InputMessageContent, InputMessageContentText,
};

use checksen::verdict::quiz::{CHALLENGE_BUTTON, shared_score};
use checksen::verdict::{self, Lang, Level, Scam};

use crate::guard::Reply;

const WARN: &str = "warn:";
const QUIZ: &str = "quiz:";

/// The inline query behind "Challenge a friend", in the language the quiz was played in.
pub fn quiz_query(score: usize, lang: Lang) -> String {
    format!("{QUIZ}{score}:{}", lang.code())
}

/// Adds the button under a High risk reply about a scam the guide covers.
pub fn add_button(
    keyboard: Option<InlineKeyboardMarkup>,
    reply: &Reply,
    lang: Lang,
) -> Option<InlineKeyboardMarkup> {
    let high_risk = reply
        .summary
        .as_ref()
        .is_some_and(|summary| summary.level == Level::HighRisk.name());
    let Some(scam) = reply.scam.filter(|_| high_risk) else {
        return keyboard;
    };
    let button = InlineKeyboardButton::switch_inline_query(
        verdict::WARN_BUTTON.get(lang),
        format!("{WARN}{scam:?}:{}", lang.code()),
    );
    Some(keyboard.unwrap_or_default().append_row([button]))
}

/// What a button passes on and the language for it: `saved` when an older button names none.
fn parts(passed: &str, saved: Lang) -> Option<(&str, Lang)> {
    match passed.split_once(':') {
        Some((what, code)) => Some((what, Lang::from_code(code)?)),
        None => Some((passed, saved)),
    }
}

fn quiz_score(query: &str, saved: Lang) -> Option<(usize, Lang)> {
    let (score, lang) = parts(query.strip_prefix(QUIZ)?, saved)?;
    let score = (0..=5).find(|known| known.to_string() == score)?;
    Some((score, lang))
}

/// The warning or quiz score an inline query from one of those buttons asks for.
pub fn result(query: &str, lang: Lang) -> Option<InlineQueryResult> {
    if let Some((score, lang)) = quiz_score(query, lang) {
        let text = InputMessageContentText::new(shared_score(score, lang));
        let article = InlineQueryResultArticle::new(
            "quiz",
            CHALLENGE_BUTTON.get(lang),
            InputMessageContent::Text(text),
        );
        return Some(InlineQueryResult::Article(article));
    }
    let (name, lang) = parts(query.strip_prefix(WARN)?, lang)?;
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

    fn reply(level: Level, scam: Option<Scam>) -> Reply {
        Reply {
            html: true,
            scam,
            summary: Some(Summary {
                level: level.name(),
                subject: "text",
                category: "",
                signals: Vec::new(),
            }),
            ..Reply::default()
        }
    }

    #[test]
    fn the_button_goes_last_and_carries_only_the_kind_of_scam() {
        let rated = InlineKeyboardMarkup::new([[InlineKeyboardButton::callback("👍", "f:1")]]);
        let high = reply(Level::HighRisk, Some(Scam::Codes));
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
            let query = format!("warn:Codes:{}", lang.code());
            assert_eq!(
                rows[1][0].kind,
                InlineKeyboardButtonKind::SwitchInlineQuery(query)
            );
            assert!(add_button(None, &high, lang).is_some());
        }
    }

    #[test]
    fn no_button_without_high_risk_and_a_known_scam() {
        for reply in [
            reply(Level::Suspicious, Some(Scam::Codes)),
            reply(Level::HighRisk, None),
            Reply {
                summary: None,
                ..reply(Level::HighRisk, Some(Scam::Codes))
            },
        ] {
            assert_eq!(add_button(None, &reply, Lang::En), None);
        }
    }

    #[test]
    fn a_quiz_score_is_shared_and_nothing_else_is() {
        for lang in [Lang::Km, Lang::En] {
            // The page's language wins; buttons sent before it was added have none.
            let other = match lang {
                Lang::Km => Lang::En,
                Lang::En => Lang::Km,
            };
            let queries = (0..=5).flat_map(|score| {
                [
                    (score, quiz_query(score, lang), other),
                    (score, format!("quiz:{score}"), lang),
                ]
            });
            for (score, query, saved) in queries {
                let Some(InlineQueryResult::Article(article)) = result(&query, saved) else {
                    panic!("no article for {score}");
                };
                assert_eq!(article.title, CHALLENGE_BUTTON.get(lang));
                let InputMessageContent::Text(content) = article.input_message_content else {
                    panic!("not a text message");
                };
                assert_eq!(content.message_text, shared_score(score, lang));
                assert_eq!(content.parse_mode, None);
            }
            for query in [
                "quiz:6",
                "quiz:x",
                "quiz:",
                "quiz:04",
                "quiz:+4",
                "quiz:4 x",
                "quiz:4:fr",
                "quiz:6:en",
            ] {
                assert!(result(query, lang).is_none(), "{query}");
            }
        }
    }

    #[test]
    fn a_warn_query_gives_that_warning_and_nothing_else_does() {
        for lang in [Lang::Km, Lang::En] {
            let other = match lang {
                Lang::Km => Lang::En,
                Lang::En => Lang::Km,
            };
            for scam in Scam::ALL {
                // The button's language wins; buttons sent before it was added have none.
                for (query, saved) in [
                    (format!("warn:{scam:?}:{}", lang.code()), other),
                    (format!("warn:{scam:?}"), lang),
                ] {
                    let Some(InlineQueryResult::Article(article)) = result(&query, saved) else {
                        panic!("no article for {query}");
                    };
                    assert_eq!(article.title, verdict::WARN_BUTTON.get(lang));
                    let InputMessageContent::Text(content) = article.input_message_content else {
                        panic!("not a text message");
                    };
                    assert_eq!(content.message_text, scam.warning(lang));
                    assert_eq!(content.parse_mode, None);
                }
            }
            for query in [
                "warn:Nope",
                "warn:",
                "Codes",
                "warn:Codes my code is 1234",
                "warn:Codes:fr",
                "warn:Codes:",
                "warn:Codes:en:en",
                "warn:Nope:en",
            ] {
                assert!(result(query, lang).is_none(), "{query}");
            }
        }
    }
}
