//! The "Scam or not?" quiz. A game lives entirely in its buttons' data, so nothing about
//! players is kept.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use teloxide::prelude::*;
use teloxide::types::{
    CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions,
};

use checksen::verdict::Lang;
use checksen::verdict::quiz::{
    self, AGAIN_BUTTON, CHALLENGE_BUTTON, NEXT_BUTTON, ORDINARY_BUTTON, QUESTIONS, SCAM_BUTTON,
};

use crate::bot;
use crate::community;
use crate::errors;
use crate::press;
use crate::share;

const PREFIX: &str = "q:";
const ROUND: usize = 5;

/// What a button asks for: `q:<seed>:<index>:<score>:<answer>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Step {
    seed: u32,
    /// `ROUND` is the score page.
    index: usize,
    /// Before this answer.
    score: usize,
    /// Whether they said scam; `None` shows the question.
    said_scam: Option<bool>,
}

impl Step {
    fn start(seed: u32) -> Self {
        Self {
            seed,
            index: 0,
            score: 0,
            said_scam: None,
        }
    }

    fn data(self) -> String {
        let answer = match self.said_scam {
            None => 'q',
            Some(true) => 's',
            Some(false) => 'o',
        };
        let Self {
            seed, index, score, ..
        } = self;
        format!("{PREFIX}{seed}:{index}:{score}:{answer}")
    }

    fn parse(data: &str) -> Option<Self> {
        let mut parts = data.strip_prefix(PREFIX)?.split(':');
        let step = Self {
            seed: parts.next()?.parse().ok()?,
            index: parts.next()?.parse().ok()?,
            score: parts.next()?.parse().ok()?,
            said_scam: match parts.next()? {
                "q" => None,
                "s" => Some(true),
                "o" => Some(false),
                _ => return None,
            },
        };
        let possible = step.score <= step.index
            && (step.index < ROUND || step.index == ROUND && step.said_scam.is_none());
        // Writing it back rejects extra fields and numbers like 01 or +1.
        (possible && step.data() == data).then_some(step)
    }
}

/// SplitMix64: the same on every build, so buttons sent before an update still work.
fn mix(seed: u32, question: usize) -> u64 {
    let mut x = (u64::from(seed) << 8 | question as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Five questions in seed order, at least one ordinary and two scams among them.
fn round(seed: u32) -> Vec<usize> {
    let mut order: Vec<usize> = (0..QUESTIONS.len()).collect();
    order.sort_by_key(|&question| mix(seed, question));
    let first = |scam: bool| {
        order
            .iter()
            .copied()
            .filter(move |&i| QUESTIONS[i].scam == scam)
    };
    let mut picked: Vec<usize> = first(false).take(1).chain(first(true).take(2)).collect();
    let rest: Vec<usize> = order
        .iter()
        .copied()
        .filter(|i| !picked.contains(i))
        .take(ROUND - picked.len())
        .collect();
    picked.extend(rest);
    order.retain(|i| picked.contains(i));
    order
}

fn button(label: &str, step: Step) -> InlineKeyboardButton {
    InlineKeyboardButton::callback(label, step.data())
}

/// The message a step shows. `inline` says whether a friend can be challenged.
fn page(
    step: Step,
    lang: Lang,
    inline: bool,
    join: Option<InlineKeyboardButton>,
) -> (String, InlineKeyboardMarkup) {
    let Some(&question) = round(step.seed).get(step.index) else {
        let again = Step::start(step.seed.wrapping_add(1));
        let mut rows = vec![vec![button(AGAIN_BUTTON.get(lang), again)]];
        if inline {
            rows.push(vec![InlineKeyboardButton::switch_inline_query(
                CHALLENGE_BUTTON.get(lang),
                share::quiz_query(step.score, lang),
            )]);
        }
        rows.extend(join.map(|join| vec![join]));
        return (
            quiz::score_page(step.score, lang),
            InlineKeyboardMarkup::new(rows),
        );
    };
    let question = &QUESTIONS[question];
    let Some(said_scam) = step.said_scam else {
        let answer = |said_scam| Step {
            said_scam: Some(said_scam),
            ..step
        };
        let row = [
            button(SCAM_BUTTON.get(lang), answer(true)),
            button(ORDINARY_BUTTON.get(lang), answer(false)),
        ];
        return (
            quiz::question_page(step.index + 1, question, lang),
            InlineKeyboardMarkup::new([row]),
        );
    };
    let right = said_scam == question.scam;
    let next = Step {
        index: step.index + 1,
        score: step.score + usize::from(right),
        said_scam: None,
        ..step
    };
    (
        quiz::answer_page(question, right, lang),
        InlineKeyboardMarkup::new([[button(NEXT_BUTTON.get(lang), next)]]),
    )
}

/// The examples hold links that must not be fetched or previewed.
fn no_preview() -> LinkPreviewOptions {
    LinkPreviewOptions {
        is_disabled: true,
        url: None,
        prefer_small_media: false,
        prefer_large_media: false,
        show_above_text: false,
    }
}

/// Sends the first question of a new round.
pub async fn send(bot: &Bot, to: &Message, lang: Lang) -> ResponseResult<()> {
    // Not the message id: new chats all start at the same ones.
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as u32);
    let (text, keyboard) = page(Step::start(seed), lang, false, None);
    let question = bot::answer(bot, to, text)
        .link_preview_options(no_preview())
        .reply_markup(keyboard);
    bot::send(question).await?;
    Ok(())
}

pub fn is_quiz(query: CallbackQuery) -> bool {
    query.data.is_some_and(|data| data.starts_with(PREFIX))
}

/// Shows the next step in place of the message tapped.
pub async fn handle_callback(
    bot: Bot,
    query: CallbackQuery,
    services: Arc<bot::Services>,
) -> ResponseResult<()> {
    press::answer(bot.answer_callback_query(query.id.clone())).await;
    let (Some(message), Some(step)) = (
        query.regular_message(),
        query.data.as_deref().and_then(Step::parse),
    ) else {
        return Ok(());
    };
    let lang = message.text().and_then(Lang::of).unwrap_or(Lang::Km);
    let join = community::button(services.alert_channel.as_ref(), lang)
        .filter(|_| message.chat.is_private());
    let (text, keyboard) = page(step, lang, services.inline, join);
    let edit = bot
        .edit_message_text(message.chat.id, message.id, text)
        .link_preview_options(no_preview())
        .reply_markup(keyboard);
    if let Err(error) = bot::send(edit).await {
        tracing::debug!(error = errors::telegram(&error), "quiz not shown");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest::tests::{ok, telegram};
    use checksen::verdict::quiz::{Question, answer_page, score_page};
    use serde_json::json;
    use std::collections::HashSet;
    use teloxide::types::{InlineKeyboardButtonKind, Recipient};

    fn buttons(keyboard: &InlineKeyboardMarkup) -> Vec<(String, String)> {
        keyboard
            .inline_keyboard
            .concat()
            .into_iter()
            .map(|button| match button.kind {
                InlineKeyboardButtonKind::CallbackData(data) => (button.text, data),
                InlineKeyboardButtonKind::SwitchInlineQuery(query) => (button.text, query),
                other => panic!("unexpected button {other:?}"),
            })
            .collect()
    }

    fn tap(data: &str, lang: Lang) -> (String, InlineKeyboardMarkup) {
        assert!(data.len() <= 64, "{data}");
        let step = Step::parse(data).unwrap_or_else(|| panic!("{data} does not parse"));
        assert_eq!(step.data(), data);
        page(step, lang, true, None)
    }

    fn asked(page: &str, lang: Lang) -> &'static Question {
        QUESTIONS
            .iter()
            .find(|question| page.contains(question.message.get(lang)))
            .unwrap()
    }

    #[test]
    fn every_seed_gives_a_valid_round() {
        let mut seen = HashSet::new();
        let mut openers = HashSet::new();
        for seed in 0..1000 {
            let picked = round(seed);
            assert_eq!(picked, round(seed));
            assert_eq!(picked.iter().collect::<HashSet<_>>().len(), ROUND);
            let scams = picked.iter().filter(|&&i| QUESTIONS[i].scam).count();
            assert!(scams >= 2 && ROUND - scams >= 1, "{seed}: {picked:?}");
            openers.insert(QUESTIONS[picked[0]].scam);
            seen.extend(picked);
        }
        assert_eq!(seen.len(), QUESTIONS.len());
        assert_eq!(openers.len(), 2, "a round doesn't always start with a scam");
    }

    #[test]
    fn a_round_played_all_right_scores_five_and_all_wrong_scores_none() {
        for lang in [Lang::Km, Lang::En] {
            for seed in [0, 7, 1_766_000_000, u32::MAX] {
                for (right, score) in [(true, 5), (false, 0)] {
                    let (mut text, mut keyboard) = page(Step::start(seed), lang, true, None);
                    for n in 1..=ROUND {
                        assert!(text.contains(&format!("({n}/5)")), "{text}");
                        let question = asked(&text, lang);
                        let choices = buttons(&keyboard);
                        assert_eq!(choices[0].0, SCAM_BUTTON.get(lang));
                        assert_eq!(choices[1].0, ORDINARY_BUTTON.get(lang));
                        let choice = usize::from(question.scam != right);
                        let (answer, next) = tap(&choices[choice].1, lang);
                        assert_eq!(answer, answer_page(question, right, lang));
                        let next = buttons(&next);
                        assert_eq!(next.len(), 1);
                        assert_eq!(next[0].0, NEXT_BUTTON.get(lang));
                        (text, keyboard) = tap(&next[0].1, lang);
                    }
                    assert_eq!(text, score_page(score, lang));
                    let end = buttons(&keyboard);
                    assert_eq!(end[0].0, AGAIN_BUTTON.get(lang));
                    assert_eq!(end[1].0, CHALLENGE_BUTTON.get(lang));
                    assert_eq!(end[1].1, share::quiz_query(score, lang));
                    let again = Step::parse(&end[0].1).unwrap();
                    assert_ne!(again.seed, seed);
                    assert_eq!(again, Step::start(again.seed));
                }
            }
        }
    }

    #[test]
    fn no_challenge_button_without_inline_mode() {
        let end = Step::parse("q:1:5:4:q").unwrap();
        assert_eq!(buttons(&page(end, Lang::En, false, None).1).len(), 1);
    }

    #[tokio::test]
    async fn only_the_end_of_a_round_in_someones_own_chat_invites() {
        for (data, chat, invited) in [
            ("q:1:5:4:q", "private", true),
            ("q:1:5:4:q", "group", false),
            ("q:1:0:0:q", "private", false),
            ("q:1:0:0:s", "private", false),
        ] {
            let (bot, calls) = telegram(|_, _| ok(true.into())).await;
            let mut services = bot::tests::services();
            services.alert_channel = Some(Recipient::ChannelUsername("@CheckSenAlerts".to_owned()));
            let query = serde_json::from_value(json!({
                "id": "q", "chat_instance": "i", "data": data,
                "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
                "message": {
                    "message_id": 1, "date": 1, "text": "Scam or not?",
                    "chat": {"id": 7, "type": chat, "first_name": "Sok", "title": "Family"},
                },
            }));
            handle_callback(bot, query.unwrap(), Arc::new(services))
                .await
                .unwrap();
            let shown = calls.of("editMessageText").remove(0);
            let joins = shown["reply_markup"]
                .to_string()
                .contains("t.me/CheckSenAlerts");
            assert_eq!(joins, invited, "{data} {chat}: {shown}");
        }
    }

    #[test]
    fn payloads_no_round_could_send_give_nothing() {
        for data in [
            "",
            "q:",
            "q:999:9:9",
            "q:1:0:9:x",
            "q:1:0:0:x",
            "q:1:0:1:q",
            "q:1:6:0:q",
            "q:1:5:0:s",
            "q:1:2:3:q",
            "q:01:0:0:q",
            "q:+1:0:0:q",
            "q:-1:0:0:q",
            "q:4294967296:0:0:q",
            "q:1:0:0:q:q",
            "g:list",
        ] {
            assert_eq!(Step::parse(data), None, "{data}");
        }
    }
}
