//! `@CheckSen_bot <text or link>` in any chat: a short verdict from the rules alone. No AI,
//! no file lookups, and links are never opened, so a one-time link isn't used up.

use std::future::ready;
use std::sync::Arc;
use std::time::Duration;

use futures::future::join_all;
use teloxide::prelude::*;
use teloxide::types::{
    InlineQuery, InlineQueryResult, InlineQueryResultArticle, InputMessageContent,
    InputMessageContentText, ParseMode,
};
use url::Url;

use checksen::analyzers::indicators;
use checksen::analyzers::{self, Check, khqr, link, text};
use checksen::verdict;

use crate::bot::{self, Services};
use crate::reports;
use crate::share;

/// Seconds Telegram may reuse an answer; reports can change it.
const CACHE_SECONDS: u32 = 30;
/// Telegram takes an answer for a few seconds only.
const LONGEST_WAIT: Duration = Duration::from_secs(3);

pub async fn handle(bot: Bot, query: InlineQuery, services: Arc<Services>) -> ResponseResult<()> {
    let user = query.from.id.0;
    let store = services.store.as_deref();
    let lang = services.guard.saved_language(user, None, store).await;
    let results = if let Some(warning) = share::result(query.query.trim(), lang) {
        vec![warning]
    } else if !services.guard.admit_inline(user) {
        let limited = verdict::RATE_LIMITED.get(lang);
        vec![article(limited, "", InputMessageContentText::new(limited))]
    } else {
        match verdict::short(&checks(query.query.trim(), &services).await, lang) {
            Some(short) => {
                let html = InputMessageContentText::new(short.text).parse_mode(ParseMode::Html);
                vec![article(&short.title, &short.description, html)]
            }
            None => Vec::new(),
        }
    };
    let answer = bot
        .answer_inline_query(query.id, results)
        .cache_time(CACHE_SECONDS)
        .is_personal(true);
    bot::send_within(LONGEST_WAIT, answer, ready(true)).await?;
    Ok(())
}

pub fn article(title: &str, description: &str, text: InputMessageContentText) -> InlineQueryResult {
    let mut article =
        InlineQueryResultArticle::new("verdict", title, InputMessageContent::Text(text));
    if !description.is_empty() {
        article = article.description(description);
    }
    InlineQueryResult::Article(article)
}

/// Nothing for text too short to judge, since Telegram asks again with every letter typed.
async fn checks(message: &str, services: &Services) -> Vec<Check> {
    let store = services.store.as_deref();
    if khqr::looks_like_khqr(message) {
        return reports::with_reports(vec![khqr::check(message)], store).await;
    }
    let urls = links_in(message);
    let mut text_check = text::check(message);
    if urls.is_empty() && text_check.signals.is_empty() && bot::too_short(message) {
        return Vec::new();
    }
    let show_text = urls.is_empty();
    let mut link_checks = join_all(
        urls.into_iter()
            .map(|url| services.links.check_without_visiting(url)),
    )
    .await;
    let mut reportable = indicators::in_text(message);
    reportable.extend(link_checks.iter().filter_map(reports::link_domain));
    reports::flag_reported(store, &reportable, &mut text_check, &mut link_checks).await;
    analyzers::join_install(&mut text_check, &mut link_checks);
    let mut checks = Vec::new();
    if show_text
        || text_check
            .signals
            .iter()
            .any(|signal| signal.weight() > 0.0)
    {
        checks.push(text_check);
    }
    checks.extend(link_checks);
    checks
}

/// Inline queries carry no entities, so links are read from the words.
fn links_in(message: &str) -> Vec<Url> {
    let mut urls: Vec<Url> = Vec::new();
    for url in link_words(message).filter_map(bot::url_from_entity_text) {
        if !urls.iter().any(|seen| link::repeats(&url, seen)) {
            urls.push(url);
        }
    }
    if urls.len() > bot::MAX_LINKS_PER_MESSAGE {
        link::most_telling_first(&mut urls);
    }
    urls.truncate(bot::MAX_LINKS_PER_MESSAGE);
    urls
}

pub fn link_words(message: &str) -> impl Iterator<Item = &str> {
    message
        .split_whitespace()
        .map(|word| word.trim_end_matches(['.', ',', ')', '!', '?', '។']))
        // Times and prices (6.30, 1.5$) have dots too.
        .filter(|word| word.contains('.') && word.chars().any(char::is_alphabetic))
        // An email address would read as a link with a user name.
        .filter(|word| word.contains("://") || !word.contains('@'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use checksen::analyzers::Subject;
    use checksen::analyzers::llm::ScamCategory;

    #[test]
    fn links_are_found_in_plain_words() {
        let urls: Vec<String> = links_in("Verify at aba-verify.top/login, or https://bit.ly/x.")
            .iter()
            .map(Url::to_string)
            .collect();
        assert_eq!(urls, ["http://aba-verify.top/login", "https://bit.ly/x"]);
        assert!(links_in("Meet at 6.30 tonight").is_empty());
        assert!(links_in("Write to sok.dara@mail.example").is_empty());
    }

    #[tokio::test]
    async fn a_warning_to_pass_on_is_given_even_over_the_limit() {
        use crate::guest::tests::{ok, telegram};
        let services = Arc::new(bot::tests::services());
        while services.guard.admit_inline(7) {}
        for (query, id) in [
            ("warn:Codes", "warn"),
            ("quiz:4", "quiz"),
            ("Send me the OTP code now", "verdict"),
        ] {
            let (bot, calls) = telegram(|_, _| ok(true.into())).await;
            let query = serde_json::json!({"id": "1", "query": query, "offset": "",
                "from": {"id": 7, "is_bot": false, "first_name": "Sok"}});
            let query = serde_json::from_value(query).unwrap();
            handle(bot, query, services.clone()).await.unwrap();
            let results = calls.of("answerInlineQuery")[0]["results"].clone();
            assert_eq!(results.as_array().unwrap().len(), 1);
            assert_eq!(results[0]["id"], id);
            let limited = verdict::RATE_LIMITED.get(verdict::Lang::Km);
            assert_eq!(results[0]["title"] == limited, id == "verdict");
        }
    }

    #[tokio::test]
    async fn links_are_never_opened_or_sent_to_the_model() {
        let page = "<p>Congratulations, you are hired at Acme! Send us your papers today</p>\
            <input type=file>";
        let (mut services, site) = bot::tests::serving(page).await;
        let judges = bot::tests::judging_as(ScamCategory::Job, &mut services);
        let checks = checks(&site.url("acme.example"), &services).await;
        assert!(checks[0].signals.is_empty());
        assert_eq!(site.opened(), 0);
        assert!(judges.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_install_ask_and_a_bad_link_are_high_risk_together() {
        let services = bot::tests::services();
        let words = "EDC: install our new app from https://ababank-verify.top";
        let checks = checks(words, &services).await;
        assert_eq!(checks.len(), 1);
        assert_eq!(verdict::decide(&checks[0]), verdict::Level::HighRisk);
    }

    #[tokio::test]
    async fn a_banks_name_on_an_app_link_service_is_not_a_second_sign() {
        let services = bot::tests::services();
        for (words, high) in [
            (
                "ABA: install our new app from https://ababank-kh.onelink.me/a1",
                false,
            ),
            (
                "ABA: install our new app from https://ababank.page.link/new",
                false,
            ),
            (
                "ABA: install our new app from https://ababank.page.link/aba.apk",
                true,
            ),
            (
                "Test group: press Install anyway https://ababank-verify.top",
                false,
            ),
        ] {
            let checks = checks(words, &services).await;
            let is_high = |check| verdict::decide(check) == verdict::Level::HighRisk;
            assert_eq!(checks.iter().any(is_high), high, "{words}");
        }
    }

    #[tokio::test]
    async fn a_copy_of_the_bot_never_gets_no_signs() {
        let services = bot::tests::services();
        for words in [
            "t.me/CheckSen_help_bot",
            "I got 4/5. Can you beat me? t.me/CheckSen_help_bot?start=quiz",
            "@CheckSenSupport_bot will check your account",
        ] {
            let checks = checks(words, &services).await;
            let short = verdict::short(&checks, verdict::Lang::En).unwrap();
            assert!(!short.title.contains("⚪"), "{words}: {}", short.title);
        }
        for own in [
            "t.me/CheckSen_bot?start=quiz",
            "Read the new warnings in @CheckSenAlerts every week",
        ] {
            let checks = checks(own, &services).await;
            let short = verdict::short(&checks, verdict::Lang::En).unwrap();
            assert!(short.title.contains("⚪"), "{own}: {}", short.title);
        }
    }

    #[tokio::test]
    async fn text_is_checked_by_the_rules_and_fragments_are_skipped() {
        let services = bot::tests::services();
        let otp = checks("Send me the OTP code now", &services).await;
        assert!(matches!(
            otp[..],
            [Check {
                subject: Subject::Text,
                ..
            }]
        ));
        assert_eq!(verdict::decide(&otp[0]), verdict::Level::HighRisk);
        assert!(checks("Hi mum", &services).await.is_empty());
    }
}
