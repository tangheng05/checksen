//! "Tell my family", which only the person's own tap sends, and the practice alert.

use std::sync::Arc;

use chrono::Utc;
use futures::future::join_all;
use teloxide::prelude::*;
use teloxide::types::{InlineKeyboardButton, InlineKeyboardMarkup, MessageId};

use checksen::verdict::family as words;
use checksen::verdict::family::Told;
use checksen::verdict::{Lang, Scam, Text};

use super::{alert, guard_of, language, today};
use crate::bot::Services;
use crate::guard::Reply;
use crate::store::family::Link;
use crate::{errors, private};

pub const TELL: &str = "fam:tell:";
pub const TRY: &str = "fam:try:";
const PAID: &str = "paid";

/// Whether a reply in someone's own chat with the bot offers to tell their helpers.
pub async fn is_offered(reply: &Reply, user: u64, services: &Services) -> bool {
    (reply.is_high_risk() || reply.was_scammed) && has_helper(user, services).await
}

pub async fn has_helper(user: u64, services: &Services) -> bool {
    match services.store.as_deref() {
        Some(store) => !services.family.helpers(user, store).await.is_empty(),
        None => false,
    }
}

pub fn add_tell_button(
    keyboard: Option<InlineKeyboardMarkup>,
    reply: &Reply,
    lang: Lang,
) -> InlineKeyboardMarkup {
    let button = match reply.was_scammed {
        true => scammed_button(lang),
        false => button(&alert::named(reply.scam), lang),
    };
    keyboard.unwrap_or_default().append_row([button])
}

/// Under the steps for someone who was scammed.
pub fn scammed_button(lang: Lang) -> InlineKeyboardButton {
    button(PAID, lang)
}

fn button(about: &str, lang: Lang) -> InlineKeyboardButton {
    InlineKeyboardButton::callback(words::TELL_BUTTON.get(lang), format!("{TELL}{about}"))
}

/// Tells every helper once for each reply, and returns what to say to the person who tapped.
pub async fn tell_family(
    bot: &Bot,
    (user, reply): (u64, MessageId),
    about: &str,
    services: &Arc<Services>,
) -> &'static Text {
    let Some(store) = services.store.as_deref() else {
        return &words::OFF;
    };
    let Some(links) = services.family.known_helpers(user, store).await else {
        return &words::TELL_FAILED;
    };
    if links.is_empty() {
        return &words::NO_HELPER;
    }
    let told = &services.family.told;
    let first = told.entry((user, reply)).or_insert_with(|| ());
    if !first.is_fresh() {
        return &words::ALREADY_TOLD;
    }
    if !services.guard.allow_family_tell(user) {
        told.invalidate(&(user, reply));
        return &words::TELL_FAILED;
    }
    let scam = alert::scam(about);
    let about = match about == PAID {
        true => Told::Scammed,
        false => Told::Got(scam),
    };
    let at = Utc::now();
    let text = |link: &Link, lang| words::they_told(link.label, about, at, lang);
    match alert::to_all(bot, &links, scam, text, services).await {
        true => &words::TOLD,
        false => {
            told.invalidate(&(user, reply));
            &words::TELL_FAILED
        }
    }
}

/// Asks every helper to call, and shows them the steps the person has. Returns what to say to the
/// person who tapped.
pub async fn ask_for_help(bot: &Bot, user: u64, services: &Services) -> &'static Text {
    let Some(store) = services.store.as_deref() else {
        return &words::OFF;
    };
    if services.owners.state(UserId(user)) == Some(true) {
        return &words::HELP_NOT_NEEDED;
    }
    let Some(links) = services.family.known_helpers(user, store).await else {
        return &words::TELL_FAILED;
    };
    if links.is_empty() {
        return &words::NO_HELPER;
    }
    let asked = &services.family.asked;
    if !asked.entry(user).or_insert_with(|| ()).is_fresh() {
        return &words::HELP_ALREADY_ASKED;
    }
    let told = links.iter().map(async |link| {
        let lang = language(link.helper, services).await;
        if !super::tell(bot, link.helper, words::needs_help(link.label, lang), None).await {
            return false;
        }
        let to = UserId(link.helper).into();
        let steps = private::send_steps(bot, to, None, (lang, false), &services.owners);
        if let Err(error) = steps.await {
            let error = errors::telegram(&error);
            tracing::debug!(error, "could not send a helper the guard steps");
        }
        true
    });
    if join_all(told).await.contains(&true) {
        return &words::HELP_ASKED;
    }
    asked.invalidate(&user);
    &words::TELL_FAILED
}

pub fn try_button(link: &Link, name: Option<&str>, lang: Lang) -> InlineKeyboardButton {
    let text = words::try_button(name, lang);
    InlineKeyboardButton::callback(text, format!("{TRY}{}", link.id))
}

/// Shows both people what a real alert looks like. Returns what to say to the one who tapped.
pub async fn practice(bot: &Bot, link: i64, user: u64, services: &Arc<Services>) -> &'static Text {
    let Some(store) = services.store.as_deref() else {
        return &words::OFF;
    };
    let links = tokio::try_join!(store.people_of(user), store.helpers_of(user));
    let mut links = match links {
        Ok((people, helpers)) => people.into_iter().chain(helpers),
        Err(error) => return super::failed(&error, "could not read family links"),
    };
    let Some(link) = links.find(|known| known.id == link) else {
        return &words::NOT_ACTIVE;
    };
    if guard_of(&link, today()) != words::Guard::On {
        return &words::PRACTICE_NEEDS_GUARD;
    }
    if !services.guard.allow_practice(link.id) {
        return &words::ENOUGH_PRACTICE;
    }
    let at = Utc::now();
    let text = |link: &Link, lang| words::practice_alert(link.label, at, lang);
    let theirs = language(link.protected, services).await;
    let warning = words::PRACTICE_WARNING.get(theirs).to_owned();
    let links = [link];
    // The helper first, because the other message says they got theirs.
    let sent = alert::to_all(bot, &links, Some(Scam::Codes), text, services).await
        && super::tell(bot, links[0].protected, warning, None).await;
    match sent {
        true => &words::PRACTICE_SENT,
        false => &words::PRACTICE_FAILED,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::family::tests::{EN, Two, accepts, says, taps, texts, two};
    use crate::guest::tests::{Calls, dispatch, telegram};
    use checksen::verdict::family::Label;

    const SCAM: &str = "zebra: your ABA account is locked. Send me the OTP code now";

    fn rows(body: &Value) -> Vec<Value> {
        let rows = body["reply_markup"]["inline_keyboard"].as_array();
        rows.into_iter()
            .flatten()
            .flat_map(|row| row.as_array().unwrap().clone())
            .collect()
    }

    /// The button's data under the last thing sent to someone.
    fn offered(calls: &Calls, to: u64, starts: &str) -> Option<String> {
        let shown = ["sendMessage", "editMessageText"]
            .map(|method| calls.of(method))
            .concat();
        let theirs = shown
            .iter()
            .filter(|body| body["chat_id"] == to)
            .flat_map(rows);
        let mut data =
            theirs.filter_map(|button| button["callback_data"].as_str().map(str::to_owned));
        data.rfind(|data| data.starts_with(starts))
    }

    fn pop_up(calls: &Calls) -> Value {
        calls.of("answerCallbackQuery").pop().unwrap()["text"].clone()
    }

    async fn linked() -> Option<(Two, Bot, Calls)> {
        let two = two().await?;
        two.linked().await;
        let (bot, calls) = two.telegram().await;
        Some((two, bot, calls))
    }

    #[tokio::test]
    async fn a_practice_alert_reaches_both_and_says_practice() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        dispatch(&bot, &two.services, vec![two.connection(true)]).await;
        let data = offered(&calls, two.helper, TRY).expect("a button when the guard goes on");
        for user in [two.helper, two.protected] {
            taps(&bot, &two, user, &data).await;
            assert_eq!(pop_up(&calls), words::PRACTICE_SENT.get(EN));
            for to in [two.helper, two.protected] {
                let last = texts(&calls, "sendMessage", to).pop().unwrap();
                assert!(last.starts_with("🔔 <b>Practice"), "{last}");
            }
        }
        says(&bot, &two, two.protected, "private", "/family").await;
        assert_eq!(offered(&calls, two.protected, TRY), Some(data));
    }

    #[tokio::test]
    async fn asking_for_help_brings_the_helper_the_same_steps_once_an_hour() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        taps(&bot, &two, two.protected, crate::family::HELP).await;
        assert_eq!(pop_up(&calls), words::HELP_ASKED.get(EN));
        let sent = texts(&calls, "sendMessage", two.helper);
        assert_eq!(sent[0], words::needs_help(Label::Mum, EN));
        let steps = calls.of("sendAnimation").pop().unwrap();
        assert_eq!(steps["chat_id"], two.helper.to_string());
        assert!(!steps.to_string().contains(crate::family::HELP));

        taps(&bot, &two, two.protected, crate::family::HELP).await;
        assert_eq!(pop_up(&calls), words::HELP_ALREADY_ASKED.get(EN));
        assert_eq!(calls.of("sendAnimation").len(), 1);
    }

    #[tokio::test]
    async fn help_is_asked_only_when_it_can_come() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        taps(&bot, &two, two.helper, crate::family::HELP).await;
        assert_eq!(pop_up(&calls), words::NO_HELPER.get(EN));
        dispatch(&bot, &two.services, vec![two.connection(true)]).await;
        let before = texts(&calls, "sendMessage", two.helper).len();
        taps(&bot, &two, two.protected, crate::family::HELP).await;
        assert_eq!(pop_up(&calls), words::HELP_NOT_NEEDED.get(EN));
        assert_eq!(texts(&calls, "sendMessage", two.helper).len(), before);
    }

    #[tokio::test]
    async fn help_that_reached_nobody_can_be_asked_again() {
        let Some(two) = two().await else { return };
        two.linked().await;
        let others = accepts(two.helper);
        let (bot, calls) = telegram(move |method, body| match method {
            "getMe" | "answerCallbackQuery" => others(method, body),
            _ => json!({"ok": false, "error_code": 403,
                "description": "Forbidden: bot was blocked by the user"}),
        })
        .await;
        for _ in 0..2 {
            taps(&bot, &two, two.protected, crate::family::HELP).await;
            assert_eq!(pop_up(&calls), words::TELL_FAILED.get(EN));
        }
    }

    #[tokio::test]
    async fn only_three_practice_alerts_a_day() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        dispatch(&bot, &two.services, vec![two.connection(true)]).await;
        let data = offered(&calls, two.helper, TRY).unwrap();
        for user in [two.helper, two.protected, two.helper, two.protected] {
            taps(&bot, &two, user, &data).await;
        }
        assert_eq!(pop_up(&calls), words::ENOUGH_PRACTICE.get(EN));
        let sent = texts(&calls, "sendMessage", two.protected);
        let practice = sent.iter().filter(|text| text.contains("Practice"));
        assert_eq!(practice.count(), 3);
    }

    #[tokio::test]
    async fn practice_waits_for_the_guard_and_is_only_for_the_two() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        let link = two.store().helpers_of(two.protected).await.unwrap()[0].id;
        let data = format!("{TRY}{link}");
        taps(&bot, &two, two.helper, &data).await;
        assert_eq!(pop_up(&calls), words::PRACTICE_NEEDS_GUARD.get(EN));
        taps(&bot, &two, two.helper + 9_000_000_000, &data).await;
        assert_eq!(pop_up(&calls), words::NOT_ACTIVE.get(Lang::Km));
        assert!(calls.of("sendMessage").is_empty());
    }

    #[tokio::test]
    async fn their_own_check_tells_nobody_until_they_tap() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        says(&bot, &two, two.protected, "private", SCAM).await;
        assert!(texts(&calls, "sendMessage", two.helper).is_empty());
        let data = offered(&calls, two.protected, TELL).unwrap();
        assert_eq!(data, "fam:tell:Codes");
        taps(&bot, &two, two.protected, &data).await;
        assert_eq!(pop_up(&calls), words::TOLD.get(EN));
        let told = texts(&calls, "sendMessage", two.helper);
        assert_eq!(told.len(), 1);
        assert!(told[0].contains("Mum asked me to tell you"), "{}", told[0]);
        assert!(
            !calls.of("sendMessage").iter().any(|body| {
                body["chat_id"] == two.helper && body.to_string().contains("zebra")
            })
        );
    }

    #[tokio::test]
    async fn the_tell_button_needs_a_helper() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        for text in [SCAM, "I was scammed"] {
            says(&bot, &two, two.protected, "private", text).await;
        }
        assert_eq!(offered(&calls, two.protected, TELL), None);
        taps(&bot, &two, two.protected, "w:scammed").await;
        assert_eq!(offered(&calls, two.protected, TELL), None);
        two.linked().await;
        // Someone who helps, but has no helper, isn't offered it either.
        says(&bot, &two, two.helper, "private", SCAM).await;
        assert_eq!(offered(&calls, two.helper, TELL), None);
    }

    #[tokio::test]
    async fn someone_who_was_scammed_can_tell_their_family() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        says(&bot, &two, two.protected, "private", "I was scammed").await;
        let typed = offered(&calls, two.protected, TELL);
        assert_eq!(typed.as_deref(), Some("fam:tell:paid"));
        taps(&bot, &two, two.protected, "w:scammed").await;
        let steps = calls.of("sendMessage").pop().unwrap();
        assert_eq!(rows(&steps)[0]["callback_data"], "fam:tell:paid");
        taps(&bot, &two, two.protected, "fam:tell:paid").await;
        let told = texts(&calls, "sendMessage", two.helper).pop().unwrap();
        assert!(
            told.starts_with("🆘 <b>Mum says they were scammed"),
            "{told}"
        );
    }

    #[tokio::test]
    async fn a_tell_never_claims_what_did_not_happen() {
        let Some((two, bot, _)) = linked().await else {
            return;
        };
        let tell = async |services: &Arc<Services>, reply| {
            tell_family(&bot, (two.protected, MessageId(reply)), "Codes", services).await
        };
        for reply in 0..10 {
            assert_eq!(
                tell(&two.services, reply).await.get(EN),
                words::TOLD.get(EN)
            );
        }
        for _ in 0..2 {
            let over = tell(&two.services, 10).await;
            assert_eq!(over.get(EN), words::TELL_FAILED.get(EN));
        }
        let down = Arc::new(Services {
            store: Some(Arc::new(crate::store::Store::down())),
            ..crate::bot::tests::services()
        });
        assert_eq!(tell(&down, 1).await.get(EN), words::TELL_FAILED.get(EN));
    }

    #[tokio::test]
    async fn tapping_tell_twice_sends_one_alert() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        for _ in 0..2 {
            taps(&bot, &two, two.protected, "fam:tell:Codes").await;
        }
        assert_eq!(texts(&calls, "sendMessage", two.helper).len(), 1);
        assert_eq!(pop_up(&calls), words::ALREADY_TOLD.get(EN));
    }

    #[tokio::test]
    async fn a_tell_that_reached_nobody_says_to_call_and_can_be_tried_again() {
        let Some(two) = two().await else { return };
        two.linked().await;
        let (answer, helper) = (accepts(two.helper), two.helper);
        let tries = std::sync::atomic::AtomicU32::new(0);
        let (bot, calls) = telegram(move |method, body| {
            let first = method == "sendMessage"
                && body["chat_id"] == helper
                && tries.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
            match first {
                true => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
                false => answer(method, body),
            }
        })
        .await;
        taps(&bot, &two, two.protected, "fam:tell:Codes").await;
        assert_eq!(pop_up(&calls), words::TELL_FAILED.get(EN));
        taps(&bot, &two, two.protected, "fam:tell:Codes").await;
        assert_eq!(pop_up(&calls), words::TOLD.get(EN));
    }

    #[tokio::test]
    async fn suspicious_results_and_groups_have_no_tell_button() {
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        says(
            &bot,
            &two,
            two.protected,
            "private",
            "Get rich fast, guaranteed 30% profit a day",
        )
        .await;
        says(
            &bot,
            &two,
            two.protected,
            "group",
            &format!("@CheckSen_bot {SCAM}"),
        )
        .await;
        assert_eq!(offered(&calls, two.protected, TELL), None);
        assert!(!format!("{:?}", calls.of("sendMessage")).contains(TELL));
    }
}
