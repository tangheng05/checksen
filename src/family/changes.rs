//! What families hear when something about their guard changes: it went off, was never turned
//! on, or someone blocked the bot.

use std::sync::Arc;
use std::time::Duration;

use teloxide::prelude::*;
use teloxide::types::InlineKeyboardMarkup;
use tokio::time::MissedTickBehavior;

use checksen::verdict::family as words;

use super::{STOP, callback, ended_all, language, name, one, try_tell};
use crate::bot::Services;
use crate::store::family::{Link, News};
use crate::store::{self, Store};
use crate::{errors, private};

const EVERY: Duration = Duration::from_secs(60);

pub async fn keep_telling(bot: Bot, services: Arc<Services>) {
    let mut every = tokio::time::interval(EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        if let Some(store) = services.store.as_deref() {
            tell_due(&bot, store, &services).await;
        }
    }
}

async fn tell_due(bot: &Bot, store: &Store, services: &Arc<Services>) {
    for news in News::ALL {
        let mut after = 0;
        loop {
            let link = match store.next_news(news, after).await {
                Ok(Some((id, link))) => {
                    after = id;
                    link
                }
                Ok(None) => break,
                Err(error) => {
                    tracing::warn!(error = errors::any(&error), "could not look up family news");
                    return;
                }
            };
            let Some(link) = link.filter(|link| !services.family.is_stopped(link)) else {
                continue;
            };
            let unnoted = &services.family.unnoted;
            let sent = unnoted.contains_key(&(news, link.id));
            if !sent && !tell_news(bot, news, &link, services).await {
                continue;
            }
            unnoted.insert((news, link.id), ());
            if let Err(error) = store.told_news(news, link.id).await {
                tracing::warn!(error = errors::any(&error), "could not note family news");
                return;
            }
            unnoted.invalidate(&(news, link.id));
        }
    }
}

/// Returns false when it should be tried again in a minute.
async fn tell_news(bot: &Bot, news: News, link: &Link, services: &Arc<Services>) -> bool {
    let to = match news {
        News::GuardOff => link.helper,
        News::NotOnYet | News::Reminder => link.protected,
    };
    let lang = language(to, services).await;
    let (text, keyboard) = match news {
        News::GuardOff => (words::guard_is_off(link.label, lang), None),
        News::NotOnYet => (words::not_on_yet(&name(bot, link.helper).await, lang), None),
        News::Reminder => {
            let text = words::reminder(&name(bot, link.helper).await, lang);
            (text, Some(stop(link, lang)))
        }
    };
    match try_tell(bot, to, text, keyboard).await {
        Err(error) if errors::has_left(&error) => {
            left(bot.clone(), to, services.clone());
            true
        }
        // Telegram's own no would be the same every minute.
        Err(error) => errors::is_the_chats(&error),
        Ok(()) => {
            if news == News::NotOnYet {
                let steps = private::send_steps(
                    bot,
                    UserId(to).into(),
                    None,
                    (lang, true),
                    &services.owners,
                );
                if let Err(error) = steps.await {
                    let error = errors::telegram(&error);
                    tracing::debug!(error, "could not send the guard steps");
                }
            }
            true
        }
    }
}

fn stop(link: &Link, lang: checksen::verdict::Lang) -> InlineKeyboardMarkup {
    let data = format!("{STOP}{}", link.id);
    one(callback(&words::STOP_BUTTON, &data, lang))
}

/// Someone blocked the bot or deleted their account, so nothing can reach them any more. Ends
/// their links and tells the others, however long saving takes.
pub fn left(bot: Bot, user: u64, services: Arc<Services>) {
    if services.store.is_none() {
        return;
    }
    let running = services.running.clone();
    store::keep_saving(&running, "a family link that ended", move || {
        let (bot, services) = (bot.clone(), services.clone());
        async move {
            let Some(store) = services.store.as_deref() else {
                return Ok(());
            };
            let links = store.stop_all_with(user).await?;
            ended_all(&bot, &links, user, &services).await;
            Ok(())
        }
    });
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::sync::Mutex;

    use super::*;
    use crate::family::HELP;
    use crate::family::tests::{EN, HELPER, SECRET, Two, accepts, taps, texts, two};
    use crate::guest::tests::{Calls, dispatch, read, telegram};
    use checksen::verdict::family::Label;

    /// What is due is looked up for everyone at once, so one test at a time.
    static DUE: Mutex<()> = Mutex::const_new(());

    async fn linked() -> Option<(Two, Bot, Calls)> {
        let two = two().await?;
        two.linked().await;
        let (bot, calls) = two.telegram().await;
        Some((two, bot, calls))
    }

    async fn guard(two: &Two, bot: &Bot, on: bool) {
        dispatch(bot, &two.services, vec![two.connection(on)]).await;
    }

    async fn blocks(two: &Two, bot: &Bot, user: u64) {
        let who = json!({"id": user, "is_bot": false, "first_name": "Someone"});
        let me = &crate::bot::tests::me().user;
        let update = read(&json!({"update_id": 5, "my_chat_member": {
            "chat": {"id": user, "type": "private", "first_name": "Someone"},
            "from": who, "date": 1,
            "old_chat_member": {"status": "member", "user": me},
            "new_chat_member": {"status": "kicked", "user": me, "until_date": 0},
        }}));
        dispatch(bot, &two.services, vec![update]).await;
    }

    #[tokio::test]
    async fn guard_off_is_told_after_ten_minutes_even_after_a_restart() {
        let _turn = DUE.lock().await;
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        guard(&two, &bot, true).await;
        guard(&two, &bot, false).await;
        let off = words::guard_is_off(Label::Mum, EN);
        let told = || {
            let sent = texts(&calls, "sendMessage", two.helper);
            sent.iter().filter(|text| **text == off).count()
        };
        two.store().age_family(two.protected, "9 minutes").await;
        tell_due(&bot, two.store(), &two.services).await;
        assert_eq!(told(), 0, "it may still come back on");
        two.store().age_family(two.protected, "2 minutes").await;
        // After a restart only the database remembers.
        let url = std::env::var("TEST_DATABASE_URL").unwrap();
        let again = Store::connect(&url, SECRET).await.unwrap();
        for _ in 0..2 {
            tell_due(&bot, &again, &two.services).await;
        }
        assert_eq!(told(), 1);

        guard(&two, &bot, true).await;
        let on = words::guard_is_on(Label::Mum, EN);
        assert_eq!(texts(&calls, "sendMessage", two.helper).pop(), Some(on));
    }

    #[tokio::test]
    async fn guard_off_is_told_long_after_it_went_on() {
        let _turn = DUE.lock().await;
        let Some((mut two, bot, calls)) = linked().await else {
            return;
        };
        guard(&two, &bot, true).await;
        // An hour later or after a restart, nothing about the connection is remembered.
        let store = two.services.store.clone();
        let services = crate::bot::tests::services();
        services.guard.language(two.helper, Some(EN));
        two.services = Arc::new(Services { store, ..services });
        guard(&two, &bot, false).await;
        two.store().age_family(two.protected, "11 minutes").await;
        tell_due(&bot, two.store(), &two.services).await;
        let told = texts(&calls, "sendMessage", two.helper).pop();
        assert_eq!(told, Some(words::guard_is_off(Label::Mum, EN)));
    }

    #[tokio::test]
    async fn news_that_could_not_be_sent_is_tried_again() {
        let _turn = DUE.lock().await;
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        guard(&two, &bot, true).await;
        guard(&two, &bot, false).await;
        two.store().age_family(two.protected, "11 minutes").await;
        let nowhere = Bot::new("0:test").set_api_url("http://127.0.0.1:9".parse().unwrap());
        tell_due(&nowhere, two.store(), &two.services).await;
        tell_due(&bot, two.store(), &two.services).await;
        let told = texts(&calls, "sendMessage", two.helper).pop();
        assert_eq!(told, Some(words::guard_is_off(Label::Mum, EN)));
    }

    #[tokio::test]
    async fn news_is_not_sent_again_or_after_a_stop() {
        let _turn = DUE.lock().await;
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        guard(&two, &bot, true).await;
        guard(&two, &bot, false).await;
        two.store().age_family(two.protected, "11 minutes").await;
        let link = two.store().people_of(two.helper).await.unwrap().remove(0);
        let before = texts(&calls, "sendMessage", two.helper).len();
        two.services.family.stopped(link.id, two.helper);
        tell_due(&bot, two.store(), &two.services).await;
        two.services
            .family
            .stopped
            .invalidate(&(link.id, two.helper));
        let sent = (News::GuardOff, link.id);
        two.services.family.unnoted.insert(sent, ());
        tell_due(&bot, two.store(), &two.services).await;
        assert_eq!(texts(&calls, "sendMessage", two.helper).len(), before);
        assert!(!two.services.family.unnoted.contains_key(&sent));
    }

    #[tokio::test]
    async fn a_guard_back_on_within_ten_minutes_tells_nobody() {
        let _turn = DUE.lock().await;
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        for on in [true, false, true] {
            guard(&two, &bot, on).await;
        }
        two.store().age_family(two.protected, "1 hour").await;
        tell_due(&bot, two.store(), &two.services).await;
        assert_eq!(texts(&calls, "sendMessage", two.helper).len(), 1);
    }

    #[tokio::test]
    async fn a_guard_never_turned_on_gets_one_reminder_after_a_day() {
        let _turn = DUE.lock().await;
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        tell_due(&bot, two.store(), &two.services).await;
        assert!(texts(&calls, "sendMessage", two.protected).is_empty());
        for _ in 0..2 {
            two.store().age_family(two.protected, "25 hours").await;
            tell_due(&bot, two.store(), &two.services).await;
        }
        let sent = texts(&calls, "sendMessage", two.protected);
        assert_eq!(sent[0], words::not_on_yet(HELPER, EN));
        let steps = calls.of("sendAnimation");
        assert_eq!((sent.len(), steps.len()), (2, 1), "the steps come along");
        assert!(steps[0].to_string().contains(HELP));
    }

    #[tokio::test]
    async fn every_month_they_are_reminded_who_is_told_and_can_stop() {
        let _turn = DUE.lock().await;
        let Some((two, bot, calls)) = linked().await else {
            return;
        };
        guard(&two, &bot, true).await;
        two.store().age_family(two.protected, "31 days").await;
        for _ in 0..2 {
            tell_due(&bot, two.store(), &two.services).await;
        }
        let mut sent = calls.of("sendMessage");
        sent.retain(|body| body["text"] == words::reminder(HELPER, EN));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["chat_id"], two.protected);
        let stop = &sent[0]["reply_markup"]["inline_keyboard"][0][0]["callback_data"];
        taps(&bot, &two, two.protected, stop.as_str().unwrap()).await;
        assert!(
            two.store()
                .helpers_of(two.protected)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_failed_notice_does_not_stop_the_others() {
        let _turn = DUE.lock().await;
        let Some(two) = two().await else { return };
        two.linked().await;
        let another = two.helper + 9_000_000_000;
        two.link(another, two.protected).await;
        let (answer, helper) = (accepts(two.helper), two.helper);
        let (bot, calls) = telegram(move |method, body| {
            match method == "sendMessage" && body["chat_id"] == helper {
                true => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
                false => answer(method, body),
            }
        })
        .await;
        guard(&two, &bot, true).await;
        guard(&two, &bot, false).await;
        two.store().age_family(two.protected, "11 minutes").await;
        tell_due(&bot, two.store(), &two.services).await;
        let off = words::guard_is_off(Label::Other, checksen::verdict::Lang::Km);
        assert!(texts(&calls, "sendMessage", another).contains(&off));
    }

    #[tokio::test]
    async fn blocking_the_bot_ends_it_and_tells_the_other() {
        for helper_blocks in [true, false] {
            let Some((two, bot, calls)) = linked().await else {
                return;
            };
            let (gone, stays) = match helper_blocks {
                true => (two.helper, two.protected),
                false => (two.protected, two.helper),
            };
            blocks(&two, &bot, gone).await;
            assert!(
                two.store()
                    .helpers_of(two.protected)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let expected = match helper_blocks {
                true => words::ended_for_protected(HELPER, EN),
                false => words::ended_for_helper(Label::Mum, EN),
            };
            assert_eq!(texts(&calls, "sendMessage", stays), [expected]);
            assert!(texts(&calls, "sendMessage", gone).is_empty());
        }
    }

    #[tokio::test]
    async fn an_alert_that_finds_the_bot_blocked_ends_the_link() {
        let Some(two) = two().await else { return };
        two.linked().await;
        let (answer, helper) = (accepts(two.helper), two.helper);
        let (bot, calls) = telegram(move |method, body| {
            match method == "sendMessage" && body["chat_id"] == helper {
                true => json!({"ok": false, "error_code": 403,
                               "description": "Forbidden: bot was blocked by the user"}),
                false => answer(method, body),
            }
        })
        .await;
        taps(&bot, &two, two.protected, "fam:tell:Codes").await;
        assert!(
            two.store()
                .helpers_of(two.protected)
                .await
                .unwrap()
                .is_empty()
        );
        let told = texts(&calls, "sendMessage", two.protected);
        assert_eq!(told, [words::ended_for_protected(HELPER, EN)]);
    }

    #[tokio::test]
    async fn a_stop_that_cannot_be_saved_still_pauses_alerts() {
        let (bot, calls) = telegram(accepts(1)).await;
        let services = Arc::new(Services {
            store: Some(Arc::new(Store::down())),
            ..crate::bot::tests::services()
        });
        let two = Two {
            services,
            helper: 1,
            protected: 2,
        };
        taps(&bot, &two, 2, &format!("{STOP}5")).await;
        let link = Link {
            id: 5,
            label: Label::Mum,
            helper: 1,
            protected: 2,
            guard_on: true,
            last_worked: None,
        };
        assert!(two.services.family.is_stopped(&link));
        let answer = calls.of("answerCallbackQuery").pop().unwrap();
        assert_eq!(
            answer["text"],
            words::FAILED.get(checksen::verdict::Lang::Km)
        );
        assert!(
            calls.of("editMessageText").is_empty(),
            "it isn't shown as stopped"
        );
    }
}
