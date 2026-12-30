//! Tells helpers that someone got a High risk message: who, what kind of scam and when. Never the
//! message, its sender, or anything in it.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use futures::future::join_all;
use teloxide::prelude::*;
use teloxide::types::{InlineKeyboardButton, InlineKeyboardMarkup, ParseMode};

use checksen::analyzers::intent::Intent;
use checksen::verdict::family as words;
use checksen::verdict::{self, Lang, Scam};

use super::{PAID, SAY, TALKED, changes, language};
use crate::bot::{self, Services};
use crate::errors;
use crate::guard::FamilyAlert;
use crate::store::family::Link;

/// Claimed before the warning, which says whether a helper is told too.
pub struct Alert {
    protected: u64,
    sender: u64,
    scam: Option<Scam>,
    at: DateTime<Utc>,
    claim: FamilyAlert,
}

/// None when nobody will be told: no helper, only the sender themselves, or over the limits.
pub async fn claim(
    protected: u64,
    sender: u64,
    scam: Option<Scam>,
    services: &Services,
) -> Option<Alert> {
    if helpers(protected, sender, services).await.is_empty() {
        return None;
    }
    Some(Alert {
        protected,
        sender,
        scam,
        at: Utc::now(),
        claim: services.guard.claim_family_alert(protected, sender)?,
    })
}

/// A helper is never told about their own messages.
async fn helpers(protected: u64, sender: u64, services: &Services) -> Vec<Link> {
    let Some(store) = services.store.as_deref() else {
        return Vec::new();
    };
    let mut links = services.family.helpers(protected, store).await;
    links.retain(|link| link.helper != sender);
    links
}

/// Call only once the protected person was warned.
pub async fn send(bot: &Bot, alert: Alert, services: &Arc<Services>) {
    // Asked again, since someone may have tapped Stop while the warning waited.
    let links = helpers(alert.protected, alert.sender, services).await;
    let last_today = alert.claim.last_today;
    let text = |link: &Link, lang| words::alert(link.label, alert.scam, alert.at, last_today, lang);
    if !to_all(bot, &links, alert.scam, text, services).await {
        give_back(alert, services);
    }
}

/// Whether at least one of them got it. Each reads it in their own language.
pub async fn to_all(
    bot: &Bot,
    links: &[Link],
    scam: Option<Scam>,
    text: impl Fn(&Link, Lang) -> String,
    services: &Arc<Services>,
) -> bool {
    let told = links.iter().map(async |link| {
        let lang = language(link.helper, services).await;
        tell(bot, link, (text(link, lang), scam), lang, services).await
    });
    join_all(told).await.contains(&true)
}

pub fn give_back(alert: Alert, services: &Services) {
    services.guard.give_back_family_alert(alert.claim);
}

async fn tell(
    bot: &Bot,
    link: &Link,
    (text, scam): (String, Option<Scam>),
    lang: Lang,
    services: &Arc<Services>,
) -> bool {
    let request = bot
        .send_message(UserId(link.helper), text)
        .parse_mode(ParseMode::Html)
        .reply_markup(InlineKeyboardMarkup::new([
            [say_button(scam, lang)],
            [InlineKeyboardButton::callback(
                words::TALKED_BUTTON.get(lang),
                TALKED,
            )],
        ]));
    let still_wanted = async { !services.family.is_stopped(link) };
    let sent = bot::send_if(request, still_wanted).await;
    if let Err(error) = &sent {
        if errors::has_left(error) {
            changes::left(bot.clone(), link.helper, services.clone());
        }
        let error = errors::telegram(error);
        tracing::debug!(error, "could not tell a helper about a scam");
    }
    sent.is_ok()
}

/// A scam's name in a button, read back by `scam`.
pub fn named(scam: Option<Scam>) -> String {
    scam.map(|scam| format!("{scam:?}")).unwrap_or_default()
}

pub fn scam(name: &str) -> Option<Scam> {
    let mut all = Scam::ALL.into_iter();
    all.find(|known| named(Some(*known)) == name)
}

fn say_button(scam: Option<Scam>, lang: Lang) -> InlineKeyboardButton {
    let data = format!("{SAY}{}", named(scam));
    InlineKeyboardButton::callback(words::SAY_BUTTON.get(lang), data)
}

/// "What to say", in a new message so the alert stays.
pub async fn what_to_say(bot: &Bot, to: &Message, scam: &str, lang: Lang) -> ResponseResult<()> {
    let mut rows = vec![vec![InlineKeyboardButton::callback(
        words::PAID_BUTTON.get(lang),
        PAID,
    )]];
    if let Some(scam) = self::scam(scam) {
        rows.push(vec![InlineKeyboardButton::callback(
            words::CARD_BUTTON.get(lang),
            format!("{}{scam:?}", super::CARD),
        )]);
    }
    let page = bot::answer(bot, to, words::WHAT_TO_SAY.get(lang)).parse_mode(ParseMode::Html);
    bot::send(page.reply_markup(InlineKeyboardMarkup::new(rows))).await?;
    Ok(())
}

/// The bot's own steps for someone who was scammed, for the helper to go through with them.
pub async fn already_paid(bot: &Bot, to: &Message, lang: Lang) -> ResponseResult<()> {
    let steps = verdict::answer(Intent::AlreadyScammed, lang, verdict::Ai::Off);
    bot::send(bot::answer(bot, to, steps.unwrap_or_default())).await?;
    Ok(())
}

/// How that scam goes, below "What to say".
pub async fn card(bot: &Bot, to: &Message, scam: &str, lang: Lang) -> ResponseResult<()> {
    if let Some(scam) = self::scam(scam) {
        bot::send(bot::answer(bot, to, scam.steps(lang))).await?;
    }
    Ok(())
}

/// Leaves the alert without its buttons, so what's done looks done.
pub async fn talked(bot: &Bot, alert: &Message, lang: Lang) -> ResponseResult<()> {
    let text = words::talked(alert.text().unwrap_or_default(), lang);
    let edit = bot.edit_message_text(alert.chat.id, alert.id, text);
    bot::send(edit).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::family::tests::{EN, Two, accepts, taps, texts, two};
    use crate::guest::tests::{Calls, dispatch, read, telegram};
    use checksen::verdict::family::Label;

    const SCAM: &str = "zebra: send me the OTP code now https://zebra.example/x";
    const SCAMMER: u64 = 8;

    impl Two {
        async fn guarded(&self, bot: &Bot) {
            dispatch(bot, &self.services, vec![self.connection(true)]).await;
        }

        async fn gets(&self, bot: &Bot, from: u64, id: i32, extra: Value) {
            let mut message = json!({
                "message_id": id, "date": 1, "business_connection_id": format!("c{}", self.protected),
                "chat": {"id": from, "type": "private", "first_name": "Zebraman"},
                "from": {"id": from, "is_bot": false, "first_name": "Zebraman"},
            });
            for (field, value) in extra.as_object().unwrap() {
                message[field] = value.clone();
            }
            let update = read(&json!({"update_id": 9, "business_message": message}));
            dispatch(bot, &self.services, vec![update]).await;
        }

        /// What a helper was sent, after they heard that the guard is on.
        fn alerts(&self, calls: &Calls, helper: u64) -> Vec<Value> {
            let on = words::guard_is_on(Label::Mum, EN);
            let mut sent = calls.of("sendMessage");
            sent.retain(|body| body["chat_id"] == helper && body["text"] != on);
            sent
        }
    }

    async fn ready() -> Option<(Two, Bot, Calls)> {
        let two = two().await?;
        two.linked().await;
        let (bot, calls) = two.telegram().await;
        two.guarded(&bot).await;
        Some((two, bot, calls))
    }

    #[tokio::test]
    async fn high_risk_warns_them_first_and_then_every_helper() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        let another = two.helper + 9_000_000_000;
        two.link(another, two.protected).await;
        two.gets(&bot, SCAMMER, 1, json!({"text": SCAM})).await;
        let sent = calls.of("sendMessage");
        let at = |chat: u64, says: &str| {
            let found = sent.iter().position(|body| {
                body["chat_id"] == chat && body["text"].as_str().unwrap().contains(says)
            });
            found.unwrap_or_else(|| panic!("{says} to {chat}"))
        };
        let warned = at(two.protected, "High risk");
        assert!(warned < at(two.helper, "may be talking to a scammer"));
        assert!(warned < at(another, "សូមតេ"), "in their own language");
        let warning = sent[warned]["text"].as_str().unwrap();
        assert!(warning.contains(words::HELPER_TOLD.get(EN)), "{warning}");
    }

    #[tokio::test]
    async fn an_alert_never_carries_the_message_or_the_sender() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        let file = json!({"document": {"file_id": "f", "file_unique_id": "u", "file_size": 8,
            "file_name": "zebra.pdf.exe"}, "caption": SCAM});
        two.gets(&bot, SCAMMER, 1, json!({"text": SCAM})).await;
        two.gets(&bot, 9, 2, file).await;
        let alerts = two.alerts(&calls, two.helper);
        assert_eq!(alerts.len(), 2);
        for body in &alerts {
            let body = body.to_string().to_lowercase();
            for private in ["zebra", "otp code now", "https", ".exe", "bopha"] {
                assert!(!body.contains(private), "{private}: {body}");
            }
        }
        // Nothing else about it reaches the helper's chat either.
        for method in calls.methods() {
            for body in calls.of(&method) {
                let theirs = body["chat_id"] == two.helper;
                assert!(!theirs || !body.to_string().contains("ebra"), "{method}");
            }
        }
    }

    #[tokio::test]
    async fn anything_less_than_high_risk_stays_with_them() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        let app = json!({"document": {"file_id": "f", "file_unique_id": "u", "file_size": 8,
            "file_name": "Wedding.apk"}});
        two.gets(&bot, SCAMMER, 1, app).await;
        let warned = texts(&calls, "sendMessage", two.protected);
        let warning = warned.last().unwrap();
        assert!(warning.contains("🟠 Suspicious"), "{warning}");
        assert!(!warning.contains(words::HELPER_TOLD.get(EN)), "{warning}");
        assert!(two.alerts(&calls, two.helper).is_empty());
    }

    #[tokio::test]
    async fn one_scammer_is_told_about_once_in_six_hours() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        for id in 1..=3 {
            let text = format!("{SCAM} {id}");
            two.gets(&bot, SCAMMER, id, json!({"text": text})).await;
        }
        assert_eq!(two.alerts(&calls, two.helper).len(), 1);
        let warned = texts(&calls, "sendMessage", two.protected);
        let says = |text: &&String| text.contains(words::HELPER_TOLD.get(EN));
        assert_eq!(warned.iter().filter(says).count(), 1);
        assert_eq!(warned.len(), 4, "on, and every warning");
    }

    #[tokio::test]
    async fn the_fifth_alert_of_a_day_is_the_last_and_says_so() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        for n in 0..7 {
            two.gets(&bot, 20 + n, 1 + n as i32, json!({"text": SCAM}))
                .await;
        }
        let alerts = two.alerts(&calls, two.helper);
        assert_eq!(alerts.len(), 5);
        for (n, body) in alerts.iter().enumerate() {
            let last = body["text"].as_str().unwrap().contains("last alert today");
            assert_eq!(last, n == 4, "{n}");
        }
    }

    #[tokio::test]
    async fn a_helper_who_sent_it_is_not_told_but_the_others_are() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        two.gets(&bot, two.helper, 1, json!({"text": SCAM})).await;
        assert!(two.alerts(&calls, two.helper).is_empty());
        let warned = texts(&calls, "sendMessage", two.protected);
        assert!(!warned.last().unwrap().contains(words::HELPER_TOLD.get(EN)));
        let another = two.helper + 9_000_000_000;
        two.link(another, two.protected).await;
        two.gets(&bot, two.helper, 2, json!({"text": format!("{SCAM} 2")}))
            .await;
        assert!(two.alerts(&calls, two.helper).is_empty());
        assert_eq!(texts(&calls, "sendMessage", another).len(), 1);
    }

    #[tokio::test]
    async fn nobody_is_told_until_they_were_warned_themselves() {
        let Some(two) = two().await else { return };
        two.linked().await;
        let answer = accepts(two.helper);
        let protected = two.protected;
        let refusals = std::sync::atomic::AtomicU32::new(0);
        let (bot, calls) = telegram(move |method, body| {
            let warns = method == "sendMessage"
                && body["chat_id"] == protected
                && body["text"].as_str().unwrap().contains("High risk");
            let first = warns && refusals.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
            match first {
                true => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
                false => answer(method, body),
            }
        })
        .await;
        two.guarded(&bot).await;
        two.gets(&bot, SCAMMER, 1, json!({"text": SCAM})).await;
        assert!(two.alerts(&calls, two.helper).is_empty());
        two.gets(&bot, SCAMMER, 2, json!({"text": SCAM})).await;
        assert_eq!(two.alerts(&calls, two.helper).len(), 1);
    }

    #[tokio::test]
    async fn an_alert_waits_when_telegram_asks_the_bot_to_slow_down() {
        let Some(two) = two().await else { return };
        two.linked().await;
        let (answer, helper) = (accepts(two.helper), two.helper);
        let asked = std::sync::atomic::AtomicU32::new(0);
        let (bot, calls) = telegram(move |method, body| {
            let alerts = method == "sendMessage"
                && body["chat_id"] == helper
                && body["text"].as_str().unwrap().contains("scammer");
            let first = alerts && asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
            match first {
                true => json!({"ok": false, "error_code": 429, "parameters": {"retry_after": 1},
                               "description": "Too Many Requests: retry after 1"}),
                false => answer(method, body),
            }
        })
        .await;
        two.guarded(&bot).await;
        two.gets(&bot, SCAMMER, 1, json!({"text": SCAM})).await;
        assert_eq!(
            two.alerts(&calls, two.helper).len(),
            2,
            "refused, then sent"
        );
    }

    #[tokio::test]
    async fn links_read_lately_still_work_when_the_database_is_down() {
        let Some((two, _, _)) = ready().await else {
            return;
        };
        let family = &two.services.family;
        let down = crate::store::Store::down();
        assert!(family.helpers(two.protected, &down).await.is_empty());
        assert_eq!(family.helpers(two.protected, two.store()).await.len(), 1);
        let links = family.helpers(two.protected, &down).await;
        assert_eq!(links.len(), 1);
        family.stopped(links[0].id, two.helper);
        assert!(family.helpers(two.protected, &down).await.is_empty());
        assert!(family.helpers(two.protected, two.store()).await.is_empty());
    }

    #[tokio::test]
    async fn a_stranger_cannot_stop_someone_elses_alerts() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        let link = two.store().helpers_of(two.protected).await.unwrap()[0].id;
        let stop = format!("{}{link}", crate::family::STOP);
        taps(&bot, &two, two.helper + 9_000_000_000, &stop).await;
        two.gets(&bot, SCAMMER, 1, json!({"text": SCAM})).await;
        assert_eq!(two.alerts(&calls, two.helper).len(), 1);
        taps(&bot, &two, two.protected, &stop).await;
        let before = two.alerts(&calls, two.helper).len();
        two.gets(&bot, 9, 2, json!({"text": SCAM})).await;
        assert_eq!(two.alerts(&calls, two.helper).len(), before);
    }

    #[tokio::test]
    async fn what_to_say_starts_with_the_bank_and_leads_to_the_steps() {
        let Some((two, bot, calls)) = ready().await else {
            return;
        };
        two.gets(&bot, SCAMMER, 1, json!({"text": SCAM})).await;
        let alert = two.alerts(&calls, two.helper).remove(0);
        let rows = alert["reply_markup"]["inline_keyboard"].clone();
        let data =
            |rows: &Value, row: usize| rows[row][0]["callback_data"].as_str().unwrap().to_owned();
        assert_eq!(data(&rows, 0), "fam:say:Codes");
        taps(&bot, &two, two.helper, &data(&rows, 0)).await;
        let say = two.alerts(&calls, two.helper).remove(1);
        let text = say["text"].as_str().unwrap();
        assert!(
            text.find("bank").unwrap() < text.find("2️⃣").unwrap(),
            "{text}"
        );
        let more = say["reply_markup"]["inline_keyboard"].clone();
        taps(&bot, &two, two.helper, &data(&more, 1)).await;
        assert_eq!(
            two.alerts(&calls, two.helper)[2]["text"],
            Scam::Codes.steps(EN)
        );
        taps(&bot, &two, two.helper, &data(&more, 0)).await;
        let steps = verdict::answer(Intent::AlreadyScammed, EN, verdict::Ai::Off);
        assert_eq!(two.alerts(&calls, two.helper)[3]["text"], steps.unwrap());

        taps(&bot, &two, two.helper, &data(&rows, 1)).await;
        let done = calls.of("editMessageText").remove(0);
        assert!(
            done["text"]
                .as_str()
                .unwrap()
                .ends_with(words::TALKED.get(EN))
        );
        assert!(done.get("reply_markup").is_none());
    }
}
