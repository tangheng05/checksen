use std::sync::Arc;

use teloxide::prelude::*;
use teloxide::types::{CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, User};

use checksen::analyzers::indicators::{Indicator, IndicatorKind};
use checksen::analyzers::{Check, Signal, Subject};
use checksen::verdict::{self, Lang};

use crate::bot::{self, Services};
use crate::family;
use crate::guard::{Guard, Reply};
use crate::press;
use crate::store::{REPORT_THRESHOLD, ReportOutcome, Reports, Review, Store};
use crate::suggest;

/// A KHQR reply asks whether the payee is who they meant to pay; any phone number, username
/// or unknown site in the message (a QR's caption too) can be reported. Every verdict asks 👍/👎.
pub fn keyboard(
    store: Option<&Store>,
    guard: &Guard,
    reply: &Reply,
    lang: Lang,
) -> Option<InlineKeyboardMarkup> {
    let store = store?;
    let mut rows = Vec::new();
    if let Some(account) = &reply.account
        && let (Some(yes), Some(no)) = (
            store.callback_data(true, account),
            store.callback_data(false, account),
        )
    {
        rows.push(vec![
            InlineKeyboardButton::callback(verdict::INTENDED_BUTTON.get(lang), yes),
            InlineKeyboardButton::callback(verdict::NOT_INTENDED_BUTTON.get(lang), no),
        ]);
    }
    if !reply.reportable.is_empty() {
        let report = store.report_callback(guard.report_button(&reply.reportable));
        rows.push(vec![InlineKeyboardButton::callback(
            verdict::REPORT_BUTTON.get(lang),
            report,
        )]);
    }
    if let Some(summary) = &reply.summary {
        let id = guard.feedback_button(summary);
        rows.push(vec![
            InlineKeyboardButton::callback(
                verdict::HELPFUL_BUTTON.get(lang),
                store.feedback_callback(true, id),
            ),
            InlineKeyboardButton::callback(
                verdict::NOT_HELPFUL_BUTTON.get(lang),
                store.feedback_callback(false, id),
            ),
        ]);
    }
    (!rows.is_empty()).then(|| InlineKeyboardMarkup::new(rows))
}

pub async fn forget_reply(
    bot: &Bot,
    services: &Services,
    user: Option<&User>,
    lang: Lang,
) -> String {
    let (Some(store), Some(user)) = (services.store.as_deref(), user) else {
        return verdict::FORGET.get(lang).to_owned();
    };
    match store.forget(user.id.0).await {
        Ok(forgotten) => {
            family::ended_all(bot, &forgotten.links, user.id.0, services).await;
            // What can't be removed now is tried again every hour.
            if let Err(error) = suggest::remove_due(bot, store).await {
                tracing::warn!(%error, "could not look up someone's suggestions");
            }
            verdict::forgotten(forgotten.reports, lang)
        }
        Err(error) => {
            tracing::warn!(%error, "forget failed");
            verdict::FORGET_FAILED.get(lang).to_owned()
        }
    }
}

pub async fn handle_callback(
    bot: Bot,
    query: CallbackQuery,
    services: Arc<Services>,
) -> ResponseResult<()> {
    let answer = bot.answer_callback_query(query.id.clone());
    let (Some(store), Some(message), Some(data)) = (
        services.store.as_deref(),
        query.regular_message(),
        query.data.as_deref(),
    ) else {
        press::answer(answer).await;
        return Ok(());
    };
    let reported = store.verify_report_callback(data);
    let khqr = store.verify_callback(data);
    if reported.is_none() && khqr.is_none() {
        press::answer(answer).await;
        return Ok(());
    }
    // In a group the buttons stay, so one tap can't take them from everyone.
    let private = message.chat.is_private();
    if private {
        press::answer(answer.clone()).await;
        bot::remove_row(&bot, message, data).await;
    }

    let lang = message.text().and_then(Lang::of).unwrap_or(Lang::Km);
    let reporter = query.from.id.0;
    let (indicators, thanks) = match (reported, khqr) {
        (Some(id), _) => match services.guard.reported_by_button(id) {
            Some(indicators) => (indicators.to_vec(), &verdict::SCAM_REPORTED),
            None => (Vec::new(), &verdict::REPORT_EXPIRED),
        },
        (None, Some((false, account))) => {
            (vec![Indicator::khqr_account(&account)], &verdict::REPORTED)
        }
        _ => (Vec::new(), &verdict::INTENDED),
    };
    let mut recorded = false;
    let reply = if indicators.is_empty() {
        thanks
    } else {
        match store.report_all(&indicators, reporter).await {
            Ok(ReportOutcome::Recorded) => {
                recorded = true;
                thanks
            }
            Ok(ReportOutcome::AlreadyReported) => thanks,
            Ok(ReportOutcome::DailyLimit) => &verdict::REPORT_LIMIT,
            Err(error) => {
                tracing::warn!(%error, "report failed");
                &verdict::REPORT_FAILED
            }
        }
    };
    let sent = match private {
        true => bot::send(bot.send_message(message.chat.id, reply.get(lang)))
            .await
            .map(drop),
        false => {
            press::answer(answer.text(reply.get(lang)).show_alert(true)).await;
            Ok(())
        }
    };
    if recorded {
        notify_if_due(&bot, store, &services, &indicators).await;
    }
    sent
}

/// Tells reviewers when a contact has just reached enough reports to warn people.
async fn notify_if_due(bot: &Bot, store: &Store, services: &Services, indicators: &[Indicator]) {
    if services.admins.is_empty() {
        return;
    }
    match store.reporters_of(indicators).await {
        Ok(reports)
            if reports.iter().any(|reports| {
                reports.reporters == REPORT_THRESHOLD && reports.review == Review::Unreviewed
            }) =>
        {
            services.admins.notify(bot, &services.guard).await;
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "report lookup failed"),
    }
}

pub async fn with_reports(mut checks: Vec<Check>, store: Option<&Store>) -> Vec<Check> {
    let (mut payments, accounts): (Vec<&mut Check>, Vec<Indicator>) = checks
        .iter_mut()
        .filter_map(|check| {
            let Subject::Khqr(payee) = &check.subject else {
                return None;
            };
            let account = Indicator::khqr_account(&payee.bakong_account_id);
            Some((check, account))
        })
        .unzip();
    let Some(store) = store.filter(|_| !accounts.is_empty()) else {
        return checks;
    };
    let reports = look_up(store, &accounts).await;
    for ((check, account), reports) in payments.iter_mut().zip(&accounts).zip(reports) {
        check.signals.extend(signal(account.kind, reports));
    }
    checks
}

/// Nothing when the database is slow or down, so the rest of the check still gets an answer.
async fn look_up(store: &Store, indicators: &[Indicator]) -> Vec<Reports> {
    store
        .reporters_of(indicators)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "report lookup failed");
            store.lookup_failed();
            Vec::new()
        })
}

/// A reviewer's decision wins; until there is one, enough reporters make it suspicious.
fn signal(kind: IndicatorKind, reports: Reports) -> Option<Signal> {
    match reports.review {
        Review::Confirmed => Some(Signal::ConfirmedScam(kind)),
        Review::Cleared => None,
        Review::Unreviewed if reports.reporters >= REPORT_THRESHOLD => {
            let reporters = u32::try_from(reports.reporters).unwrap_or(u32::MAX);
            Some(match kind {
                IndicatorKind::KhqrAccount => Signal::Reported(reporters),
                _ => Signal::ReportedScam(kind, reporters),
            })
        }
        Review::Unreviewed => None,
    }
}

/// The site a link check ended up on, as a reportable indicator.
pub fn link_domain(check: &Check) -> Option<Indicator> {
    let Subject::Link(link) = &check.subject else {
        return None;
    };
    Indicator::domain(link.redirected_to.as_deref().unwrap_or(&link.host))
}

/// Flags reported contacts: sites on their link check, phone numbers and usernames on the
/// text check.
pub async fn flag_reported(
    store: Option<&Store>,
    indicators: &[Indicator],
    text_check: &mut Check,
    link_checks: &mut [Check],
) {
    let Some(store) = store.filter(|_| !indicators.is_empty()) else {
        return;
    };
    let reports = look_up(store, indicators).await;
    for (indicator, reports) in indicators.iter().zip(reports) {
        let Some(signal) = signal(indicator.kind, reports) else {
            continue;
        };
        let check = match indicator.kind {
            IndicatorKind::Domain => link_checks
                .iter_mut()
                .find(|check| link_domain(check).as_ref() == Some(indicator)),
            _ => Some(&mut *text_check),
        };
        if let Some(check) = check
            && !check.signals.iter().any(|found| same_kind(*found, signal))
        {
            check.signals.push(signal);
        }
    }
}

/// One reason per kind of contact is enough, so two reported numbers aren't listed twice.
fn same_kind(found: Signal, signal: Signal) -> bool {
    match (found, signal) {
        (Signal::ReportedScam(found, _), Signal::ReportedScam(kind, _)) => found == kind,
        (Signal::ConfirmedScam(found), Signal::ConfirmedScam(kind)) => found == kind,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use checksen::analyzers::text;

    use super::*;

    const KHQR: &str = "00020101021229180014jonhsmith@nbcq52045999530311654035005802KH5910Jonh Smith6010PHNOM PENH99170013173949577872263046894";

    #[test]
    fn a_review_decides_over_the_report_count() {
        let reports = |reporters, review| Reports { reporters, review };
        let phone = IndicatorKind::Phone;
        assert_eq!(
            signal(phone, reports(0, Review::Confirmed)),
            Some(Signal::ConfirmedScam(phone))
        );
        assert_eq!(signal(phone, reports(50, Review::Cleared)), None);
        assert_eq!(
            signal(phone, reports(REPORT_THRESHOLD - 1, Review::Unreviewed)),
            None
        );
        assert_eq!(
            signal(phone, reports(REPORT_THRESHOLD, Review::Unreviewed)),
            Some(Signal::ReportedScam(phone, 3))
        );
        assert_eq!(
            signal(
                IndicatorKind::KhqrAccount,
                reports(REPORT_THRESHOLD, Review::Unreviewed)
            ),
            Some(Signal::Reported(3))
        );
    }

    #[tokio::test]
    async fn one_tap_in_a_group_leaves_the_buttons_for_the_others() {
        use crate::guest::tests::telegram;
        use crate::press::tests::{accepts, press};
        for (chat, methods) in [
            (-5, &["answerCallbackQuery"][..]),
            (
                7,
                &[
                    "answerCallbackQuery",
                    "editMessageReplyMarkup",
                    "sendMessage",
                ],
            ),
        ] {
            let services = Services {
                store: Some(Arc::new(Store::down())),
                ..bot::tests::services()
            };
            let store = services.store.as_deref().unwrap();
            let data = store.callback_data(true, "sok@abaa").unwrap();
            let teloxide::types::UpdateKind::CallbackQuery(query) =
                press(1, chat, 7, &data, &[&data]).kind
            else {
                unreachable!()
            };
            let (bot, calls) = telegram(accepts).await;
            handle_callback(bot, query, Arc::new(services))
                .await
                .unwrap();
            assert_eq!(calls.methods(), methods);
            let said = calls.of("answerCallbackQuery").remove(0);
            assert_eq!(said["text"].is_string(), chat < 0, "{said}");
        }
        for text in [
            &verdict::REPORTED,
            &verdict::INTENDED,
            &verdict::SCAM_REPORTED,
            &verdict::REPORT_EXPIRED,
            &verdict::REPORT_LIMIT,
            &verdict::REPORT_FAILED,
        ] {
            for lang in [Lang::Km, Lang::En] {
                let long = text.get(lang).encode_utf16().count();
                assert!(long <= 200, "{long} {}", text.get(lang));
            }
        }
    }

    #[tokio::test]
    async fn a_database_that_is_down_does_not_hold_up_a_check() {
        let store = Store::down();
        let codes = [(); 3].map(|()| checksen::analyzers::khqr::check(KHQR));
        let started = std::time::Instant::now();
        let checks = with_reports(codes.into(), Some(&store)).await;
        assert_eq!(checks.len(), 3);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_qr_and_the_contacts_in_its_caption_can_both_be_reported() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        let reply = Reply {
            account: Some("sok@abaa".to_owned()),
            reportable: checksen::analyzers::indicators::in_text("call 012 345 678"),
            html: true,
            ..Reply::default()
        };
        let keyboard = keyboard(Some(&store), &Guard::new(), &reply, Lang::En).unwrap();
        assert_eq!(keyboard.inline_keyboard.len(), 2);
    }

    #[tokio::test]
    async fn contacts_reported_by_enough_people_are_flagged() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        // Some clocks round nanoseconds to microseconds, so take the number from those.
        let micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let user = micros * 1000;
        let message = format!("Call 0{} now", 12_000_000 + micros % 1_000_000);
        let found = checksen::analyzers::indicators::in_text(&message);
        for reporter in 0..REPORT_THRESHOLD as u64 {
            store.report_all(&found, user + reporter).await.unwrap();
        }
        let mut text_check = text::check(&message);
        flag_reported(Some(&store), &found, &mut text_check, &mut []).await;
        assert!(matches!(
            text_check.signals[..],
            [Signal::ReportedScam(IndicatorKind::Phone, 3)]
        ));
    }
}
