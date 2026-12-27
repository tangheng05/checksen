//! What every button press goes through before its own handler.

use std::sync::Arc;

use teloxide::prelude::*;
use teloxide::types::{CallbackQuery, InlineKeyboardButtonKind};

use crate::bot::Services;
use crate::{admin, errors, stats};

/// Not even answered, so a flood of presses is over quickly.
pub fn is_over_limit(query: CallbackQuery, services: Arc<Services>) -> bool {
    let user = query.from.id.0;
    let reviews = services.admins.contains(Some(&query.from))
        && (admin::is_review(query.clone()) || stats::is_post(query));
    !reviews && !services.guard.admit_press(user)
}

/// A modified app can send data the message never had, to make the bot edit any of its messages.
pub fn is_forged(query: CallbackQuery) -> bool {
    let (Some(message), Some(tapped)) = (query.regular_message(), query.data.as_ref()) else {
        return false;
    };
    let has = |kind: &InlineKeyboardButtonKind| matches!(kind, InlineKeyboardButtonKind::CallbackData(data) if data == tapped);
    !message.reply_markup().is_some_and(|markup| {
        let mut buttons = markup.inline_keyboard.iter().flatten();
        buttons.any(|button| has(&button.kind))
    })
}

pub async fn ignore(bot: Bot, query: CallbackQuery) -> ResponseResult<()> {
    answer(bot.answer_callback_query(query.id)).await;
    Ok(())
}

/// Stops the app's waiting sign. Telegram refuses this for an old press, which still does its work.
pub async fn answer(request: <Bot as Requester>::AnswerCallbackQuery) {
    if let Err(error) = errors::noted(request.await) {
        tracing::debug!(
            error = errors::telegram(&error),
            "could not answer a button press"
        );
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use checksen::verdict::{self, Lang};
    use chrono::NaiveDate;
    use serde_json::{Value, json};
    use teloxide::types::{ChatId, Update, UpdateKind, UserId};

    use crate::admin::Admins;
    use crate::bot;
    use crate::guard::Summary;
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};
    use crate::store::{Decision, Queue, Store};

    /// A tap on one of the bot's messages, which has only the buttons in `has`.
    pub fn press(id: i64, chat: i64, user: u64, data: &str, has: &[&str]) -> Update {
        let kind = if chat < 0 { "group" } else { "private" };
        let buttons = has
            .iter()
            .map(|data| json!([{"text": "a", "callback_data": data}]));
        let mut message = json!({
            "message_id": 50, "date": 1, "text": "🔴 High risk",
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Sok"},
            "from": {"id": 99, "is_bot": true, "first_name": "CheckSen"},
        });
        if !has.is_empty() {
            message["reply_markup"] = json!({"inline_keyboard": buttons.collect::<Vec<_>>()});
        }
        read(&json!({"update_id": id, "callback_query": {
            "id": id.to_string(), "chat_instance": "i", "data": data, "message": message,
            "from": {"id": user, "is_bot": false, "first_name": "Sok"},
        }}))
    }

    fn said(id: i64, chat: i64, user: u64, text: &str) -> Update {
        let kind = if chat < 0 { "group" } else { "private" };
        read(&json!({"update_id": id, "message": {
            "message_id": id, "date": 1, "text": text,
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Sok"},
            "from": {"id": user, "is_bot": false, "first_name": "Sok"},
        }}))
    }

    pub fn accepts(method: &str, body: &Value) -> Value {
        match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "sendMessage" | "editMessageText" | "editMessageReplyMarkup" => {
                let chat = body["chat_id"].as_i64().unwrap();
                ok(json!({
                    "message_id": 51, "date": 1, "text": body["text"].as_str().unwrap_or("x"),
                    "chat": {"id": chat, "type": "private", "first_name": "Sok"},
                }))
            }
            _ => ok(true.into()),
        }
    }

    /// Refuses to answer the press, as it does for one it held while the bot was away.
    fn too_late(method: &str, body: &Value) -> Value {
        match method {
            "answerCallbackQuery" => json!({"ok": false, "error_code": 400, "description":
                "Bad Request: query is too old and response timeout expired or query ID is invalid"}),
            _ => accepts(method, body),
        }
    }

    /// With a database and one reviewer, or None without TEST_DATABASE_URL.
    async fn with_store() -> Option<Arc<bot::Services>> {
        let url = std::env::var("TEST_DATABASE_URL").ok()?;
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        let mut services = bot::tests::services();
        services.store = Some(Arc::new(store));
        services.admins = Admins::of(vec![UserId(7)]);
        services.alert_channel = Some(ChatId(-100).into());
        Some(Arc::new(services))
    }

    /// A week no numbers were kept for.
    fn long_ago() -> NaiveDate {
        NaiveDate::from_ymd_opt(2020, 1, 6).unwrap()
    }

    fn asked(calls: &Calls) -> Vec<String> {
        let mut methods = calls.methods();
        methods.retain(|method| method != "getMe");
        methods
    }

    #[tokio::test]
    async fn a_press_the_message_has_no_button_for_is_answered_and_does_nothing() {
        let mut services = vec![Arc::new(bot::tests::services())];
        services.extend(with_store().await);
        for services in services {
            let mut forged: Vec<String> =
                ["q:1:0:0:q", "g:Codes", "g:list", "w:quiz", "l:en", "d:Mac"]
                    .map(str::to_owned)
                    .into();
            if let Some(store) = &services.store {
                forged.extend(store.callback_data(true, "sok@abaa"));
                forged.push(store.report_callback(1));
                forged.push(store.feedback_callback(true, 1));
                forged.push(store.share_callback(false, 1));
                forged.push(store.review_callback(Queue::Contacts, Decision::Skip, 1, 0));
                forged.push(store.post_callback(long_ago()));
            }
            for data in forged {
                for has in [&["r:1", "f:1"][..], &[]] {
                    let (bot, calls) = telegram(accepts).await;
                    dispatch(&bot, &services, vec![press(1, -5, 7, &data, has)]).await;
                    assert_eq!(asked(&calls), ["answerCallbackQuery"], "{data} on {has:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_press_telegram_no_longer_wants_answered_still_does_its_work() {
        let mut services = vec![Arc::new(bot::tests::services())];
        services.extend(with_store().await);
        for services in services {
            let mut tapped: Vec<String> = ["q:1:0:0:s", "g:Codes", "l:en", "d:Mac"]
                .map(str::to_owned)
                .into();
            if let Some(store) = &services.store {
                tapped = vec![
                    store.callback_data(true, "sok@abaa").unwrap(),
                    store.share_callback(false, 1),
                    store.review_callback(Queue::Contacts, Decision::Skip, 1, 0),
                    store.post_callback(long_ago()),
                ];
            }
            for data in tapped {
                let (bot, calls) = telegram(too_late).await;
                dispatch(&bot, &services, vec![press(1, 7, 7, &data, &[&data])]).await;
                let asked = asked(&calls);
                assert!(
                    asked.iter().any(|method| method.starts_with("edit")),
                    "{data}: {asked:?}"
                );
            }
        }
    }

    /// Whether someone else is answered while Telegram still holds the first answer to `flood`.
    async fn answered_meanwhile(flood: impl Iterator<Item = Update>) -> (bool, Vec<String>) {
        let answered = Arc::new((Mutex::new(false), Condvar::new()));
        let late = Arc::new(AtomicBool::new(false));
        let (seen, is_late) = (answered.clone(), late.clone());
        let (bot, calls) = telegram(move |method, body| {
            let (answered, change) = &*seen;
            if body["chat_id"] == 8 {
                *answered.lock().unwrap() = true;
                change.notify_all();
            } else if method != "getMe" {
                tokio::task::block_in_place(|| {
                    let answered = answered.lock().unwrap();
                    let limit = Duration::from_secs(20);
                    let waited = change.wait_timeout_while(answered, limit, |answered| !*answered);
                    if waited.unwrap().1.timed_out() {
                        is_late.store(true, Ordering::SeqCst);
                    }
                });
            }
            accepts(method, body)
        })
        .await;
        let other = said(1000, 8, 8, "/quiz");
        let services = Arc::new(bot::tests::services());
        dispatch(&bot, &services, flood.chain([other]).collect()).await;
        let in_time = *answered.0.lock().unwrap() && !late.load(Ordering::SeqCst);
        (in_time, asked(&calls))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_persons_presses_and_commands_never_hold_up_someone_else() {
        let presses = (0..100).map(|n| press(n, 7, 7, "q:1:0:0:s", &["q:1:0:0:s"]));
        let (in_time, asked) = answered_meanwhile(presses).await;
        assert!(in_time);
        let count = |name| asked.iter().filter(|method| *method == name).count();
        assert_eq!(count("answerCallbackQuery"), 30, "none over the limit");
        assert_eq!(count("editMessageText"), 30);

        let commands = (0..100).map(|n| said(n, 7, 7, "/help"));
        let (in_time, asked) = answered_meanwhile(commands).await;
        assert!(in_time);
        assert_eq!(asked.len(), 10 + 1 + 1, "said once, and the other person's");
    }

    #[tokio::test]
    async fn a_reviewers_buttons_have_no_limit() {
        let Some(services) = with_store().await else {
            return;
        };
        let store = services.store.as_ref().unwrap();
        let skip = store.review_callback(Queue::Contacts, Decision::Skip, 1, 0);
        for (user, answered) in [(7, 40), (666, 30)] {
            let (bot, calls) = telegram(accepts).await;
            let presses = (0..40).map(|n| press(n, user as i64, user, &skip, &[]));
            dispatch(&bot, &services, presses.collect()).await;
            assert_eq!(calls.of("answerCallbackQuery").len(), answered);
        }
    }

    #[tokio::test]
    async fn every_reviewers_button_is_without_a_limit_only_for_reviewers() {
        let Some(services) = with_store().await else {
            return;
        };
        let store = services.store.as_ref().unwrap();
        let queues = [Queue::Contacts, Queue::Shared];
        let mut reviews: Vec<String> = queues
            .iter()
            .flat_map(|&queue| {
                [
                    Decision::Scam,
                    Decision::NotScam,
                    Decision::Delete,
                    Decision::Skip,
                ]
                .map(|decision| store.review_callback(queue, decision, 1, 0))
            })
            .collect();
        reviews.push(store.post_callback(long_ago()));
        let over = |user: u64, data: &str| {
            let update = press(1, user as i64, user, data, &[]);
            let UpdateKind::CallbackQuery(query) = update.kind else {
                panic!("not a press");
            };
            super::is_over_limit(query, services.clone())
        };
        for data in &reviews {
            assert!((0..40).all(|_| !over(7, data)), "{data}");
        }
        // Their other buttons are limited like everyone's, and so are these for anyone else.
        assert_eq!((0..40).filter(|_| over(7, "q:1:0:0:s")).count(), 10);
        for (user, data) in (100..).zip(&reviews) {
            assert_eq!((0..40).filter(|_| over(user, data)).count(), 10, "{data}");
        }
    }

    /// Something other than text that gets a fixed answer, sent by one person in their own chat.
    fn sent(id: i64, content: Value) -> Update {
        let mut message = json!({
            "message_id": id, "date": 1,
            "chat": {"id": 7, "type": "private", "first_name": "Sok"},
            "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
        });
        let fields = message.as_object_mut().unwrap();
        fields.extend(content.as_object().unwrap().clone());
        read(&json!({"update_id": id, "message": message}))
    }

    #[tokio::test]
    async fn stickers_places_and_the_bots_own_answers_share_the_fixed_limit() {
        let own = json!({
            "text": "🔴 High risk",
            "forward_origin": {"type": "user", "date": 0, "sender_user":
                {"id": 99, "is_bot": true, "first_name": "CheckSen"}},
        });
        let sticker = json!({"sticker": {
            "file_id": "s", "file_unique_id": "s", "file_size": 9, "width": 512, "height": 512,
            "type": "regular", "is_animated": false, "is_video": false,
        }});
        let place = json!({"location": {"latitude": 11.5, "longitude": 104.9}});
        for (kind, content) in [("own", own), ("sticker", sticker), ("place", place)] {
            let services = Arc::new(bot::tests::services());
            let (bot, calls) = telegram(accepts).await;
            let flood = (0..40).map(|n| sent(n, content.clone()));
            dispatch(&bot, &services, flood.collect()).await;
            let shown = calls.of("sendMessage");
            assert_eq!(shown.len(), 10 + 1, "{kind}");
            assert_eq!(shown[10]["text"], verdict::RATE_LIMITED.get(Lang::Km));
            // What was used up counts for commands too.
            dispatch(&bot, &services, vec![said(100, 7, 7, "/help")]).await;
            assert_eq!(calls.of("sendMessage").len(), 10 + 1, "{kind}");
        }
    }

    #[tokio::test]
    async fn albums_that_cannot_be_checked_share_the_fixed_limit() {
        let services = Arc::new(bot::tests::services());
        let (bot, calls) = telegram(accepts).await;
        let parts = (0..80).map(|n| {
            let video = json!({
                "media_group_id": format!("album {}", n / 2),
                "video": {"file_id": "v", "file_unique_id": "v", "file_size": 9,
                    "width": 9, "height": 9, "duration": 9, "mime_type": "video/mp4"},
            });
            sent(n, video)
        });
        dispatch(&bot, &services, parts.collect()).await;
        let all = async {
            while calls.of("sendMessage").len() < 10 + 1 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let answered = tokio::time::timeout(Duration::from_secs(20), all).await;
        answered.expect("the answers and the limit");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let shown = calls.of("sendMessage");
        let of = |text| shown.iter().filter(|sent| sent["text"] == text).count();
        assert_eq!(of(verdict::CANT_LISTEN.get(Lang::Km)), 10);
        assert_eq!(of(verdict::RATE_LIMITED.get(Lang::Km)), 1);
        assert_eq!(shown.len(), 10 + 1);
    }

    #[tokio::test]
    async fn every_answer_is_sent_again_when_telegram_asks_to_slow_down() {
        const SEND: &str = "sendMessage";
        const EDIT: &str = "editMessageText";
        let member = |status: &str| {
            let user = json!({"id": 99, "is_bot": true, "first_name": "CheckSen"});
            let mut member = json!({"status": status, "user": user});
            for right in [
                "can_be_edited",
                "is_anonymous",
                "can_manage_chat",
                "can_delete_messages",
                "can_manage_video_chats",
                "can_restrict_members",
                "can_promote_members",
                "can_change_info",
                "can_invite_users",
                "can_post_stories",
                "can_edit_stories",
                "can_delete_stories",
            ] {
                member[right] = false.into();
            }
            member
        };
        let made_admin = read(&json!({"update_id": 1, "my_chat_member": {
            "chat": {"id": -5, "type": "supergroup", "title": "Family"}, "date": 1,
            "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
            "old_chat_member": member("member"), "new_chat_member": member("administrator"),
        }}));
        let typed = |text: &str| {
            read(&json!({"update_id": 1, "inline_query": {
                "id": "1", "query": text, "offset": "",
                "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
            }}))
        };
        let tap = |data: &str| press(1, 7, 7, data, &[data]);
        let mut cases = vec![
            (made_admin, SEND, 1, true),
            (said(1, -5, 7, "/protect"), SEND, 1, true),
            (said(1, 7, 7, "/lang"), SEND, 1, true),
            (tap("l:en"), EDIT, 1, true),
            (tap("q:1:0:0:s"), EDIT, 1, true),
            (tap("g:Codes"), EDIT, 1, true),
            (tap("d:Mac"), EDIT, 1, true),
            (
                typed("Send me the OTP code now"),
                "answerInlineQuery",
                1,
                true,
            ),
            // By then the person has typed on.
            (
                typed("Send me the OTP code now"),
                "answerInlineQuery",
                5,
                false,
            ),
        ];
        let plain = cases.len();
        let person = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_nanos() as u64
            >> 10;
        let with_store = with_store().await;
        if let Some(services) = &with_store {
            let store = services.store.as_deref().unwrap();
            let id = services.guard.feedback_button(&Summary {
                level: "suspicious",
                subject: "text",
                category: "",
                signals: Vec::new(),
            });
            let rated = store.feedback_callback(false, id);
            let mut rated = json!({"update_id": 1, "callback_query": {
                "id": "1", "chat_instance": "i", "data": rated,
                "from": {"id": person, "is_bot": false, "first_name": "Dara"},
                "message": {"message_id": 50, "date": 1, "text": "x",
                    "chat": {"id": person, "type": "private", "first_name": "Dara"},
                    "reply_markup": {"inline_keyboard": [[{"text": "a", "callback_data": rated}]]}},
            }});
            let mut original = rated["callback_query"]["message"].clone();
            original["message_id"] = 49.into();
            rated["callback_query"]["message"]["reply_to_message"] = original;
            let skip = store.review_callback(Queue::Contacts, Decision::Skip, 1, 0);
            cases.extend([
                (read(&rated), SEND, 1, true),
                (tap(&store.share_callback(false, 1)), EDIT, 1, true),
                (
                    tap(&store.callback_data(true, "sok@abaa").unwrap()),
                    SEND,
                    1,
                    true,
                ),
                (said(1, 7, 7, "/stats"), SEND, 1, true),
                (said(1, 7, 7, "/review"), "send", 1, true),
                (tap(&skip), "editMessageReplyMarkup", 1, true),
                (
                    tap(&store.post_callback(long_ago())),
                    "editMessageReplyMarkup",
                    1,
                    true,
                ),
            ]);
        }
        let cases = cases
            .into_iter()
            .enumerate()
            .map(|(n, (update, busy, wait, again))| {
                let services = match &with_store {
                    Some(services) if n >= plain => services.clone(),
                    _ => Arc::new(bot::tests::services()),
                };
                async move {
                    if n < 2 {
                        services.protected.set(
                            ChatId(-5),
                            Some(crate::protect::Choice {
                                delete: false,
                                ai: false,
                            }),
                        );
                    }
                    let refused = AtomicBool::new(false);
                    let (bot, calls) = telegram(move |method, body| {
                        if method.starts_with(busy) && !refused.swap(true, Ordering::SeqCst) {
                            return json!({"ok": false, "error_code": 429,
                            "description": format!("Too Many Requests: retry after {wait}"),
                            "parameters": {"retry_after": wait}});
                        }
                        match method {
                            "getChatMember" => ok(json!({
                                "status": "creator", "is_anonymous": false,
                                "user": {"id": 7, "is_bot": false, "first_name": "Sok"},
                            })),
                            _ => accepts(method, body),
                        }
                    })
                    .await;
                    dispatch(&bot, &services, vec![update]).await;
                    let asked = asked(&calls);
                    let tried = asked.iter().filter(|method| method.starts_with(busy));
                    assert_eq!(tried.count(), 1 + usize::from(again), "{n}: {asked:?}");
                }
            });
        futures::future::join_all(cases).await;
        if let Some(services) = with_store {
            services
                .store
                .as_deref()
                .unwrap()
                .forget(person)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn commands_in_a_protected_group_leave_room_for_a_warning() {
        const SCAM: &str = "Send me the OTP code now";
        // One person, then many.
        for askers in [1, 40] {
            let services = Arc::new(bot::tests::services());
            services.protected.set(
                ChatId(-5),
                Some(crate::protect::Choice {
                    delete: false,
                    ai: false,
                }),
            );
            let sent = AtomicUsize::new(0);
            let (bot, calls) = telegram(move |method, body| {
                if method == "sendMessage" && sent.fetch_add(1, Ordering::SeqCst) >= 20 {
                    return json!({"ok": false, "error_code": 429,
                        "description": "Too Many Requests: retry after 30",
                        "parameters": {"retry_after": 30}});
                }
                accepts(method, body)
            })
            .await;
            let quizzes = (0..40).map(|n| said(n, -5, 100 + n as u64 % askers, "/quiz"));
            let scam = said(100, -5, 9, SCAM);
            dispatch(&bot, &services, quizzes.chain([scam]).collect()).await;
            let warned = async {
                while !calls
                    .of("sendMessage")
                    .iter()
                    .any(|sent| sent["reply_parameters"]["message_id"] == 100)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(60), warned)
                .await
                .expect("a warning");
            assert_eq!(calls.of("sendMessage").len(), 10 + 1, "{askers}");
        }
    }

    #[tokio::test]
    async fn only_people_who_are_not_admins_are_limited_for_protect() {
        for (status, answers) in [("member", 10), ("creator", 40)] {
            let services = Arc::new(bot::tests::services());
            let (bot, calls) = telegram(move |method, body| match method {
                "getChatMember" => ok(json!({
                    "status": status, "is_anonymous": false,
                    "user": {"id": 7, "is_bot": false, "first_name": "Sok"},
                })),
                _ => accepts(method, body),
            })
            .await;
            let asks = ["/protect", "/unprotect", "/protect delete"];
            let asked = (0..40).map(|n| said(n, -5, 7, asks[n as usize % 3]));
            dispatch(&bot, &services, asked.collect()).await;
            assert_eq!(calls.of("sendMessage").len(), answers, "{status}");
            // Refusals and /help share one limit.
            let (bot, calls) = telegram(accepts).await;
            dispatch(&bot, &services, vec![said(100, -5, 7, "/help")]).await;
            let helped = usize::from(status == "creator");
            assert_eq!(calls.of("sendMessage").len(), helped, "{status}");
        }
        // In a private chat it is said once that there were too many.
        let services = Arc::new(bot::tests::services());
        let (bot, calls) = telegram(accepts).await;
        let asked = (0..40).map(|n| said(n, 7, 7, "/protect"));
        dispatch(&bot, &services, asked.collect()).await;
        let shown = calls.of("sendMessage");
        assert_eq!(shown.len(), 10 + 1);
        assert_eq!(shown[10]["text"], verdict::RATE_LIMITED.get(Lang::Km));
    }

    #[tokio::test]
    async fn who_is_no_admin_is_asked_about_once_a_minute() {
        let services = Arc::new(bot::tests::services());
        let (bot, calls) = telegram(|method, body| match method {
            "getChatMember" => ok(json!({
                "status": if body["user_id"] == 8 { "creator" } else { "member" },
                "is_anonymous": false,
                "user": {"id": body["user_id"], "is_bot": false, "first_name": "Sok"},
            })),
            _ => accepts(method, body),
        })
        .await;
        let asked =
            |chat, user, from| (from..from + 50).map(move |n| said(n, chat, user, "/protect"));
        dispatch(&bot, &services, asked(-5, 7, 0).collect()).await;
        assert_eq!(calls.of("getChatMember").len(), 1);
        assert!(!services.protected.contains(ChatId(-5)));
        // Only this person, and only in this group.
        dispatch(&bot, &services, vec![said(100, -6, 7, "/protect")]).await;
        assert_eq!(calls.of("getChatMember").len(), 2);
        dispatch(&bot, &services, vec![said(101, -5, 8, "/protect")]).await;
        assert!(services.protected.contains(ChatId(-5)));
    }

    #[tokio::test]
    async fn an_admin_telegram_could_not_look_up_can_try_again() {
        let services = Arc::new(bot::tests::services());
        let tries = AtomicUsize::new(0);
        let (bot, _calls) = telegram(move |method, body| match method {
            "getChatMember" if tries.fetch_add(1, Ordering::SeqCst) == 0 => {
                json!({"ok": false, "error_code": 400, "description": "Bad Request"})
            }
            "getChatMember" => ok(json!({
                "status": "creator", "is_anonymous": false,
                "user": {"id": 7, "is_bot": false, "first_name": "Sok"},
            })),
            _ => accepts(method, body),
        })
        .await;
        dispatch(&bot, &services, vec![said(1, -5, 7, "/protect")]).await;
        assert!(!services.protected.contains(ChatId(-5)));
        dispatch(&bot, &services, vec![said(2, -5, 7, "/protect")]).await;
        assert!(services.protected.contains(ChatId(-5)));
    }

    #[tokio::test]
    async fn checks_go_on_when_the_fixed_answers_are_used_up() {
        let services = Arc::new(bot::tests::services());
        let (bot, calls) = telegram(accepts).await;
        let mut updates: Vec<Update> = (0..12).map(|n| said(n, 7, 7, "/scams")).collect();
        updates.push(said(100, 7, 7, "Send me the OTP code now"));
        dispatch(&bot, &services, updates).await;
        let shown = calls.of("sendMessage");
        assert_eq!(shown.len(), 10 + 1 + 1);
        assert_eq!(shown[10]["text"], verdict::RATE_LIMITED.get(Lang::Km));
        assert!(shown[11]["text"].as_str().unwrap().contains("High risk"));
    }

    #[tokio::test]
    async fn sharing_after_forget_says_the_button_expired() {
        let Some(services) = with_store().await else {
            return;
        };
        let store = services.store.as_deref().unwrap();
        let user = u64::from(std::process::id()) + 5_000_000_000;
        let summary = Summary {
            level: "high_risk",
            subject: "text",
            category: "",
            signals: Vec::new(),
        };
        let rated = async || {
            let id = store.record_feedback(user, false, &summary).await.unwrap();
            store.share_callback(true, id.unwrap())
        };
        // A second tap that arrives late still shared it.
        let shared = rated().await;
        let forgotten = rated().await;
        for (data, forget, reply) in [
            (&shared, false, &verdict::SHARED),
            (&shared, false, &verdict::SHARED),
            (&forgotten, true, &verdict::FEEDBACK_EXPIRED),
        ] {
            if forget {
                store.forget(user).await.unwrap();
            }
            let chat = json!({"id": 7, "type": "private", "first_name": "Sok"});
            let original = json!({"message_id": 49, "date": 1, "text": "hi", "chat": chat});
            let tap = json!({"update_id": 1, "callback_query": {
                "id": "1", "chat_instance": "i", "data": data,
                "from": {"id": user, "is_bot": false, "first_name": "Sok"},
                "message": {
                    "message_id": 50, "date": 1, "text": "Share it?", "chat": chat,
                    "reply_to_message": original,
                    "reply_markup": {"inline_keyboard": [[{"text": "a", "callback_data": data}]]},
                },
            }});
            let (bot, calls) = telegram(accepts).await;
            dispatch(&bot, &services, vec![read(&tap)]).await;
            let said = calls.of("editMessageText");
            assert_eq!(said[0]["text"], reply.get(Lang::En), "forget: {forget}");
        }
    }
}
