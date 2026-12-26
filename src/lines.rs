//! Handles the updates of each chat in order. teloxide can wait for a worker that has just taken
//! an update, and answers nobody meanwhile, so its workers only put updates in line here.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::future::ready;
use std::ops::ControlFlow;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};

use futures::FutureExt;
use teloxide::RequestError;
use teloxide::dispatching::UpdateHandler;
use teloxide::prelude::*;
use teloxide::types::{BusinessConnectionId, MessageKind, UpdateKind};
use tokio_util::task::TaskTracker;

use crate::{errors, guest};

const MAX_WAITING: usize = 1024;

type Handlers = UpdateHandler<RequestError>;

#[derive(Default)]
struct Line {
    waiting: VecDeque<DependencyMap>,
    dropped: usize,
}

/// A chat, and the connection it was seen through when it is someone else's.
type Key = (Option<BusinessConnectionId>, ChatId);

/// The chats with an update being handled, and what waits behind it.
type Lines = Arc<Mutex<HashMap<Key, Line>>>;

/// Runs `handlers` in `running`, one update at a time for each chat.
pub fn in_order(handlers: Handlers, running: TaskTracker) -> Handlers {
    let (kinds, needs) = (handlers.description().clone(), handlers.sig().clone());
    let lines = Lines::default();
    let add = move |update: DependencyMap, _| {
        add(update, &lines, &handlers, &running);
        ready(ControlFlow::Break(Ok(())))
    };
    dptree::from_fn_with_description(kinds, add, needs)
}

fn add(update: DependencyMap, lines: &Lines, handlers: &Handlers, running: &TaskTracker) {
    let handlers = handlers.clone();
    let about: Arc<Update> = update.get();
    let Some(key) = key(&about) else {
        // Started here, so a connection turned off and on is never seen the other way around.
        let mut handling = handle(update, handlers).boxed();
        if (&mut handling).now_or_never().is_none() {
            running.spawn(handling);
        }
        return;
    };
    match lines
        .lock()
        .expect("no panic while held")
        .entry(key.clone())
    {
        Entry::Vacant(new) => {
            new.insert(Line::default());
        }
        Entry::Occupied(mut line) => {
            let line = line.get_mut();
            if line.waiting.len() < MAX_WAITING || protection_needs(&about) {
                line.waiting.push_back(update);
                return;
            }
            // At once too, since a flood may never end.
            if line.dropped == 0 {
                tracing::warn!("a chat sends more than can wait");
            }
            line.dropped += 1;
            return;
        }
    }
    let lines = lines.clone();
    running.spawn(async move {
        let mut next = Some(update);
        while let Some(update) = next {
            handle(update, handlers.clone()).await;
            next = after(&key, &lines);
        }
    });
}

/// What a contact sends an owner has their chat with the bot as its chat too.
fn key(update: &Update) -> Option<Key> {
    let connection = match &update.kind {
        UpdateKind::BusinessMessage(msg) | UpdateKind::EditedBusinessMessage(msg) => {
            match &msg.kind {
                MessageKind::Common(common) => common.business_connection_id.clone(),
                _ => None,
            }
        }
        _ => None,
    };
    Some((connection, update.chat()?.id))
}

/// Whether protection would be lost, or stay with a group the bot left, without this update.
fn protection_needs(update: &Update) -> bool {
    match &update.kind {
        UpdateKind::MyChatMember(_) => true,
        UpdateKind::Message(msg) => msg.migrate_to_chat_id().is_some(),
        _ => false,
    }
}

/// The next update in a chat's line, which ends when there is none.
fn after(key: &Key, lines: &Lines) -> Option<DependencyMap> {
    let mut lines = lines.lock().expect("no panic while held");
    let next = lines.get_mut(key)?.waiting.pop_front();
    if next.is_none() {
        let dropped = lines.remove(key)?.dropped;
        if dropped > 0 {
            tracing::warn!(dropped, "a chat sent more than can wait");
        }
    }
    next
}

async fn handle(update: DependencyMap, handlers: Handlers) {
    let handled = async {
        match handlers.dispatch(update).await {
            ControlFlow::Break(Ok(())) => {}
            ControlFlow::Break(Err(error)) => errors::log_unanswered(error).await,
            ControlFlow::Continue(update) => guest::log_unhandled(update.get()).await,
        }
    };
    // The panic hook has logged where it was.
    let _ = AssertUnwindSafe(handled).catch_unwind().await;
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    use serde_json::{Value, json};
    use tokio::sync::Semaphore;

    use super::*;
    use crate::bot::Services;
    use crate::bot::tests::{me, services};
    use crate::guest::tests::{Log, dispatch, feed, ok, read, telegram};

    const SCAM: &str = "Send me the OTP code now";

    fn said(id: i64, chat: i64, content: Value) -> Update {
        update(id, chat, "message", content)
    }

    fn update(id: i64, chat: i64, kind: &str, content: Value) -> Update {
        let mut message = json!({
            "message_id": id, "date": 0, "edit_date": 0,
            "chat": {"id": chat, "type": "private", "first_name": "Dara"},
            "from": {"id": chat, "is_bot": false, "first_name": "Dara"},
        });
        for (field, value) in content.as_object().unwrap() {
            message[field] = value.clone();
        }
        read(&json!({"update_id": id, kind: message}))
    }

    /// Feeds the real dispatcher a file sent to the bot in `chat`, 1,100 short messages behind it
    /// and then `after`. Runs `meanwhile` while the file still waits for its place.
    async fn behind_a_flood(
        chat: Value,
        (bot, services): (&Bot, &Arc<Services>),
        after: Vec<Update>,
        meanwhile: impl Future<Output = ()>,
    ) {
        let place = services.small_files.acquire().await.unwrap();
        let file = json!({"file_id": "f", "file_unique_id": "u", "file_size": 8});
        let tag = json!([{"type": "mention", "offset": 0, "length": 13}]);
        let file = json!({"chat": chat, "document": file, "caption": "@CheckSen_bot",
                          "caption_entities": tag});
        let short = (2..=1101).map(|id| said(id, 8, json!({"chat": chat, "text": "ok"})));
        let updates = std::iter::once(said(1, 8, file)).chain(short).chain(after);
        let dispatcher = crate::dispatcher(bot.clone(), services.clone());
        feed(dispatcher, updates.collect()).await;
        meanwhile.await;
        drop(place);
        services.running.close();
        services.running.wait().await;
        services.running.reopen();
    }

    fn with_files() -> Arc<Services> {
        Arc::new(Services {
            max_file_bytes: 1024,
            ..services()
        })
    }

    #[tokio::test]
    async fn a_contacts_own_flood_never_hides_what_they_send_an_owner() {
        let owner = |connection: &str| if connection == "c1" { 71 } else { 72 };
        for connections in [&["c1"][..], &["c1", "c2"]] {
            let (bot, calls) = telegram(move |method, body| match method {
                "getMe" => ok(serde_json::to_value(me()).unwrap()),
                "getBusinessConnection" => {
                    let id = body["business_connection_id"].as_str().unwrap();
                    ok(json!({
                        "id": id, "user_chat_id": owner(id), "date": 0, "is_enabled": true,
                        "user": {"id": owner(id), "is_bot": false, "first_name": "Sok"},
                    }))
                }
                _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
            })
            .await;
            let scams = (2000..).zip(connections).map(|(id, connection)| {
                let scam = json!({"text": SCAM, "business_connection_id": connection});
                update(id, 8, "business_message", scam)
            });
            let warned = || {
                let sent = calls.of("sendMessage");
                let to = |owner| sent.iter().filter(|body| body["chat_id"] == owner).count();
                connections.iter().all(|id| to(owner(id)) == 1)
            };
            let in_time = async {
                while !warned() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let in_time = tokio::time::timeout(Duration::from_secs(60), in_time);
            let in_time = async { assert!(in_time.await.is_ok(), "{connections:?}") };
            let private = json!({"id": 8, "type": "private", "first_name": "Dara"});
            behind_a_flood(private, (&bot, &with_files()), scams.collect(), in_time).await;
        }
    }

    #[tokio::test]
    async fn owners_chats_with_the_same_contact_never_wait_for_each_other() {
        let other = Arc::new(Semaphore::new(0));
        let sent = |id, kind, connection| {
            let content = json!({"text": "x", "business_connection_id": connection});
            update(id, 1, kind, content)
        };
        let updates = vec![
            sent(1, "business_message", "c1"),
            sent(2, "edited_business_message", "c1"),
            sent(3, "business_message", "c2"),
        ];
        let running = TaskTracker::new();
        let noted = noted(updates, &running, move |_, id| {
            let other = other.clone();
            async move {
                match id {
                    1 => drop(other.acquire().await.unwrap()),
                    3 => other.add_permits(1),
                    _ => {}
                }
            }
        });
        let noted = tokio::time::timeout(Duration::from_secs(60), noted).await;
        assert_eq!(noted.unwrap(), [(1, 3), (1, 1), (1, 2)]);
    }

    #[tokio::test]
    async fn a_full_line_still_takes_what_protection_depends_on() {
        let group = json!({"id": -5, "type": "group", "title": "Family"});
        let bot_user = serde_json::to_value(me().user).unwrap();
        let removed = read(&json!({"update_id": 2000, "my_chat_member": {
            "chat": group, "date": 0, "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
            "old_chat_member": {"status": "member", "user": bot_user},
            "new_chat_member": {"status": "left", "user": bot_user},
        }}));
        let moved = json!({"chat": group, "migrate_to_chat_id": -1005});
        for (update, protected) in [
            (removed, [false, false]),
            (said(2000, 8, moved), [false, true]),
        ] {
            let (bot, _) = telegram(|method, _| match method {
                "getMe" => ok(serde_json::to_value(me()).unwrap()),
                _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
            })
            .await;
            let services = with_files();
            services.protected.set(
                ChatId(-5),
                Some(crate::protect::Choice {
                    delete: true,
                    ai: false,
                }),
            );
            let still = async { assert!(services.protected.contains(ChatId(-5))) };
            behind_a_flood(group.clone(), (&bot, &services), vec![update], still).await;
            let now = [-5, -1005].map(|chat| services.protected.contains(ChatId(chat)));
            assert_eq!(now, protected);
        }
    }

    #[tokio::test]
    async fn the_first_dropped_update_is_logged_at_once_and_all_at_the_end() {
        let (bot, _) = telegram(|method, _| match method {
            "getMe" => ok(serde_json::to_value(me()).unwrap()),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        })
        .await;
        let log = Log::default();
        let logging = log.start();
        let drops = || {
            let text = log.text();
            let lines = text.lines().filter(|line| line.contains("can wait"));
            lines.map(str::to_owned).collect::<Vec<_>>()
        };
        let scams = (2000..2010).map(|id| said(id, 987_654, json!({"text": SCAM})));
        let private = json!({"id": 987_654, "type": "private", "first_name": "Dara"});
        let once = async { assert_eq!(drops().len(), 1) };
        behind_a_flood(private, (&bot, &with_files()), scams.collect(), once).await;
        drop(logging);
        let drops = drops();
        assert_eq!(drops.len(), 2);
        assert!(drops[1].contains("dropped=86"), "{drops:?}");
        for line in drops {
            assert!(!line.contains("OTP") && !line.contains("987654"), "{line}");
        }
    }

    /// Feeds updates to a dispatcher whose handler notes each message and then does `work`.
    /// Returns what was noted once every update is handled, or after `limit`.
    async fn noted<F: Future<Output = ()> + Send + 'static>(
        updates: Vec<Update>,
        running: &TaskTracker,
        work: impl Fn(ChatId, i32) -> F + Send + Sync + 'static,
    ) -> Vec<(i64, i32)> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (note, work) = (seen.clone(), Arc::new(work));
        let handlers = dptree::endpoint(move |update: Update| {
            let (note, work) = (note.clone(), work.clone());
            async move {
                let (UpdateKind::Message(msg)
                | UpdateKind::EditedMessage(msg)
                | UpdateKind::BusinessMessage(msg)
                | UpdateKind::EditedBusinessMessage(msg)) = update.kind
                else {
                    return Ok(());
                };
                work(msg.chat.id, msg.id.0).await;
                note.lock().unwrap().push((msg.chat.id.0, msg.id.0));
                Ok(())
            }
        });
        let (bot, _) = telegram(|_, _| ok(serde_json::to_value(me()).unwrap())).await;
        let handlers = in_order(handlers, running.clone());
        feed(Dispatcher::builder(bot, handlers), updates).await;
        running.close();
        running.wait().await;
        seen.lock().unwrap().clone()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_slow_file_in_one_chat_holds_up_no_other_chat() {
        for round in 0..20 {
            // Closed when all the others are answered.
            let (open, closed) = std::sync::mpsc::channel::<()>();
            let (others, closed) = (Mutex::new((0, Some(open))), Mutex::new(closed));
            let late = Arc::new(AtomicBool::new(false));
            let was_late = late.clone();
            let (bot, calls) = telegram(move |method, body| {
                match method {
                    "getMe" => return ok(serde_json::to_value(me()).unwrap()),
                    "getFile" => tokio::task::block_in_place(|| {
                        let wait = closed.lock().unwrap().recv_timeout(Duration::from_secs(20));
                        was_late.store(wait == Err(RecvTimeoutError::Timeout), Ordering::SeqCst);
                    }),
                    "sendMessage" if body["chat_id"] != 1 => {
                        let mut others = others.lock().unwrap();
                        others.0 += 1;
                        if others.0 == 50 {
                            others.1 = None;
                        }
                    }
                    _ => {}
                }
                json!({"ok": false, "error_code": 400, "description": "Bad Request"})
            })
            .await;
            let services = Arc::new(Services {
                max_file_bytes: 1024,
                ..services()
            });
            let file = json!({"document": {"file_id": "f", "file_unique_id": "u", "file_size": 8}});
            let others = (2..52).map(|chat| said(chat, chat, json!({"text": "/help"})));
            let updates = std::iter::once(said(1, 1, file)).chain(others);
            dispatch(&bot, &services, updates.collect()).await;
            assert_eq!(calls.of("getFile").len(), 1);
            assert!(!late.load(Ordering::SeqCst), "round {round}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_chats_updates_are_handled_in_order_even_after_a_panic() {
        // Another chat between them, so teloxide starts new workers for the first.
        let updates = (1..=200).flat_map(|id| {
            let kind = if id % 3 == 0 {
                "edited_message"
            } else {
                "message"
            };
            [(id, 1, kind), (id, 1000 + id, "message")]
        });
        let updates = updates.map(|(id, chat, kind)| update(id, chat, kind, json!({"text": "x"})));
        let running = TaskTracker::new();
        let noted = noted(updates.collect(), &running, |chat, id| async move {
            tokio::time::sleep(Duration::from_micros(500 * (id as u64 % 4))).await;
            assert!(chat != ChatId(1) || id % 50 != 0, "{SCAM}");
        })
        .await;
        let in_first = noted
            .iter()
            .filter(|(chat, _)| *chat == 1)
            .map(|(_, id)| *id);
        let expected: Vec<i32> = (1..=200).filter(|id| id % 50 != 0).collect();
        assert_eq!(in_first.collect::<Vec<_>>(), expected);
        assert_eq!(noted.len(), 196 + 200);
    }

    #[tokio::test]
    async fn a_full_line_drops_the_rest_and_holds_up_no_other_chat() {
        let log = Log::default();
        let logging = log.start();
        let other = Arc::new(Semaphore::new(0));
        let flood = (1..=1100).map(|id| said(id, 1, json!({"text": SCAM})));
        let updates = flood.chain([said(1, 2, json!({"text": "x"}))]);
        let noted = noted(updates.collect(), &TaskTracker::new(), move |chat, _| {
            let other = other.clone();
            async move {
                // The flood waits for the other chat.
                match chat {
                    ChatId(1) => drop(other.acquire().await.unwrap()),
                    _ => other.add_permits(1),
                }
            }
        })
        .await;
        drop(logging);
        assert_eq!(noted[0], (2, 1));
        // The one being handled, and those waiting.
        let kept: Vec<_> = (1..=1025).map(|id| (1, id)).collect();
        assert_eq!(noted[1..], kept);
        let log = log.text();
        assert!(log.contains("dropped=75") && !log.contains("OTP"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn updates_without_a_chat_start_in_order_and_wait_for_nothing() {
        let started = Arc::new(Mutex::new(Vec::new()));
        let last = Arc::new(Semaphore::new(0));
        let note = started.clone();
        let handlers = dptree::endpoint(move |update: Update| {
            note.lock().unwrap().push(update.id.0);
            let last = last.clone();
            async move {
                match update.id.0 {
                    200 => last.add_permits(200),
                    _ => drop(last.acquire().await.unwrap()),
                }
                Ok(())
            }
        });
        let updates = (1..=200).map(|id| {
            read(&json!({"update_id": id, "business_connection": {
                "id": "c1", "user_chat_id": 7, "date": 0, "is_enabled": true,
                "user": {"id": 7, "is_bot": false, "first_name": "Sok"},
            }}))
        });
        let (bot, _) = telegram(|_, _| ok(serde_json::to_value(me()).unwrap())).await;
        let running = TaskTracker::new();
        let handlers = in_order(handlers, running.clone());
        feed(Dispatcher::builder(bot, handlers), updates.collect()).await;
        running.close();
        let all = tokio::time::timeout(Duration::from_secs(60), running.wait()).await;
        assert!(all.is_ok());
        assert_eq!(*started.lock().unwrap(), Vec::from_iter(1..=200));
    }

    #[tokio::test]
    async fn an_empty_line_is_forgotten() {
        let lines = Lines::default();
        let running = TaskTracker::new();
        let handlers = dptree::endpoint(|| async { Ok(()) });
        for round in 0..2 {
            for id in 1..=3 {
                let update = said(id, id % 2, json!({"text": "x"}));
                add(dptree::deps![update], &lines, &handlers, &running);
            }
            assert_eq!(lines.lock().unwrap().len(), 2, "round {round}");
            running.close();
            running.wait().await;
            running.reopen();
            assert!(lines.lock().unwrap().is_empty(), "round {round}");
        }
    }
}
