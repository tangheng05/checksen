use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use std::sync::Arc;
use teloxide::prelude::*;

use teloxide::types::{ChatMemberUpdated, Me, ReplyParameters};

use checksen::alerts::{self, Problem};
use checksen::verdict::{self, Lang};

use crate::banner::Banner;
use crate::bot::{self, Services};
use crate::errors;
use crate::family;
use crate::guard::Guard;
use crate::store::{self, Store};

/// What a protected group's admins chose.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    /// Whether High risk messages are deleted.
    pub delete: bool,
    pub ai: bool,
}

/// Groups where an admin turned on `/protect`, kept in memory so every group message can be
/// checked against it for free, and saved when reports are on.
#[derive(Default)]
pub struct Protected(RwLock<HashMap<ChatId, Choice>>);

impl Protected {
    pub async fn load(store: Option<&Store>) -> anyhow::Result<Self> {
        let chats = match store {
            Some(store) => store.protected_chats().await?,
            None => Vec::new(),
        };
        let chats = chats
            .into_iter()
            .map(|(chat, delete, ai)| (ChatId(chat), Choice { delete, ai }))
            .collect();
        Ok(Self(RwLock::new(chats)))
    }

    pub fn contains(&self, chat: ChatId) -> bool {
        self.choice(chat).is_some()
    }

    pub fn choice(&self, chat: ChatId) -> Option<Choice> {
        let chats = self.0.read().unwrap_or_else(PoisonError::into_inner);
        chats.get(&chat).copied()
    }

    /// True when the group's admins chose `/protect delete`.
    pub fn deletes(&self, chat: ChatId) -> bool {
        self.choice(chat).is_some_and(|choice| choice.delete)
    }

    /// None stops protecting the group.
    pub fn set(&self, chat: ChatId, choice: Option<Choice>) {
        let mut chats = self.0.write().unwrap_or_else(PoisonError::into_inner);
        match choice {
            Some(choice) => chats.insert(chat, choice),
            None => chats.remove(&chat),
        };
    }
}

/// What `/protect` asks for. `delete` and `warn` keep the group's choice about AI, and `ai` and
/// `noai` its choice about deleting. A group that is new or sends only `/protect` gets AI.
pub fn asked(args: Option<&str>, now: Option<Choice>) -> Choice {
    let args = args.unwrap_or_default().to_lowercase();
    let words: Vec<&str> = args.split_whitespace().collect();
    let has = |word: &str| words.contains(&word);
    let (deletes, warns) = (has("delete"), has("warn"));
    let no_ai = ["noai", "no", "off", "without"].into_iter().any(has);
    let kept = now.unwrap_or(Choice {
        delete: false,
        ai: true,
    });
    Choice {
        delete: if warns { false } else { deletes || kept.delete },
        ai: !no_ai && (kept.ai || has("ai") || !(deletes || warns)),
    }
}

/// `/protect` and `/unprotect`, which only a group's admins may use.
pub async fn command(
    bot: &Bot,
    msg: &Message,
    me: &Me,
    services: &Services,
    on: bool,
    args: Option<&str>,
    (sender, lang): (u64, Lang),
) -> ResponseResult<()> {
    let (protected, store) = (&services.protected, services.store.as_deref());
    let chat = msg.chat.id;
    let refusal = if msg.chat.is_private() || msg.chat.is_channel() {
        Some(&verdict::PROTECT_GROUPS_ONLY)
    } else if !sent_by_admin(bot, msg, &services.guard).await {
        Some(&verdict::PROTECT_ADMINS_ONLY)
    } else {
        None
    };
    if let Some(refusal) = refusal {
        if bot::may_answer(bot, msg, (sender, lang), &services.guard).await? {
            say(bot, msg, refusal.get(lang)).await?;
        }
        return Ok(());
    }
    let saving = services.guard.turn(("protection", chat)).await;
    let choice = on.then(|| asked(args, protected.choice(chat)));
    let saved = save(store, chat, choice).await;
    if saved.is_ok() {
        protected.set(chat, choice);
    }
    drop(saving);
    if let Err(error) = saved {
        tracing::warn!(%error, "could not save group protection");
        return say(bot, msg, verdict::PROTECT_FAILED.get(lang)).await;
    }
    let Some(choice) = choice else {
        return say(bot, msg, verdict::PROTECT_OFF.get(lang)).await;
    };
    let missing = if choice.delete && !can_delete(bot, chat, me).await {
        Some(&verdict::PROTECT_NEEDS_DELETE)
    } else if !sees_messages(bot, chat, me).await {
        Some(&verdict::PROTECT_NEEDS_ADMIN)
    } else {
        None
    };
    let text = verdict::protected(choice.delete, choice.ai, services.ai, missing, lang);
    let told = match missing {
        // Until it works, only what is still to do.
        Some(_) => say(bot, msg, &text).await,
        None => {
            let reply =
                bot::answer(bot, msg, text).link_preview_options(Banner::Protect.above(lang));
            bot::send(reply).await.map(drop)
        }
    };
    if told.is_err() && choice.ai {
        // Nobody in the group was told that AI is used.
        let _saving = services.guard.turn(("protection", chat)).await;
        let choice = Some(Choice {
            ai: false,
            ..choice
        });
        protected.set(chat, choice);
        if let Err(error) = save(store, chat, choice).await {
            tracing::warn!(%error, "could not save group protection");
        }
    }
    told
}

/// Confirms protection once the bot is made an admin, and forgets a group that removes it.
pub async fn on_membership(
    bot: Bot,
    update: ChatMemberUpdated,
    services: Arc<Services>,
) -> ResponseResult<()> {
    let chat = update.chat.id;
    let joined = update.new_chat_member.is_present() && !update.old_chat_member.is_present();
    if joined && (update.chat.is_group() || update.chat.is_supergroup()) {
        alerts::note(Problem::NewGroups);
    }
    if update.chat.is_private() && update.new_chat_member.is_banned() {
        family::changes::left(bot, update.from.id.0, services);
        return Ok(());
    }
    let protected = &services.protected;
    let Some(choice) = protected.choice(chat) else {
        return Ok(());
    };
    if !update.new_chat_member.is_present() {
        protected.set(chat, None);
        keep_saving(services, [chat]);
    } else if update.new_chat_member.is_privileged() && !update.old_chat_member.is_privileged() {
        let lang = services.guard.language(update.from.id.0, None);
        let text = verdict::protected(choice.delete, choice.ai, services.ai, None, lang);
        bot::send(bot.send_message(chat, text)).await?;
    }
    Ok(())
}

/// Telegram gives a group a new id when it becomes a supergroup, which making the bot an
/// admin can trigger, so protection moves with it.
pub fn migrate(services: Arc<Services>, from: ChatId, to: ChatId) {
    let protected = &services.protected;
    let Some(choice) = protected.choice(from) else {
        return;
    };
    protected.set(to, Some(choice));
    protected.set(from, None);
    keep_saving(services, [to, from]);
}

/// Saves what is in memory for these groups, however long it takes, since nobody is told when it
/// fails. The turn keeps this from ending after a newer choice.
fn keep_saving<const N: usize>(services: Arc<Services>, chats: [ChatId; N]) {
    let running = services.running.clone();
    store::keep_saving(&running, "group protection", move || {
        let services = services.clone();
        async move {
            let (protected, store) = (&services.protected, services.store.as_deref());
            for chat in chats {
                let _saving = services.guard.turn(("protection", chat)).await;
                save(store, chat, protected.choice(chat)).await?;
            }
            Ok(())
        }
    });
}

/// Without a database, protection lasts until the bot restarts.
async fn save(store: Option<&Store>, chat: ChatId, choice: Option<Choice>) -> anyhow::Result<()> {
    match (store, choice) {
        (Some(store), Some(choice)) => store.protect(chat.0, choice.delete, choice.ai).await,
        (Some(store), None) => store.unprotect(chat.0).await,
        (None, _) => Ok(()),
    }
}

async fn say(bot: &Bot, msg: &Message, text: &str) -> ResponseResult<()> {
    let reply = bot
        .send_message(msg.chat.id, text)
        .reply_parameters(ReplyParameters::new(msg.id).allow_sending_without_reply());
    bot::send(reply).await?;
    Ok(())
}

/// An anonymous admin writes as the group itself.
async fn sent_by_admin(bot: &Bot, msg: &Message, guard: &Guard) -> bool {
    if msg
        .sender_chat
        .as_ref()
        .is_some_and(|sender| sender.id == msg.chat.id)
    {
        return true;
    }
    let Some(user) = &msg.from else {
        return false;
    };
    if guard.refused_admin(msg.chat.id.0, user.id.0) {
        return false;
    }
    match bot.get_chat_member(msg.chat.id, user.id).await {
        Ok(member) if member.is_privileged() => true,
        Ok(_) => {
            guard.refuse_admin(msg.chat.id.0, user.id.0);
            false
        }
        Err(error) => {
            tracing::warn!(
                error = errors::telegram(&error),
                "could not check a group admin"
            );
            false
        }
    }
}

/// Bots only see every group message as an admin, or with privacy mode turned off.
async fn sees_messages(bot: &Bot, chat: ChatId, me: &Me) -> bool {
    if me.can_read_all_group_messages {
        return true;
    }
    match bot.get_chat_member(chat, me.id).await {
        Ok(member) => member.is_privileged(),
        Err(error) => {
            tracing::warn!(
                error = errors::telegram(&error),
                "could not check the bot's own rights"
            );
            false
        }
    }
}

async fn can_delete(bot: &Bot, chat: ChatId, me: &Me) -> bool {
    match bot.get_chat_member(chat, me.id).await {
        Ok(member) => member.kind.can_delete_messages(),
        Err(error) => {
            tracing::warn!(
                error = errors::telegram(&error),
                "could not check the bot's own rights"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const fn choice(delete: bool, ai: bool) -> Choice {
        Choice { delete, ai }
    }

    #[test]
    fn protection_turns_on_and_off_per_group() {
        let protected = Protected::default();
        protected.set(ChatId(-1), Some(choice(true, false)));
        assert!(protected.deletes(ChatId(-1)));
        assert!(!protected.contains(ChatId(-2)) && !protected.deletes(ChatId(-2)));
        protected.set(ChatId(-1), None);
        assert!(!protected.contains(ChatId(-1)));
    }

    #[test]
    fn protect_uses_ai_unless_the_group_chose_otherwise() {
        for (args, now, wants) in [
            (None, None, choice(false, true)),
            (Some("delete"), None, choice(true, true)),
            (Some("noai"), None, choice(false, false)),
            (Some("delete noai"), None, choice(true, false)),
            (Some("no AI"), Some(choice(true, true)), choice(true, false)),
            (Some("please"), None, choice(false, true)),
            // These groups were told that AI isn't used, so only a clear ask changes it.
            (
                Some("delete"),
                Some(choice(false, false)),
                choice(true, false),
            ),
            (
                Some("WARN"),
                Some(choice(true, false)),
                choice(false, false),
            ),
            (
                Some("delete ai"),
                Some(choice(false, false)),
                choice(true, true),
            ),
            (Some("ai"), Some(choice(true, false)), choice(true, true)),
            (None, Some(choice(true, false)), choice(true, true)),
            (Some("warn"), Some(choice(true, true)), choice(false, true)),
        ] {
            assert_eq!(asked(args, now), wants, "{args:?} after {now:?}");
        }
    }

    #[test]
    fn a_group_that_uses_ai_is_always_told() {
        use verdict::Ai;
        for lang in [Lang::Km, Lang::En] {
            for missing in [
                None,
                Some(&verdict::PROTECT_NEEDS_ADMIN),
                Some(&verdict::PROTECT_NEEDS_DELETE),
            ] {
                for delete in [false, true] {
                    let told = |ai, server| {
                        verdict::protected(delete, ai, server, missing, lang)
                            .contains("/protect noai")
                    };
                    assert!(told(true, Ai::Shared) && told(true, Ai::Private));
                    assert!(!told(false, Ai::Shared) && !told(true, Ai::Off));
                }
            }
        }
    }

    #[test]
    fn what_a_group_is_told_is_short_and_honest_about_ai() {
        use verdict::Ai;
        for (lang, outside) in [(Lang::Km, "ក្រុមហ៊ុនខាងក្រៅ"), (Lang::En, "outside company")]
        {
            for (delete, ai) in [(false, false), (false, true), (true, false), (true, true)] {
                let told = verdict::protected(delete, ai, Ai::Shared, None, lang);
                let length = told.chars().count();
                assert!(length <= 480, "{length}: {told}");
                assert_eq!(told.contains(outside), ai, "{told}");
                assert_eq!(told.contains("/protect warn"), delete, "{told}");
                assert_eq!(told.contains("/protect delete"), !delete, "{told}");
                assert!(told.contains("/unprotect"), "{told}");
            }
        }
    }

    #[tokio::test]
    async fn a_group_that_could_not_be_told_gets_no_ai() {
        use crate::guest::tests::{ok, telegram};
        for told in [true, false] {
            let sent = serde_json::to_value(bot::tests::message("group", "sent", None)).unwrap();
            let (bot, _) = telegram(move |method, _| match method {
                "sendMessage" if told => ok(sent.clone()),
                _ => {
                    serde_json::json!({"ok": false, "error_code": 403, "description": "Forbidden"})
                }
            })
            .await;
            let mut msg =
                serde_json::to_value(bot::tests::message("group", "/protect", None)).unwrap();
            // An anonymous admin.
            msg["sender_chat"] = msg["chat"].clone();
            let msg: Message = serde_json::from_value(msg).unwrap();
            let services = Services {
                ai: verdict::Ai::Shared,
                ..bot::tests::services()
            };
            let me = bot::tests::me();
            let done = command(&bot, &msg, &me, &services, true, None, (7, Lang::En)).await;
            assert_eq!(done.is_ok(), told);
            assert_eq!(
                services.protected.choice(msg.chat.id),
                Some(choice(false, told))
            );
        }
    }

    #[tokio::test]
    async fn protection_follows_a_group_that_becomes_a_supergroup() {
        let services = Arc::new(bot::tests::services());
        let protected = &services.protected;
        protected.set(ChatId(-1), Some(choice(true, true)));
        migrate(services.clone(), ChatId(-1), ChatId(-1001));
        assert_eq!(protected.choice(ChatId(-1001)), Some(choice(true, true)));
        assert!(!protected.contains(ChatId(-1)));
        migrate(services.clone(), ChatId(-2), ChatId(-1002));
        assert!(!protected.contains(ChatId(-1002)));
    }

    #[tokio::test]
    async fn a_new_id_is_saved_once_the_database_answers_again() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let secret = "test-secret-that-is-at-least-32-bytes";
        let direct = Store::connect(&url, secret).await.unwrap();
        let (hang, hangs) = tokio::sync::watch::channel(false);
        let proxied = crate::guard::tests::hanging_database(&url, hangs).await;
        let store = Store::connect(&proxied, secret).await.unwrap();
        let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
        let from = ChatId(-(now.as_micros() as i64));
        let to = ChatId(from.0 - 1);
        direct.protect(from.0, true, true).await.unwrap();
        let services = Arc::new(Services {
            store: Some(Arc::new(store)),
            ..bot::tests::services()
        });
        services.protected.set(from, Some(choice(true, true)));

        hang.send_replace(true);
        migrate(services.clone(), from, to);
        // Longer than the first try may take.
        tokio::time::sleep(Duration::from_millis(2_200)).await;
        let saved = async || {
            let chats = direct.protected_chats().await.unwrap();
            chats
                .into_iter()
                .filter(|(chat, ..)| [from.0, to.0].contains(chat))
                .collect::<Vec<_>>()
        };
        assert_eq!(saved().await, [(from.0, true, true)]);
        hang.send_replace(false);
        let moved = async {
            while saved().await != [(to.0, true, true)] {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let moved = tokio::time::timeout(Duration::from_secs(60), moved).await;
        for chat in [from, to] {
            direct.unprotect(chat.0).await.unwrap();
        }
        assert!(moved.is_ok());
    }
}
