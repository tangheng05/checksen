use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use std::sync::Arc;
use teloxide::prelude::*;

use teloxide::types::{ChatMemberUpdated, Me, ReplyParameters};

use checksen::alerts::{self, Problem};
use checksen::verdict::{self, Lang, Text};

use crate::bot::{self, Services};
use crate::errors;
use crate::guard::Guard;
use crate::store::{self, Store};

/// Groups where an admin turned on `/protect`, and whether each deletes High risk messages,
/// kept in memory so every group message can be checked against it for free, and saved when
/// reports are on.
#[derive(Default)]
pub struct Protected(RwLock<HashMap<ChatId, bool>>);

impl Protected {
    pub async fn load(store: Option<&Store>) -> anyhow::Result<Self> {
        let chats = match store {
            Some(store) => store.protected_chats().await?,
            None => Vec::new(),
        };
        let chats = chats
            .into_iter()
            .map(|(chat, delete)| (ChatId(chat), delete))
            .collect();
        Ok(Self(RwLock::new(chats)))
    }

    pub fn contains(&self, chat: ChatId) -> bool {
        self.read().contains_key(&chat)
    }

    /// True when the group's admins chose `/protect delete`.
    pub fn deletes(&self, chat: ChatId) -> bool {
        self.read().get(&chat).copied().unwrap_or(false)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<ChatId, bool>> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Turning protection on keeps the group's choice about deleting.
    pub fn set(&self, chat: ChatId, on: bool, delete: Option<bool>) {
        let mut chats = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if on {
            let deletes = chats.entry(chat).or_insert(false);
            if let Some(delete) = delete {
                *deletes = delete;
            }
        } else {
            chats.remove(&chat);
        }
    }
}

/// What `/protect delete` or `/protect warn` asks for; anything else keeps the current choice.
pub fn mode(args: Option<&str>) -> Option<bool> {
    match args?.to_lowercase().as_str() {
        "delete" => Some(true),
        "warn" => Some(false),
        _ => None,
    }
}

/// `/protect` and `/unprotect`, which only a group's admins may use.
pub async fn command(
    bot: &Bot,
    msg: &Message,
    me: &Me,
    services: &Services,
    on: bool,
    delete: Option<bool>,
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
            say(bot, msg, refusal, lang).await?;
        }
        return Ok(());
    }
    let saving = services.guard.turn(("protection", chat)).await;
    let saved = save(store, chat, on, delete).await;
    if saved.is_ok() {
        protected.set(chat, on, delete);
    }
    drop(saving);
    let reply = if let Err(error) = saved {
        tracing::warn!(%error, "could not save group protection");
        &verdict::PROTECT_FAILED
    } else {
        let deletes = protected.deletes(chat);
        match on {
            true if deletes && !can_delete(bot, chat, me).await => &verdict::PROTECT_NEEDS_DELETE,
            true if !sees_messages(bot, chat, me).await => &verdict::PROTECT_NEEDS_ADMIN,
            true => protected_text(deletes),
            false => &verdict::PROTECT_OFF,
        }
    };
    say(bot, msg, reply, lang).await
}

fn protected_text(deletes: bool) -> &'static Text {
    match deletes {
        true => &verdict::PROTECT_ON_DELETE,
        false => &verdict::PROTECT_ON,
    }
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
    let protected = &services.protected;
    if !protected.contains(chat) {
        return Ok(());
    }
    if !update.new_chat_member.is_present() {
        protected.set(chat, false, None);
        keep_saving(services, [chat]);
    } else if update.new_chat_member.is_privileged() && !update.old_chat_member.is_privileged() {
        let lang = services.guard.language(update.from.id.0, None);
        let text = protected_text(protected.deletes(chat));
        errors::noted(bot.send_message(chat, text.get(lang)).await)?;
    }
    Ok(())
}

/// Telegram gives a group a new id when it becomes a supergroup, which making the bot an
/// admin can trigger, so protection moves with it.
pub fn migrate(services: Arc<Services>, from: ChatId, to: ChatId) {
    let protected = &services.protected;
    if !protected.contains(from) {
        return;
    }
    let delete = Some(protected.deletes(from));
    protected.set(to, true, delete);
    protected.set(from, false, None);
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
                let delete = protected.read().get(&chat).copied();
                save(store, chat, delete.is_some(), delete).await?;
            }
            Ok(())
        }
    });
}

/// Without a database, protection lasts until the bot restarts.
async fn save(
    store: Option<&Store>,
    chat: ChatId,
    on: bool,
    delete: Option<bool>,
) -> anyhow::Result<()> {
    match (store, delete) {
        (Some(store), Some(delete)) if on => store.set_delete_high_risk(chat.0, delete).await,
        (Some(store), _) => store.set_protected(chat.0, on).await,
        (None, _) => Ok(()),
    }
}

async fn say(bot: &Bot, msg: &Message, text: &Text, lang: Lang) -> ResponseResult<()> {
    let reply = bot
        .send_message(msg.chat.id, text.get(lang))
        .reply_parameters(ReplyParameters::new(msg.id).allow_sending_without_reply());
    errors::noted(reply.await)?;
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

    #[test]
    fn protection_turns_on_and_off_per_group() {
        let protected = Protected::default();
        protected.set(ChatId(-1), true, None);
        assert!(protected.contains(ChatId(-1)));
        assert!(!protected.contains(ChatId(-2)));
        protected.set(ChatId(-1), false, None);
        assert!(!protected.contains(ChatId(-1)));
    }

    #[test]
    fn deleting_is_chosen_with_protect_delete_and_kept_by_plain_protect() {
        assert_eq!(mode(Some("delete")), Some(true));
        assert_eq!(mode(Some("WARN")), Some(false));
        assert_eq!(mode(Some("please")), None);
        assert_eq!(mode(None), None);
        let protected = Protected::default();
        protected.set(ChatId(-1), true, None);
        assert!(!protected.deletes(ChatId(-1)));
        protected.set(ChatId(-1), true, Some(true));
        assert!(protected.deletes(ChatId(-1)));
        protected.set(ChatId(-1), true, None);
        assert!(protected.deletes(ChatId(-1)));
        protected.set(ChatId(-1), true, Some(false));
        assert!(!protected.deletes(ChatId(-1)));
        assert!(!protected.deletes(ChatId(-2)));
    }

    #[tokio::test]
    async fn protection_follows_a_group_that_becomes_a_supergroup() {
        let services = Arc::new(bot::tests::services());
        let protected = &services.protected;
        protected.set(ChatId(-1), true, Some(true));
        migrate(services.clone(), ChatId(-1), ChatId(-1001));
        assert!(protected.contains(ChatId(-1001)) && protected.deletes(ChatId(-1001)));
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
        direct.set_delete_high_risk(from.0, true).await.unwrap();
        let services = Arc::new(Services {
            store: Some(Arc::new(store)),
            ..bot::tests::services()
        });
        services.protected.set(from, true, Some(true));

        hang.send_replace(true);
        migrate(services.clone(), from, to);
        // Longer than the first try may take.
        tokio::time::sleep(Duration::from_millis(2_200)).await;
        let saved = async || {
            let chats = direct.protected_chats().await.unwrap();
            chats
                .into_iter()
                .filter(|(chat, _)| [from.0, to.0].contains(chat))
                .collect::<Vec<_>>()
        };
        assert_eq!(saved().await, [(from.0, true)]);
        hang.send_replace(false);
        let moved = async {
            while saved().await != [(to.0, true)] {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let moved = tokio::time::timeout(Duration::from_secs(60), moved).await;
        for chat in [from, to] {
            direct.set_protected(chat.0, false).await.unwrap();
        }
        assert!(moved.is_ok());
    }
}
