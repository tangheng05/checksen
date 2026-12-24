use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use std::sync::Arc;
use teloxide::prelude::*;

use teloxide::types::{ChatMemberUpdated, Me, ReplyParameters};

use checksen::verdict::{self, Lang, Text};

use crate::bot::{self, Services};
use crate::errors;
use crate::guard::Guard;
use crate::store::Store;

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
    let reply = if let Err(error) = save(store, chat, on, delete).await {
        tracing::warn!(%error, "could not save group protection");
        &verdict::PROTECT_FAILED
    } else {
        protected.set(chat, on, delete);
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
    let protected = &services.protected;
    if !protected.contains(chat) {
        return Ok(());
    }
    if !update.new_chat_member.is_present() {
        protected.set(chat, false, None);
        if let Err(error) = save(services.store.as_deref(), chat, false, None).await {
            tracing::warn!(%error, "could not forget a group that removed the bot");
        }
    } else if update.new_chat_member.is_privileged() && !update.old_chat_member.is_privileged() {
        let lang = services.guard.language(update.from.id.0, None);
        let text = protected_text(protected.deletes(chat));
        bot.send_message(chat, text.get(lang)).await?;
    }
    Ok(())
}

/// Telegram gives a group a new id when it becomes a supergroup, which making the bot an
/// admin can trigger, so protection moves with it.
pub async fn migrate(protected: &Protected, store: Option<&Store>, from: ChatId, to: ChatId) {
    if !protected.contains(from) {
        return;
    }
    let delete = Some(protected.deletes(from));
    protected.set(to, true, delete);
    protected.set(from, false, None);
    let saved = async {
        save(store, to, true, delete).await?;
        save(store, from, false, None).await
    };
    if let Err(error) = saved.await {
        tracing::warn!(%error, "could not move group protection to the new group id");
    }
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
    bot.send_message(msg.chat.id, text.get(lang))
        .reply_parameters(ReplyParameters::new(msg.id).allow_sending_without_reply())
        .await?;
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
        let protected = Protected::default();
        protected.set(ChatId(-1), true, Some(true));
        migrate(&protected, None, ChatId(-1), ChatId(-1001)).await;
        assert!(protected.contains(ChatId(-1001)) && protected.deletes(ChatId(-1001)));
        assert!(!protected.contains(ChatId(-1)));
        migrate(&protected, None, ChatId(-2), ChatId(-1002)).await;
        assert!(!protected.contains(ChatId(-1002)));
    }
}
