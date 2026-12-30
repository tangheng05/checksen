//! Guest Mode: someone tags `@CheckSen_bot` in a chat the bot isn't in, and it answers once, there.
//! teloxide 0.17 doesn't know these updates, and its dispatcher logs whole updates it can't read,
//! so they are taken out of the stream first and answered with raw API calls.

use std::collections::{HashMap, VecDeque};
use std::future::ready;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use futures::StreamExt;
use futures::stream::BoxStream;
use serde::Deserialize;
use serde_json::{Value, json};
use teloxide::RequestError;
use teloxide::prelude::*;
use teloxide::stop::StopToken;
use teloxide::types::{
    AllowedUpdate, InputMessageContentText, Me, MediaKind, MessageEntity, MessageEntityKind,
    MessageKind, ParseMode, Recipient, UpdateKind,
};
use teloxide::update_listeners::{AsUpdateStream, UpdateListener};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::task::{Id, JoinHandle, JoinSet};

use checksen::alerts::{self, Problem};
use checksen::verdict::{self, Lang};

use crate::bot::{self, Services};
use crate::errors;
use crate::guard::{Admission, Guard, Reply};
use crate::inline;
use crate::panics;
use crate::updates::Polling;

/// Together under 15 seconds, the most this may hold up the bot's start.
const ALLOW_TRIES: u32 = 3;
const ALLOW_TIMEOUT: Duration = Duration::from_secs(4);
const ALLOW_PAUSE: Duration = Duration::from_secs(1);
const MAX_RUNNING: usize = 16;
const MAX_WAITING: usize = 200;

/// Every kind of update the dispatcher handles, and the one it can't.
const ALLOWED_UPDATES: [&str; 9] = [
    "message",
    "edited_message",
    "business_connection",
    "business_message",
    "edited_business_message",
    "inline_query",
    "my_chat_member",
    "callback_query",
    "guest_message",
];

/// Someone's tag, and the id that lets the bot answer it once.
pub struct Guest {
    query_id: String,
    message: Message,
}

fn parse(update: &Value) -> Option<Guest> {
    let message = update.get("guest_message")?;
    let query_id = message.get("guest_query_id")?.as_str()?;
    Some(Guest {
        query_id: Some(query_id).filter(|id| !id.is_empty())?.to_owned(),
        message: Message::deserialize(message).ok()?,
    })
}

#[derive(Deserialize)]
struct Answer {
    ok: bool,
    #[serde(default)]
    result: Value,
    error_code: Option<i64>,
    #[serde(default)]
    description: String,
}

/// Nobody can answer the tag any more, which is no failure of the bot.
#[derive(Debug)]
struct TooLate;

impl std::fmt::Display for TooLate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("too late to answer")
    }
}

impl std::error::Error for TooLate {}

/// Errors never carry the URL, which holds the bot token, or Telegram's words, which can quote
/// the message.
async fn call(bot: &Bot, method: &str, body: &Value) -> anyhow::Result<Value> {
    let mut url = bot.api_url();
    url.path_segments_mut()
        .ok()
        .context("the Bot API address can't have a path")?
        .push(&format!("bot{}", bot.token()))
        .push(method);
    let request = bot.client().post(url).json(body);
    let response = request.send().await.map_err(reqwest::Error::without_url)?;
    let body = response
        .bytes()
        .await
        .map_err(reqwest::Error::without_url)?;
    let answer: Answer = serde_json::from_slice(&body)
        .ok()
        .context("unreadable answer")?;
    anyhow::ensure!(!answer.description.contains("query is too old"), TooLate);
    let code = answer.error_code.unwrap_or_default();
    anyhow::ensure!(answer.ok, "Telegram answered with error {code}");
    Ok(answer.result)
}

/// Telegram keeps this list for later calls that leave it out. No offset, so nothing is confirmed.
async fn allow_guest_updates(bot: &Bot) -> anyhow::Result<()> {
    let body = json!({"timeout": 0, "limit": 1, "allowed_updates": ALLOWED_UPDATES});
    call(bot, "getUpdates", &body).await.map(drop)
}

async fn allow_with_retries(bot: &Bot, each: Duration, pause: Duration) -> anyhow::Result<()> {
    let mut tried = 1;
    loop {
        let allowed = match tokio::time::timeout(each, allow_guest_updates(bot)).await {
            Ok(allowed) => allowed,
            Err(_) => Err(anyhow::anyhow!("no answer in time")),
        };
        if allowed.is_ok() || tried == ALLOW_TRIES {
            return allowed;
        }
        tried += 1;
        tokio::time::sleep(pause).await;
    }
}

/// Says in the log why tags in other chats would never arrive.
pub async fn log_mode(bot: Bot) {
    match is_on(&bot).await {
        Ok(Some(true)) => {}
        Ok(Some(false)) => tracing::warn!(
            "Guest Mode is off; turn it on for this bot in @BotFather to let people tag it in any chat"
        ),
        Ok(None) => tracing::warn!(
            "the Bot API server doesn't know Guest Mode and may be too old, so tags in other chats go unanswered"
        ),
        Err(error) => tracing::warn!(%error, "could not see whether Guest Mode is on"),
    }
}

/// Whether Guest Mode is on in BotFather, which teloxide's `Me` doesn't say. None when the server
/// doesn't say either.
async fn is_on(bot: &Bot) -> anyhow::Result<Option<bool>> {
    let me = call(bot, "getMe", &json!({})).await?;
    Ok(me["supports_guest_queries"].as_bool())
}

/// Passes on what the dispatcher can read, and sends tags to `answer_all`.
pub struct Listener<L> {
    inner: L,
    guests: UnboundedSender<Guest>,
    /// `allow_guest_updates` worked, so the dispatcher's own list mustn't replace it.
    keeps_allowed: bool,
}

/// Long polling, with guest updates when Telegram allows them.
pub async fn listen(
    bot: &Bot,
    alerts: Option<Recipient>,
    guests: UnboundedSender<Guest>,
) -> Listener<Polling> {
    // First, because it removes a webhook, and getUpdates fails while there is one.
    let inner = Polling::new(bot.clone(), alerts).await;
    let allowed = allow_with_retries(bot, ALLOW_TIMEOUT, ALLOW_PAUSE).await;
    if let Err(error) = &allowed {
        tracing::warn!(%error, "could not ask for guest updates; tags in other chats go unanswered");
        alerts::note(Problem::GuestRefused);
    }
    Listener {
        inner,
        guests,
        keeps_allowed: allowed.is_ok(),
    }
}

impl<L: UpdateListener> UpdateListener for Listener<L>
where
    Self: for<'a> AsUpdateStream<'a, StreamErr = L::Err>,
{
    type Err = L::Err;

    fn stop_token(&mut self) -> StopToken {
        self.inner.stop_token()
    }

    fn hint_allowed_updates(&mut self, hint: &mut dyn Iterator<Item = AllowedUpdate>) {
        if !self.keeps_allowed {
            self.inner.hint_allowed_updates(hint);
        }
    }
}

impl<'a, L: AsUpdateStream<'a>> AsUpdateStream<'a> for Listener<L>
where
    L::StreamErr: Send + 'a,
{
    type StreamErr = L::StreamErr;
    type Stream = BoxStream<'a, Result<Update, L::StreamErr>>;

    fn as_stream(&'a mut self) -> Self::Stream {
        let guests = &self.guests;
        self.inner
            .as_stream()
            .filter_map(move |update| ready(readable(update, guests)))
            .boxed()
    }
}

fn readable<E>(
    update: Result<Update, E>,
    guests: &UnboundedSender<Guest>,
) -> Option<Result<Update, E>> {
    let Ok(Update {
        kind: UpdateKind::Error(raw),
        ..
    }) = &update
    else {
        return Some(update);
    };
    match parse(raw) {
        Some(guest) => {
            let _ = guests.send(guest);
        }
        None => {
            tracing::warn!(kind = kind(raw), "skipped an update the bot can't read");
        }
    }
    None
}

/// Unlike teloxide's own handler, never logs the updates in an unreadable answer.
pub async fn log_poll_error(error: RequestError) {
    tracing::error!(error = errors::telegram(&error), "could not get updates");
}

/// Unlike teloxide's own handler, never logs the update itself.
pub async fn log_unhandled(update: Arc<Update>) {
    let raw = serde_json::to_value(&*update).unwrap_or_default();
    tracing::warn!(kind = kind(&raw), "skipped an update nothing handles");
}

/// An update's one field besides its id, which names what it is.
fn kind(raw: &Value) -> Option<&str> {
    let mut fields = raw.as_object()?.keys();
    fields
        .find(|field| *field != "update_id")
        .map(String::as_str)
}

/// A tag that counted against its asker's limit.
struct Tag {
    guest: Guest,
    asker: u64,
    over_limit: bool,
}

/// None for a bot's tag, a repeat, or someone already told they're over the limit, so none of
/// them takes a place in the queue.
fn admit(guest: Guest, guard: &Guard) -> Option<Tag> {
    // The bot's own help names it, so answering bots could go around in circles.
    if bot::sent_by_bot(&guest.message) || !guard.first_guest_query(&guest.query_id) {
        return None;
    }
    alerts::note(Problem::Tags);
    let asker = asker(&guest.message, guard);
    let over_limit = match guard.admit(asker) {
        Admission::Allowed => false,
        Admission::LimitReached => true,
        Admission::Silent => return None,
    };
    Some(Tag {
        guest,
        asker,
        over_limit,
    })
}

/// Answers tags as they come, one at a time for each asker, and returns when the listener is gone
/// and all are answered.
pub async fn answer_all(
    bot: Bot,
    me: Me,
    services: Arc<Services>,
    mut guests: UnboundedReceiver<Guest>,
) {
    let mut answering = JoinSet::new();
    let mut askers: HashMap<Id, u64> = HashMap::new();
    let mut waiting: VecDeque<Tag> = VecDeque::new();
    let mut dropped = 0;
    let mut open = true;
    while open || !answering.is_empty() {
        tokio::select! {
            guest = guests.recv(), if open => match guest {
                Some(guest) => waiting.extend(admit(guest, &services.guard)),
                None => open = false,
            },
            Some(done) = answering.join_next_with_id() => {
                let id = done.map_or_else(|error| error.id(), |(id, ())| id);
                askers.remove(&id);
            }
        }
        while askers.len() < MAX_RUNNING
            && let Some(next) = waiting
                .iter()
                .position(|tag| !askers.values().any(|asker| *asker == tag.asker))
            && let Some(tag) = waiting.remove(next)
        {
            let asker = tag.asker;
            let task = answering.spawn(answer(bot.clone(), tag, me.clone(), services.clone()));
            askers.insert(task.id(), asker);
        }
        if waiting.len() > MAX_WAITING {
            waiting.pop_back();
            dropped += 1;
        } else if dropped > 0 && waiting.len() < MAX_WAITING {
            tracing::warn!(dropped, "too many tags at once");
            dropped = 0;
        }
    }
}

/// Lets the tags already taken be answered, but not for longer than `limit`.
pub async fn finish(mut answering: JoinHandle<()>, limit: Duration) {
    match tokio::time::timeout(limit, &mut answering).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            let error = panics::ended(&error);
            tracing::warn!(error, "could not finish answering tags");
        }
        Err(_) => {
            answering.abort();
            tracing::warn!("stopped before every tag was answered");
        }
    }
}

async fn answer(bot: Bot, tag: Tag, me: Me, services: Arc<Services>) {
    let Guest { query_id, message } = tag.guest;
    let lang = language(&message, &services).await;
    let target = target(message, &me);
    let content = if tag.over_limit {
        InputMessageContentText::new(verdict::RATE_LIMITED.get(lang))
    } else if target.text() == Some("") {
        InputMessageContentText::new(verdict::GREETING.get(lang))
    } else {
        let reply = bot::guest_reply(&bot, &target, &me, tag.asker, lang, &services).await;
        content(&reply, lang)
    };
    let result = inline::article("CheckSen", "", content);
    let body = json!({"guest_query_id": query_id, "result": result});
    let answered = call(&bot, "answerGuestQuery", &body).await;
    if !answered.as_ref().is_err_and(|error| error.is::<TooLate>()) {
        alerts::tried(Problem::Replies, answered.is_ok());
    }
    if let Err(error) = answered {
        tracing::warn!(%error, "could not answer a tag");
    }
}

/// Whose limit a tag counts against. A chat gets its own key, since the bot may know a chat with
/// the same id.
fn asker(message: &Message, guard: &Guard) -> u64 {
    match (&message.sender_chat, &message.from) {
        (None, Some(user)) => user.id.0,
        (chat, _) => {
            let chat = chat.as_ref().unwrap_or(&message.chat);
            guard.key(("guest chat", chat.id))
        }
    }
}

/// The asker's saved language; nothing is learned from the tag.
async fn language(message: &Message, services: &Services) -> Lang {
    match (&message.sender_chat, &message.from) {
        (None, Some(user)) => {
            let store = services.store.as_deref();
            services.guard.saved_language(user.id.0, None, store).await
        }
        _ => Lang::Km,
    }
}

/// What to check: the message replied to, or else the tag's own words.
fn target(mut message: Message, me: &Me) -> Message {
    if let Some(replied) = message.reply_to_message()
        && !bot::adds_to_own_words(&message, me)
    {
        return replied.clone();
    }
    if let MessageKind::Common(common) = &mut message.kind {
        let (caption, entities) = match &mut common.media_kind {
            MediaKind::Text(media) => {
                cut_mentions(&mut media.text, &mut media.entities, me);
                return message;
            }
            MediaKind::Animation(media) => (&mut media.caption, &mut media.caption_entities),
            MediaKind::Audio(media) => (&mut media.caption, &mut media.caption_entities),
            MediaKind::Document(media) => (&mut media.caption, &mut media.caption_entities),
            MediaKind::Photo(media) => (&mut media.caption, &mut media.caption_entities),
            MediaKind::Video(media) => (&mut media.caption, &mut media.caption_entities),
            MediaKind::Voice(media) => (&mut media.caption, &mut media.caption_entities),
            _ => return message,
        };
        if let Some(text) = caption {
            cut_mentions(text, entities, me);
        }
        caption.take_if(|text| text.is_empty());
    }
    message
}

/// Cuts `@CheckSen_bot` and the space after it, and moves the other entities to match.
fn cut_mentions(text: &mut String, entities: &mut Vec<MessageEntity>, me: &Me) {
    let mention = me.mention();
    let mut units: Vec<u16> = text.encode_utf16().collect();
    let space = |unit: &&u16| char::from_u32(u32::from(**unit)).is_some_and(char::is_whitespace);
    while let Some(tag) = entities.iter().position(|entity| {
        let name = units.get(entity.offset..entity.offset + entity.length);
        entity.kind == MessageEntityKind::Mention
            && name
                .is_some_and(|name| String::from_utf16_lossy(name).eq_ignore_ascii_case(&mention))
    }) {
        let tag = entities.remove(tag);
        let (mut start, mut end) = (tag.offset, tag.offset + tag.length);
        end += units[end..].iter().take_while(space).count();
        if end == units.len() {
            start -= units[..start].iter().rev().take_while(space).count();
        }
        units.drain(start..end);
        let moved = |at: usize| {
            if at < end {
                at.min(start)
            } else {
                at - (end - start)
            }
        };
        for entity in entities.iter_mut() {
            let stop = moved(entity.offset + entity.length);
            entity.offset = moved(entity.offset);
            entity.length = stop - entity.offset;
        }
    }
    entities.retain(|entity| entity.length > 0);
    *text = String::from_utf16_lossy(&units);
}

/// One message without buttons.
fn content(reply: &Reply, lang: Lang) -> InputMessageContentText {
    if reply.devices {
        return InputMessageContentText::new(verdict::OPENED_FILE.get(lang));
    }
    if !reply.html {
        return InputMessageContentText::new(reply.text.as_str());
    }
    let link_only = || verdict::fit(&reply.link_only.as_ref()?.text);
    match verdict::fit(&reply.text).or_else(link_only) {
        Some(html) => InputMessageContentText::new(html).parse_mode(ParseMode::Html),
        None => InputMessageContentText::new(verdict::REPLY_FAILED.get(lang)),
    }
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{LazyLock, Mutex};

    use crate::guard::ModelCall;
    use crate::store::{REPORT_THRESHOLD, Store};
    use checksen::analyzers::indicators;
    use checksen::analyzers::intent::{self, Intent};
    use checksen::analyzers::llm::{Media, ScamCategory, Transcriber};
    use checksen::analyzers::text;
    use checksen::verdict::Text;
    use futures::future::BoxFuture;
    use teloxide::dispatching::{DefaultKey, DispatcherBuilder};
    use teloxide::stop::mk_stop_token;
    use teloxide::types::{ChatId, MessageId};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc::unbounded_channel;
    use tracing::Dispatch;
    use tracing::subscriber::NoSubscriber;

    use super::*;

    /// Answers one tag the way `main` does.
    async fn handle(bot: Bot, guest: Guest, me: Me, services: Arc<Services>) {
        answer_each([guest], &bot, me, &services).await;
    }

    async fn answer_each(
        tags: impl IntoIterator<Item = Guest>,
        bot: &Bot,
        me: Me,
        services: &Arc<Services>,
    ) {
        let (guests, queue) = unbounded_channel();
        for tag in tags {
            assert!(guests.send(tag).is_ok());
        }
        drop(guests);
        answer_all(bot.clone(), me, services.clone(), queue).await;
    }

    const TOKEN: &str = "123456:NOT-A-REAL-TOKEN";
    const SCAM: &str = "Send me the OTP code now";

    /// What the bot asked a stand-in for Telegram, by method.
    #[derive(Clone, Default)]
    pub struct Calls(Arc<Mutex<Vec<(String, Value)>>>);

    impl Calls {
        pub fn of(&self, method: &str) -> Vec<Value> {
            let calls = self.0.lock().unwrap();
            let named = calls.iter().filter(|(name, _)| name == method);
            named.map(|(_, body)| body.clone()).collect()
        }

        pub fn without(&self, method: &str) -> Self {
            let mut calls = self.0.lock().unwrap().clone();
            calls.retain(|(name, _)| name != method);
            Self(Arc::new(Mutex::new(calls)))
        }

        pub fn methods(&self) -> Vec<String> {
            let calls = self.0.lock().unwrap();
            calls.iter().map(|(name, _)| name.clone()).collect()
        }
    }

    fn bot_at(address: std::net::SocketAddr) -> Bot {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        Bot::with_client(TOKEN, client)
            .set_api_url(format!("http://{address}/custom").parse().unwrap())
    }

    /// A Bot API server on this machine; `answer` gets the method and its body.
    pub async fn telegram(
        answer: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> (Bot, Calls) {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bot = bot_at(server.local_addr().unwrap());
        let calls = Calls::default();
        let (seen, answer) = (calls.clone(), Arc::new(answer));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = server.accept().await {
                let (seen, answer) = (seen.clone(), answer.clone());
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let (head, body) = loop {
                        if socket.read_buf(&mut request).await.unwrap() == 0 {
                            return;
                        }
                        let text = String::from_utf8_lossy(&request);
                        let Some((head, body)) = text.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let length = head
                            .lines()
                            .filter_map(|line| line.split_once(": "))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .map_or(0, |(_, length)| length.parse().unwrap());
                        if request.len() >= head.len() + 4 + length {
                            break (head.to_owned(), body.to_owned());
                        }
                    };
                    let path = head.split(' ').nth(1).unwrap();
                    let answer = if path.starts_with(&format!("/custom/file/bot{TOKEN}/")) {
                        "the file".to_owned()
                    } else {
                        let method = path.strip_prefix(&format!("/custom/bot{TOKEN}/")).unwrap();
                        let method = method[..1].to_lowercase() + &method[1..];
                        let body = serde_json::from_str(&body).unwrap_or_else(|_| form(&body));
                        let answer = answer(&method, &body);
                        seen.0.lock().unwrap().push((method.clone(), body));
                        if method == "getUpdates" && answer["result"] == json!([]) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        answer.to_string()
                    };
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    );
                    let _ = socket.write_all(answer.as_bytes()).await;
                });
            }
        });
        (bot, calls)
    }

    /// The fields of a request that uploads something, with "a file" for each file.
    fn form(body: &str) -> Value {
        let fields = body.split("name=\"").skip(1).filter_map(|part| {
            let (name, rest) = part.split_once('"')?;
            let (head, value) = rest.split_once("\r\n\r\n")?;
            let value = value.split("\r\n--").next()?;
            Some(match head.contains("filename") {
                true => (name.to_owned(), json!("a file")),
                false => (name.to_owned(), json!(value)),
            })
        });
        match fields.collect::<serde_json::Map<_, _>>() {
            fields if fields.is_empty() => Value::Null,
            fields => fields.into(),
        }
    }

    pub fn ok(result: Value) -> Value {
        json!({"ok": true, "result": result})
    }

    fn accepts(method: &str, _: &Value) -> Value {
        match method {
            "getMe" => {
                let mut me = serde_json::to_value(bot::tests::me()).unwrap();
                me["supports_guest_queries"] = true.into();
                ok(me)
            }
            "getWebhookInfo" => ok(json!({
                "url": "", "has_custom_certificate": false, "pending_update_count": 0,
            })),
            "getUpdates" => ok(json!([])),
            "answerGuestQuery" => ok(json!({"inline_message_id": "i"})),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        }
    }

    /// Someone (7) tagging the bot in a chat between two other people, unless `extra` says otherwise.
    fn guest_update(query_id: &str, extra: Value) -> Value {
        let mut message = json!({
            "message_id": 40, "date": 0, "guest_query_id": query_id,
            "chat": {"id": 8, "type": "private", "first_name": "Dara"},
            "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
        });
        for (field, value) in extra.as_object().unwrap() {
            message[field] = value.clone();
        }
        json!({"update_id": 10, "guest_message": message})
    }

    fn tag(text: &str) -> Value {
        let at = text.to_lowercase().find("@checksen_bot").unwrap();
        let offset = text[..at].encode_utf16().count();
        json!({"text": text, "entities": [{"type": "mention", "offset": offset, "length": 13}]})
    }

    fn tag_on(extra: Value) -> Value {
        let mut replied = json!({
            "message_id": 39, "date": 0,
            "chat": {"id": 8, "type": "private", "first_name": "Dara"},
            "from": {"id": 8, "is_bot": false, "first_name": "Dara"},
        });
        for (field, value) in extra.as_object().unwrap() {
            replied[field] = value.clone();
        }
        let mut tag = tag("@CheckSen_bot is this real?");
        tag["reply_to_message"] = replied;
        tag
    }

    fn guest(query_id: &str, extra: Value) -> Guest {
        parse(&guest_update(query_id, extra)).expect("a guest update")
    }

    fn english(services: &Services) {
        services.guard.language(7, Some(Lang::En));
    }

    /// The content of the one answer to `extra`.
    async fn answer_to(extra: Value, services: &Arc<Services>) -> Value {
        let (bot, calls) = telegram(accepts).await;
        handle(bot, guest("q", extra), bot::tests::me(), services.clone()).await;
        let answers = calls.of("answerGuestQuery");
        assert_eq!(answers.len(), 1, "{:?}", calls.methods());
        assert!(answers[0]["result"].get("reply_markup").is_none());
        answers[0]["result"]["input_message_content"].clone()
    }

    #[test]
    fn a_guest_update_is_read_with_the_message_it_replies_to() {
        let update = guest_update("q1", tag_on(json!({"text": SCAM})));
        let guest = parse(&update).expect("a guest update");
        assert_eq!(guest.query_id, "q1");
        assert_eq!(guest.message.from.as_ref().unwrap().id, UserId(7));
        let replied = guest.message.reply_to_message().unwrap();
        assert_eq!(replied.text(), Some(SCAM));
    }

    #[test]
    fn broken_and_ordinary_updates_are_not_guests() {
        let good = guest_update("q1", tag("@CheckSen_bot hi"));
        for field in ["guest_query_id", "date", "chat"] {
            let mut broken = good.clone();
            let message = broken["guest_message"].as_object_mut().unwrap();
            message.remove(field);
            assert!(parse(&broken).is_none(), "{field}");
        }
        assert!(parse(&guest_update("", tag("@CheckSen_bot hi"))).is_none());
        let message = good["guest_message"].clone();
        assert!(parse(&json!({"update_id": 1, "message": message})).is_none());
        assert!(parse(&json!({})).is_none());
    }

    /// Gives fixed updates and keeps what it was hinted.
    #[derive(Default)]
    struct Fake {
        updates: Vec<Update>,
        hinted: Arc<Mutex<Vec<AllowedUpdate>>>,
    }

    impl UpdateListener for Fake {
        type Err = RequestError;

        fn stop_token(&mut self) -> StopToken {
            mk_stop_token().0
        }

        fn hint_allowed_updates(&mut self, hint: &mut dyn Iterator<Item = AllowedUpdate>) {
            self.hinted.lock().unwrap().extend(hint);
        }
    }

    impl<'a> AsUpdateStream<'a> for Fake {
        type StreamErr = RequestError;
        type Stream = BoxStream<'a, Result<Update, RequestError>>;

        fn as_stream(&'a mut self) -> Self::Stream {
            futures::stream::iter(self.updates.drain(..).map(Ok)).boxed()
        }
    }

    /// From text, as teloxide does; it can't read an `Update` from a `Value`.
    pub fn read(raw: &Value) -> Update {
        serde_json::from_str(&raw.to_string()).unwrap()
    }

    fn unread(raw: Value) -> Update {
        let mut update = read(&raw);
        assert!(matches!(update.kind, UpdateKind::Error(_)));
        update.kind = UpdateKind::Error(raw);
        update
    }

    #[derive(Clone, Default)]
    pub struct Log(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(line);
            Ok(line.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        pub fn start(&self) -> tracing::subscriber::DefaultGuard {
            // With only one collector, a line another test writes first is turned off for all.
            static OTHERS: LazyLock<[Dispatch; 2]> =
                LazyLock::new(|| [(); 2].map(|()| Dispatch::new(NoSubscriber::new())));
            LazyLock::force(&OTHERS);
            let log = self.clone();
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .with_writer(move || log.clone())
                    .finish(),
            )
        }

        pub fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn a_log_has_the_lines_another_test_writes_first() {
        let line = || tracing::debug!("written by two threads");
        let log = Log::default();
        let _logging = log.start();
        std::thread::spawn(line).join().unwrap();
        line();
        assert_eq!(log.text().matches("written by two threads").count(), 1);
    }

    #[tokio::test]
    async fn only_updates_the_dispatcher_can_read_pass_and_the_rest_are_logged_by_name() {
        let ordinary = read(&json!({
            "update_id": 9,
            "message": {
                "message_id": 1, "date": 0, "text": "hello",
                "chat": {"id": 7, "type": "private", "first_name": "Sok"},
                "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
            },
        }));
        let mut broken = guest_update("q2", tag_on(json!({"text": SCAM})));
        broken["guest_message"]["date"] = SCAM.into();
        let updates = vec![
            ordinary.clone(),
            unread(guest_update("q1", tag_on(json!({"text": SCAM})))),
            unread(json!({"update_id": 11, "secret_note": {"text": SCAM}})),
            unread(broken),
        ];
        let (guests, mut queue) = unbounded_channel();
        let mut listener = Listener {
            inner: Fake {
                updates,
                ..Fake::default()
            },
            guests,
            keeps_allowed: true,
        };
        let log = Log::default();
        let logging = log.start();
        let passed: Vec<_> = listener.as_stream().collect().await;
        drop(logging);
        let passed: Vec<Update> = passed.into_iter().map(Result::unwrap).collect();
        assert_eq!(passed, [ordinary]);
        assert_eq!(queue.try_recv().expect("one guest").query_id, "q1");
        assert!(queue.try_recv().is_err());
        let log = log.text();
        assert!(log.contains("secret_note") && log.contains("guest_message"));
        assert!(!log.contains("OTP"), "{log}");
    }

    /// Runs these updates through the dispatcher `main` uses, until all are handled.
    pub async fn dispatch(bot: &Bot, services: &Arc<Services>, updates: Vec<Update>) {
        feed(crate::dispatcher(bot.clone(), services.clone()), updates).await;
        finish_running(services).await;
    }

    async fn finish_running(services: &Services) {
        services.running.close();
        services.running.wait().await;
        services.running.reopen();
    }

    pub async fn feed(
        dispatcher: DispatcherBuilder<Bot, RequestError, DefaultKey>,
        updates: Vec<Update>,
    ) {
        let updates = Fake {
            updates,
            ..Fake::default()
        };
        dispatcher
            .build()
            .dispatch_with_listener(updates, Arc::new(log_poll_error))
            .await;
    }

    /// Tags the bot this often, each delivered twice.
    pub fn tags(guard: &Guard, times: usize) {
        for id in 0..times {
            for _ in 0..2 {
                admit(guest(&format!("t{id}"), tag("@CheckSen_bot hi")), guard);
            }
        }
    }

    pub async fn answer_a_tag(id: &str, bot: Bot, services: &Arc<Services>) {
        let guest = guest(id, tag("@CheckSen_bot hi"));
        handle(bot, guest, bot::tests::me(), services.clone()).await;
    }

    #[tokio::test]
    async fn telegram_is_asked_for_every_kind_the_dispatcher_handles() {
        let (bot, _) = telegram(accepts).await;
        let hinted = Arc::default();
        let fake = Fake {
            hinted: Arc::clone(&hinted),
            ..Fake::default()
        };
        let services = Arc::new(bot::tests::services());
        crate::dispatcher(bot, services)
            .build()
            .dispatch_with_listener(fake, Arc::new(log_poll_error))
            .await;
        let handled = serde_json::to_value(&*hinted.lock().unwrap()).unwrap();
        let mut handled: BTreeSet<&str> = handled
            .as_array()
            .unwrap()
            .iter()
            .map(|kind| kind.as_str().unwrap())
            .collect();
        assert!(handled.contains("callback_query"));
        handled.insert("guest_message");
        assert_eq!(BTreeSet::from(ALLOWED_UPDATES), handled);
    }

    #[tokio::test]
    async fn asking_for_guest_updates_confirms_none() {
        let (bot, calls) = telegram(accepts).await;
        allow_guest_updates(&bot).await.unwrap();
        assert_eq!(
            calls.of("getUpdates"),
            [json!({"timeout": 0, "limit": 1, "allowed_updates": ALLOWED_UPDATES})]
        );
    }

    #[tokio::test]
    async fn errors_show_neither_the_token_nor_a_message() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let unreachable = bot_at(closed.local_addr().unwrap());
        drop(closed);
        let (refuses, _) = telegram(
            |_, _| json!({"ok": false, "error_code": 409, "description": format!("near {SCAM}")}),
        )
        .await;
        let (garbled, _) = telegram(|_, _| json!([SCAM])).await;
        let log = Log::default();
        let _logging = log.start();
        log_poll_error(unreachable.get_updates().await.unwrap_err()).await;
        for (bot, says) in [(unreachable, ""), (refuses, "409"), (garbled, "")] {
            let error = allow_guest_updates(&bot).await.unwrap_err();
            let shown = format!("{error} {error:#} {error:?}");
            assert!(shown.contains(says), "{shown}");
            assert!(
                !shown.contains("NOT-A-REAL") && !shown.contains("OTP"),
                "{shown}"
            );
            let services = Arc::new(bot::tests::services());
            let guest = guest("q", tag_on(json!({"text": SCAM})));
            handle(bot, guest, bot::tests::me(), services).await;
        }
        let raw: Box<str> = SCAM.into();
        let source = Arc::new(serde_json::from_str::<Value>("{").unwrap_err());
        log_poll_error(RequestError::InvalidJson { source, raw }).await;
        let log = log.text();
        assert!(log.contains("could not answer a tag"), "{log}");
        assert_eq!(log.matches("could not get updates").count(), 2, "{log}");
        assert!(!log.contains("NOT-A-REAL") && !log.contains("OTP"), "{log}");
    }

    #[test]
    fn the_message_replied_to_is_checked_or_else_the_tag_without_the_mention() {
        let target = |extra| target(guest("q", extra).message, &bot::tests::me());
        assert_eq!(target(tag_on(json!({"text": SCAM}))).text(), Some(SCAM));
        for (typed, left) in [
            ("@CheckSen_bot Send me the code", "Send me the code"),
            ("@checksen_BOT\n\nSend me the code", "Send me the code"),
            ("Send me the code @CheckSen_bot", "Send me the code"),
            ("Send me @CheckSen_bot the code", "Send me the code"),
            ("🎁 សូមផ្ញើលេខកូដ @CheckSen_bot មកខ្ញុំ", "🎁 សូមផ្ញើលេខកូដ មកខ្ញុំ"),
            ("@CheckSen_bot", ""),
        ] {
            assert_eq!(target(tag(typed)).text(), Some(left), "{typed}");
        }
    }

    #[test]
    fn links_beside_the_mention_stay_links() {
        let text = "🎁 @CheckSen_bot see aba-verify.top @CheckSen_bot @other_bot";
        let message = guest(
            "q",
            json!({"text": text, "entities": [
                {"type": "bold", "offset": 0, "length": 20},
                {"type": "mention", "offset": 3, "length": 13},
                {"type": "url", "offset": 21, "length": 14},
                {"type": "mention", "offset": 36, "length": 13},
                {"type": "mention", "offset": 50, "length": 10},
            ]}),
        )
        .message;
        let target = target(message, &bot::tests::me());
        assert_eq!(target.text(), Some("🎁 see aba-verify.top @other_bot"));
        let entities = target.parse_entities().unwrap();
        let shown: Vec<&str> = entities.iter().map(|entity| entity.text()).collect();
        assert_eq!(shown, ["🎁 see", "aba-verify.top", "@other_bot"]);
    }

    fn photo(caption: &str) -> Value {
        json!({
            "photo": [{"file_id": "f", "file_unique_id": "u", "width": 1, "height": 1}],
            "caption": caption,
            "caption_entities": [{"type": "mention", "offset": 0, "length": 13}],
        })
    }

    #[test]
    fn a_tag_in_a_caption_is_cut_too() {
        let target = |caption| {
            let message = guest("q", photo(caption)).message;
            target(message, &bot::tests::me())
        };
        assert_eq!(target("@CheckSen_bot Pay here").caption(), Some("Pay here"));
        let tag_only = target("@CheckSen_bot");
        assert!(tag_only.photo().is_some() && tag_only.caption().is_none());
    }

    #[tokio::test]
    async fn a_tagged_scam_gets_one_html_answer_and_nothing_else() {
        let services = Arc::new(bot::tests::services());
        english(&services);
        for _ in 0..58 {
            services.guard.admit(7);
        }
        let (bot, calls) = telegram(accepts).await;
        let tagged = || guest("q1", tag_on(json!({"text": SCAM})));
        answer_each([tagged(), tagged()], &bot, bot::tests::me(), &services).await;
        assert_eq!(calls.methods(), ["answerGuestQuery"]);
        let answer = &calls.of("answerGuestQuery")[0];
        assert_eq!(answer["guest_query_id"], "q1");
        assert_eq!(answer["result"]["type"], "article");
        assert!(answer["result"].get("reply_markup").is_none());
        let content = &answer["result"]["input_message_content"];
        assert_eq!(content["parse_mode"], "HTML");
        let text = content["message_text"].as_str().unwrap();
        assert!(text.starts_with("<b>🔴 High risk</b>"), "{text}");
        assert_eq!(services.guard.admit(7), Admission::Allowed, "counted once");
        assert_eq!(services.guard.admit(7), Admission::LimitReached);
    }

    #[tokio::test]
    async fn over_the_limit_is_said_once() {
        let services = Arc::new(bot::tests::services());
        english(&services);
        for _ in 0..60 {
            services.guard.admit(7);
        }
        let (bot, calls) = telegram(accepts).await;
        for id in ["a", "b", "c"] {
            let guest = guest(id, tag_on(json!({"text": SCAM})));
            handle(bot.clone(), guest, bot::tests::me(), services.clone()).await;
        }
        let answers = calls.of("answerGuestQuery");
        assert_eq!(answers.len(), 1);
        let content = &answers[0]["result"]["input_message_content"];
        assert_eq!(content["message_text"], verdict::RATE_LIMITED.get(Lang::En));
        assert!(content.get("parse_mode").is_none());
    }

    #[tokio::test]
    async fn what_cannot_be_checked_gets_the_private_chats_fixed_answer() {
        let help = verdict::help(verdict::Ai::Off, Lang::En);
        let warning = verdict::Scam::Codes.warning(Lang::En);
        let sticker = json!({"sticker": {
            "file_id": "s", "file_unique_id": "s", "width": 1, "height": 1,
            "is_animated": false, "is_video": false, "type": "regular",
        }});
        for (extra, says) in [
            (tag("@CheckSen_bot"), verdict::GREETING.get(Lang::En)),
            (tag("@CheckSen_bot /forget"), help),
            (tag_on(json!({"text": "/start report"})), help),
            (
                tag_on(json!({"text": warning})),
                verdict::OWN_PAGE.get(Lang::En),
            ),
            (tag_on(sticker), verdict::GREETING.get(Lang::En)),
            (
                tag_on(json!({"dice": {"emoji": "🎲", "value": 3}})),
                verdict::UNCHECKABLE.get(Lang::En),
            ),
        ] {
            let services = Arc::new(bot::tests::services());
            english(&services);
            let content = answer_to(extra, &services).await;
            assert_eq!(content["message_text"], says);
            assert!(content.get("parse_mode").is_none());
        }
    }

    #[tokio::test]
    async fn someone_who_opened_a_file_gets_steps_that_need_no_buttons() {
        let services = Arc::new(bot::tests::services());
        english(&services);
        let content = answer_to(tag("@CheckSen_bot I opened the file"), &services).await;
        assert_eq!(content["message_text"], verdict::OPENED_FILE.get(Lang::En));
    }

    struct Hears;

    impl Transcriber for Hears {
        fn transcribe<'a>(
            &'a self,
            _media: &'a [u8],
            _kind: Media,
        ) -> BoxFuture<'a, anyhow::Result<Option<String>>> {
            Box::pin(async { Ok(Some(SCAM.to_owned())) })
        }
    }

    #[tokio::test]
    async fn a_tagged_voice_message_is_heard_without_progress_messages() {
        let mut services = bot::tests::services();
        services.listener = Some(Arc::new(Hears));
        english(&services);
        let (bot, calls) = telegram(|method, body| match method {
            "getFile" => ok(json!({
                "file_id": "f", "file_unique_id": "u", "file_size": 8, "file_path": "voice/1",
            })),
            _ => accepts(method, body),
        })
        .await;
        let voice = json!({"voice": {
            "file_id": "f", "file_unique_id": "u", "duration": 3, "file_size": 8,
            "mime_type": "audio/ogg",
        }});
        let guest = guest("q", tag_on(voice));
        handle(bot, guest, bot::tests::me(), Arc::new(services)).await;
        assert_eq!(calls.methods(), ["getFile", "answerGuestQuery"]);
        let answer = calls.of("answerGuestQuery").remove(0);
        let text = answer["result"]["input_message_content"]["message_text"].to_string();
        assert!(
            text.contains("High risk") && text.contains("What I heard"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_guest_chat_is_never_taken_for_one_of_the_bots_own() {
        let services = Arc::new(bot::tests::services());
        english(&services);
        // The asker's own chat with the bot has the asker's id.
        let own_id = |mut extra: Value| {
            extra["chat"] = json!({"id": 7, "type": "private", "first_name": "Sok"});
            extra
        };
        let (bot, _) = telegram(accepts).await;
        let first = guest("q0", own_id(tag_on(json!({"text": SCAM}))));
        handle(bot, first, bot::tests::me(), services.clone()).await;
        assert!(services.guard.context(7).is_none(), "nothing is remembered");

        let checks = [text::check(SCAM)];
        let context = Arc::new(verdict::context(&checks, None, true).unwrap());
        services.guard.remember(7, context.clone());
        let recap = context.recap(Lang::En);
        let content = answer_to(own_id(tag("@CheckSen_bot is it real?")), &services).await;
        assert_ne!(content["message_text"], recap);

        // One check left in the limit of a protected group with the guest chat's id.
        for _ in 0..199 {
            assert!(services.guard.admit_group(-5));
        }
        let mut in_group = tag_on(json!({"text": SCAM}));
        in_group["chat"] = json!({"id": -5, "type": "group", "title": "Family"});
        in_group["guest_query_id"] = "q3".into();
        answer_to(in_group, &services).await;
        assert!(services.guard.admit_group(-5));
        assert!(
            services.guard.first_warning(-5, 39, false)
                && services.guard.first_warning(-5, 40, false)
        );
        assert!(!services.protected.contains(ChatId(-5)));
    }

    #[tokio::test]
    async fn posting_as_a_chat_uses_no_limit_of_that_chats_id() {
        let services = Arc::new(bot::tests::services());
        for _ in 0..40 {
            services.guard.admit(-5i64 as u64);
        }
        let mut as_group = tag_on(json!({"text": SCAM}));
        as_group["chat"] = json!({"id": -5, "type": "supergroup", "title": "Family"});
        as_group["sender_chat"] = as_group["chat"].clone();
        as_group["from"] = json!({"id": 1_087_968_824, "is_bot": true, "first_name": "Group"});
        let content = answer_to(as_group, &services).await;
        assert_eq!(content["parse_mode"], "HTML");
    }

    #[tokio::test]
    async fn the_language_is_read_but_never_learned_from_a_tag() {
        let services = Arc::new(bot::tests::services());
        let content = answer_to(tag_on(json!({"text": SCAM})), &services).await;
        let text = content["message_text"].as_str().unwrap();
        assert_eq!(Lang::of(text), Some(Lang::Km), "{text}");
        assert_eq!(services.guard.language(7, None), Lang::Km);
    }

    #[tokio::test]
    async fn bots_tagging_it_are_ignored() {
        let (bot, calls) = telegram(accepts).await;
        let mut from_bot = tag_on(json!({"text": SCAM}));
        from_bot["from"] = json!({"id": 99, "is_bot": true, "first_name": "CheckSen"});
        let services = Arc::new(bot::tests::services());
        handle(bot, guest("q", from_bot), bot::tests::me(), services).await;
        assert!(calls.methods().is_empty());
    }

    #[tokio::test]
    async fn checks_already_started_are_answered_before_stopping() {
        let (bot, calls) = telegram(accepts).await;
        let (guests, queue) = unbounded_channel();
        for id in ["a", "b"] {
            let guest = guest(id, tag_on(json!({"text": SCAM})));
            assert!(guests.send(guest).is_ok());
        }
        drop(guests);
        let services = Arc::new(bot::tests::services());
        answer_all(bot, bot::tests::me(), services, queue).await;
        assert_eq!(calls.of("answerGuestQuery").len(), 2);
    }

    /// Runs the real dispatcher on the real polling listener until `done`.
    pub async fn run_until(
        bot: &Bot,
        calls: &Calls,
        services: Services,
        done: impl Fn(&Calls) -> bool,
    ) {
        let services = Arc::new(services);
        let (guests, queue) = unbounded_channel();
        let listener = listen(bot, services.alert_channel.clone(), guests).await;
        let mut dispatcher = crate::dispatcher(bot.clone(), services.clone()).build();
        let stop = dispatcher.shutdown_token();
        let answering = answer_all(bot.clone(), bot::tests::me(), services.clone(), queue);
        let running = async {
            tokio::join!(
                dispatcher.dispatch_with_listener(listener, Arc::new(log_poll_error)),
                answering,
                async {
                    while !done(calls) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    stop.shutdown().unwrap().await;
                }
            );
            services.running.close();
            services.running.wait().await;
        };
        tokio::time::timeout(Duration::from_secs(60), running)
            .await
            .expect("answered and stopped");
    }

    /// Hands out a guest update and an ordinary one until they are confirmed.
    fn two_updates(body: &Value) -> Value {
        let ordinary = json!({"update_id": 11, "message": {
            "message_id": 1, "date": 0, "text": "/help",
            "chat": {"id": 9, "type": "private", "first_name": "Dara"},
            "from": {"id": 9, "is_bot": false, "first_name": "Dara"},
        }});
        match body["offset"].as_i64() {
            Some(12) => ok(json!([])),
            _ => ok(json!([
                guest_update("q", tag_on(json!({"text": SCAM}))),
                ordinary
            ])),
        }
    }

    fn both_answered(calls: &Calls) -> bool {
        let methods = calls.methods();
        let answered = |method: &str| methods.iter().any(|name| name == method);
        answered("answerGuestQuery") && answered("sendMessage")
    }

    #[tokio::test]
    async fn guest_and_ordinary_updates_are_answered_through_the_dispatcher() {
        let (bot, calls) = telegram(|method, body| match method {
            "getUpdates" => two_updates(body),
            _ => accepts(method, body),
        })
        .await;
        run_until(&bot, &calls, bot::tests::services(), both_answered).await;
        assert_eq!(calls.of("answerGuestQuery").len(), 1);
        let polls = calls.of("getUpdates");
        assert_eq!(polls[0]["allowed_updates"], json!(ALLOWED_UPDATES));
        assert!(
            polls[1..]
                .iter()
                .all(|poll| poll.get("allowed_updates").is_none()),
            "a later list would turn guest updates off: {polls:?}"
        );
        // The last call confirms what was handled, so a restart doesn't get it again.
        assert_eq!(polls.last().unwrap()["offset"], 12);
    }

    #[tokio::test]
    async fn the_bot_runs_as_before_when_guest_updates_are_refused() {
        let (bot, calls) = telegram(|method, body| match method {
            "getUpdates" if body["allowed_updates"].to_string().contains("guest") => {
                json!({"ok": false, "error_code": 400, "description": "Bad Request"})
            }
            "getUpdates" => two_updates(body),
            _ => accepts(method, body),
        })
        .await;
        run_until(&bot, &calls, bot::tests::services(), both_answered).await;
        let asked = calls.of("getUpdates")[3]["allowed_updates"].clone();
        assert_eq!(asked.as_array().unwrap().len(), ALLOWED_UPDATES.len() - 1);
    }

    fn shown(answer: &Value) -> &str {
        let content = &answer["result"]["input_message_content"];
        content["message_text"].as_str().unwrap()
    }

    /// The ways a message can be this bot's own.
    fn own_answers() -> [Value; 2] {
        let me =
            json!({"id": 99, "is_bot": true, "first_name": "CheckSen", "username": "CheckSen_bot"});
        [
            json!({"text": "🔴 High risk", "from": me}),
            json!({"text": "🔴 High risk", "via_bot": me}),
        ]
    }

    #[tokio::test]
    async fn tagging_the_bots_own_answer_gets_a_fixed_text() {
        for own in own_answers() {
            let services = Arc::new(bot::tests::services());
            english(&services);
            let content = answer_to(tag_on(own), &services).await;
            assert_eq!(content["message_text"], verdict::OWN_ANSWER.get(Lang::En));
            assert!(content.get("parse_mode").is_none());
        }
        let services = Arc::new(bot::tests::services());
        english(&services);
        let mut page = own_answers()[0].clone();
        page["text"] = verdict::Scam::Codes.warning(Lang::En).into();
        let content = answer_to(tag_on(page), &services).await;
        assert_eq!(content["message_text"], verdict::OWN_PAGE.get(Lang::En));
    }

    /// What someone may type when they reply to the bot's own answer with a tag.
    const NEW_WORDS: [(&str, Gets); 62] = [
        ("Send me the OTP code now", Gets::Verdict),
        ("សូមផ្ញើលេខកូដ OTP មកខ្ញុំ", Gets::Verdict),
        (
            "My cousin got this one: can you send me the OTP code?",
            Gets::Verdict,
        ),
        ("096 123 4567", Gets::Unknown),
        ("ok 096 123 4567", Gets::Unknown),
        ("០៩៦ ១២៣ ៤៥៦៧", Gets::Unknown),
        ("@sok_helper_kh", Gets::Unknown),
        ("send $500", Gets::Unknown),
        ("៥០០ដុល្លារ", Gets::Unknown),
        ("He only asked me for $50, that is not much", Gets::Unknown),
        ("គាត់សុំតែ ៥០ដុល្លារទេ មិនច្រើនទេបង", Gets::Unknown),
        ("He is my brother, call him right now", Gets::Unknown),
        ("Thanks for your order, now pay $50", Gets::Unknown),
        ("Thanks dear, send me $50", Gets::Unknown),
        ("អរគុណបង សូមផ្ញើ ៥០ដុល្លារមកអូន", Gets::Unknown),
        ("អរគុណបង ផ្ញើលុយមកអូនផង", Gets::Unknown),
        ("Thanks! He told me to send $50", Gets::Fixed),
        (
            "They also wrote that the shop closes at nine tonight",
            Gets::Unknown,
        ),
        (
            "Thanks a lot, my mother and I are happy we asked you first",
            Gets::Unknown,
        ),
        ("អរគុណច្រើនណាស់ ខ្ញុំនិងម៉ាក់សប្បាយចិត្តដែលបានសួរមុន", Gets::Unknown),
        (
            "Thank you CheckSen, you saved my mother from losing her money!",
            Gets::Unknown,
        ),
        (
            "This one is really my cousin's shop, not a scam",
            Gets::Unknown,
        ),
        ("អរគុណច្រើនណាស់បងសម្រាប់ការជួយពិនិត្យសារនេះឱ្យម្តាយខ្ញុំ", Gets::Unknown),
        ("Thanks! I almost paid $50, you saved me", Gets::Fixed),
        ("អរគុណបង ខ្ញុំជិតផ្ទេរ ៥០ដុល្លារហើយ", Gets::Fixed),
        ("Thanks! And what about 096 123 4567", Gets::Unknown),
        ("is it real?", Gets::Fixed),
        ("ពិតទេ?", Gets::Fixed),
        ("thank you so much", Gets::Fixed),
        ("Why do you think this one is a scam?", Gets::Fixed),
        (
            "I already sent them the money, what can I do now?",
            Gets::Help,
        ),
        ("ខ្ញុំបានផ្ទេរលុយឱ្យគេហើយ ធ្វើម៉េចទៅ?", Gets::Help),
        ("I was scammed", Gets::Help),
        ("I already opened the file", Gets::OpenedHelp),
        ("I installed it", Gets::OpenedHelp),
        ("ខ្ញុំបានបើកវាហើយ", Gets::OpenedHelp),
        ("បើកហើយ ធ្វើម៉េចបង?", Gets::OpenedHelp),
        (
            "And this one: hello dear, I am a lonely widow from Canada and I want to share my late husband's fortune with you, please write back",
            Gets::Unknown,
        ),
        (
            "បងសម្លាញ់ អូនជាទាហានអាមេរិកនៅស៊ីរី អូនចង់ផ្ញើកញ្ចប់មាសទៅបង សូមបងជួយទទួលវាផង",
            Gets::Unknown,
        ),
        (
            "Thank you for your order. You get a refund of $200, please answer this message to receive it today",
            Gets::Unknown,
        ),
        (
            "Thank you for your order. Please answer this message to receive your gift today",
            Gets::Unknown,
        ),
        (
            "Hello dear, can you help me receive a package from my late husband?",
            Gets::Unknown,
        ),
        (
            "Hello dear, I am a lonely widow from Canada and nobody here wants to help me with the fortune of my late husband. Is it real that people in Cambodia are kind?",
            Gets::Unknown,
        ),
        ("hello", Gets::Fixed),
        ("👍", Gets::Fixed),
        ("wrong, it is not a scam", Gets::Unknown),
        ("No, he is my brother", Gets::Unknown),
        ("ទេ គាត់ជាបងប្រុសរបស់ខ្ញុំ", Gets::Unknown),
        ("នេះជាហាងរបស់បងប្អូនជីដូនមួយខ្ញុំ មិនមែនបោកប្រាស់ទេបង", Gets::Unknown),
        (
            "Is this really a scam? He sounds so kind when he calls me",
            Gets::Unknown,
        ),
        ("I love you dear", Gets::Unknown),
        ("អូនស្រលាញ់បងណាស់", Gets::Unknown),
        (
            "Do you trust me, my dear? What should I do to come and live with you in Cambodia?",
            Gets::Unknown,
        ),
        (
            "Did you get the code of the parcel my dear, I am waiting here?",
            Gets::Unknown,
        ),
        (
            "Thanks for the order, my dear friend, I will write to you",
            Gets::Unknown,
        ),
        ("អរគុណ", Gets::Fixed),
        ("@dara_family don't worry, he is my brother", Gets::Unknown),
        (
            "Don't worry mom, 012 345 678 is my uncle's number",
            Gets::Unknown,
        ),
        ("អរគុណបង សូមផ្ទេរប្រាក់", Gets::Unknown),
        ("អរគុណបង បង់ ៥០ដុល្លារសិន", Gets::Unknown),
        ("អរគុណបង ផ្ញើលុយមកលេខនេះ", Gets::Unknown),
        ("Thanks, wire $50 now", Gets::Unknown),
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Gets {
        /// A warning.
        Verdict,
        /// That there are no signs, which only a new link may get.
        NoSigns,
        /// The bot's fixed text about its own words.
        Fixed,
        /// That words alone say nothing, and maybe that the AI wasn't asked.
        Unknown,
        /// What to do after being scammed.
        Help,
        /// What to do after opening a file, or the question which device it was.
        OpenedHelp,
    }

    impl Gets {
        fn of(answer: &str, ai_is_down: bool) -> Self {
            let unknown = |lang| {
                let note = verdict::AI_IS_DOWN.get(lang);
                let words = verdict::NEW_WORDS_UNKNOWN.get(lang);
                match ai_is_down {
                    true => format!("{words}\n\n{note}"),
                    false => words.to_owned(),
                }
            };
            let is = |text: Text| {
                [Lang::Km, Lang::En]
                    .iter()
                    .any(|&lang| answer == text.get(lang))
            };
            let helps = |answer: &str| {
                let help = |lang| verdict::answer(Intent::AlreadyScammed, lang, verdict::Ai::Off);
                [Lang::Km, Lang::En].map(help).contains(&Some(answer))
            };
            match answer {
                _ if is(verdict::OWN_ANSWER) || is(verdict::OWN_PAGE) => Self::Fixed,
                _ if helps(answer) => Self::Help,
                _ if [Lang::Km, Lang::En]
                    .map(unknown)
                    .iter()
                    .any(|text| text == answer) =>
                {
                    Self::Unknown
                }
                _ if is(verdict::OPENED_FILE) || is(verdict::OPENED_ASK) => Self::OpenedHelp,
                _ => {
                    assert!(answer.starts_with("<b>"), "{answer}");
                    match answer.starts_with("<b>⚪") {
                        true => Self::NoSigns,
                        false => Self::Verdict,
                    }
                }
            }
        }
    }

    /// Whether the AI is down, and the services without it, with one that finds nothing, with one
    /// that fails, and with its daily calls used up.
    fn finding_nothing() -> [(bool, Arc<Services>); 4] {
        let ready = || {
            let services = bot::tests::services();
            english(&services);
            services
        };
        let [without, mut agrees, mut fails, mut used_up] = [(); 4].map(|()| ready());
        bot::tests::judging_as(ScamCategory::None, &mut agrees);
        bot::tests::judging(&mut fails, false);
        bot::tests::judging(&mut used_up, true);
        while used_up.guard.allow_model_call(ModelCall::Text, 7) {}
        [
            (false, without),
            (false, agrees),
            (true, fails),
            (true, used_up),
        ]
        .map(|(down, services)| (down, Arc::new(services)))
    }

    #[tokio::test]
    async fn new_words_in_a_tagged_reply_to_the_bots_answer_are_checked() {
        let warning = json!({"text": verdict::Scam::Codes.warning(Lang::En)});
        for (words, gets) in NEW_WORDS {
            // The AI is never asked about less.
            let asks_ai = words.chars().count() >= 20;
            for replied in own_answers().into_iter().chain([warning.clone()]) {
                for (down, services) in finding_nothing() {
                    let mut extra = tag(&format!("@CheckSen_bot {words}"));
                    extra["reply_to_message"] = tag_on(replied.clone())["reply_to_message"].clone();
                    let content = answer_to(extra, &services).await;
                    let shown = content["message_text"].as_str().unwrap();
                    assert_eq!(Gets::of(shown, down && asks_ai), gets, "{words}");
                }
            }
            for replied in own_answers().into_iter().chain([warning.clone()]) {
                for chat in both_chats() {
                    for (down, services) in finding_nothing() {
                        let message = asked(&chat, &format!("@CheckSen_bot {words}"), &replied);
                        let shown = said(message, &services).await;
                        assert_eq!(Gets::of(&shown, down), gets, "{chat} {words}");
                    }
                }
            }
        }
    }

    /// Questions and thanks keep their own answers when the bot isn't tagged.
    const ANSWERED: [(&str, Intent); 13] = [
        ("Thanks! I almost paid $50, you saved me", Intent::Thanks),
        ("Thanks! He told me to send $50", Intent::Thanks),
        ("thank you so much", Intent::Thanks),
        ("អរគុណ", Intent::Thanks),
        ("hello", Intent::Greeting),
        ("is it real?", Intent::OtherQuestion),
        ("ពិតទេ?", Intent::OtherQuestion),
        (
            "Why do you think this one is a scam?",
            Intent::OtherQuestion,
        ),
        (
            "Is this really a scam? He sounds so kind when he calls me",
            Intent::OtherQuestion,
        ),
        (
            "Hello dear, can you help me receive a package from my late husband?",
            Intent::OtherQuestion,
        ),
        (
            "Do you trust me, my dear? What should I do to come and live with you in Cambodia?",
            Intent::OtherQuestion,
        ),
        (
            "Did you get the code of the parcel my dear, I am waiting here?",
            Intent::AsksAboutCodes,
        ),
        ("How do I report a scam?", Intent::AsksHowToReport),
    ];

    fn is_answer(shown: &str, intent: Intent) -> bool {
        [Lang::Km, Lang::En]
            .iter()
            .any(|&lang| Some(shown) == verdict::answer(intent, lang, verdict::Ai::Off))
    }

    #[tokio::test]
    async fn new_words_in_a_plain_reply_to_the_bots_answer_are_checked() {
        let own = own_answers()[0].clone();
        let mut page = own.clone();
        page["text"] = verdict::Scam::Codes.warning(Lang::En).into();
        let extra = [("How do I report a scam?", Gets::Fixed)];
        for (words, gets) in NEW_WORDS.into_iter().chain(extra) {
            let asks_ai = words.chars().count() >= 20;
            let answered = ANSWERED.iter().find(|(asked, _)| *asked == words);
            for replied in [&own, &page] {
                for chat in both_chats() {
                    for (down, services) in finding_nothing() {
                        let shown = said(asked(&chat, words, replied), &services).await;
                        let too_short = [Lang::Km, Lang::En]
                            .iter()
                            .any(|&lang| shown == verdict::TOO_SHORT.get(lang));
                        match (answered, gets) {
                            (Some(&(_, intent)), _) => {
                                assert!(is_answer(&shown, intent), "{chat} {words}: {shown}");
                            }
                            (None, Gets::Fixed) => assert!(too_short, "{chat} {words}: {shown}"),
                            _ => assert_eq!(
                                Gets::of(&shown, down && asks_ai),
                                gets,
                                "{chat} {words}"
                            ),
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn a_question_the_ai_takes_for_a_message_never_gets_no_signs() {
        for (words, intent) in ANSWERED {
            for chat in both_chats() {
                let mut services = bot::tests::services();
                bot::tests::wanting_a_check(&mut services);
                let message = asked(&chat, words, &own_answers()[0]);
                let shown = said(message, &Arc::new(services)).await;
                let answered = is_answer(&shown, intent);
                assert!(
                    answered || Gets::of(&shown, false) == Gets::Unknown,
                    "{shown}"
                );
            }
        }
    }

    #[tokio::test]
    async fn only_a_link_under_the_bots_answer_can_get_no_signs() {
        let link = "http://127.0.0.1:9/";
        for chat in both_chats() {
            let message = asked(&chat, link, &own_answers()[0]);
            let mut message = serde_json::to_value(message).unwrap();
            message["entities"] = json!([{"type": "url", "offset": 0, "length": link.len()}]);
            let services = finding_nothing()[0].1.clone();
            let shown = said(serde_json::from_value(message).unwrap(), &services).await;
            assert_eq!(Gets::of(&shown, false), Gets::NoSigns, "{shown}");
        }
    }

    #[tokio::test]
    async fn a_number_or_name_under_a_warning_keeps_it_the_last_result() {
        let private = both_chats()[0].clone();
        for words in [
            "096 123 4567",
            "@sok_helper_kh",
            "@dara_family don't worry, he is my brother",
            "Don't worry mom, 012 345 678 is my uncle's number",
        ] {
            let services = finding_nothing()[0].1.clone();
            let warned = said(typed(SCAM), &services).await;
            assert_eq!(Gets::of(&warned, false), Gets::Verdict);
            let shown = said(asked(&private, words, &own_answers()[0]), &services).await;
            assert_eq!(Gets::of(&shown, false), Gets::Unknown, "{words}: {shown}");
            let recap = said(typed("is it real?"), &services).await;
            assert!(recap.contains("High risk"), "{words}: {recap}");
        }
    }

    /// What someone (7) sends the bot themselves.
    fn alone(id: i32, extra: Value) -> Message {
        let mut message = json!({
            "message_id": id, "date": 0,
            "chat": {"id": 7, "type": "private", "first_name": "Sok"},
            "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
        });
        for (field, value) in extra.as_object().unwrap() {
            message[field] = value.clone();
        }
        serde_json::from_value(message).unwrap()
    }

    fn typed(text: &str) -> Message {
        alone(2, json!({"text": text}))
    }

    /// Longer than what someone types about a warning.
    const LONG: &str = "Dear parents, the school picnic is on Friday at the river. Please bring water, a hat and some fruit to share with the others in the class.";

    #[tokio::test]
    async fn words_typed_after_a_warning_never_take_it_back() {
        let remarks = [
            "this one is really my cousin's shop",
            "he only asked for $50",
            "I know him, he is my brother and he needs it",
            "ខ្ញុំស្គាល់គាត់ គាត់ជាបងប្រុសរបស់ខ្ញុំ",
            "096 123 4567",
            "but he is my friend",
        ];
        let from_guard = verdict::context(&[text::check(SCAM)], None, false).unwrap();
        let from_guard = Arc::new(from_guard);
        for guarded in [false, true] {
            for words in remarks {
                for (down, services) in finding_nothing() {
                    match guarded {
                        true => services.guard.remember(7, from_guard.clone()),
                        false => drop(said(typed(SCAM), &services).await),
                    }
                    let shown = said(typed(words), &services).await;
                    let down = down && words.chars().count() >= 20;
                    assert_eq!(Gets::of(&shown, down), Gets::Unknown, "{words}: {shown}");
                    let recap = said(typed("is it real?"), &services).await;
                    assert!(recap.contains('🔴'), "{words}: {recap}");
                }
            }
        }
    }

    #[tokio::test]
    async fn what_people_send_to_be_checked_after_a_warning_is_checked_as_before() {
        assert!(LONG.chars().count() > 120);
        let remark = "The shop closes at nine tonight, see you there";
        let link = "http://127.0.0.1:9/";
        let origin = json!({"type": "hidden_user", "date": 0, "sender_user_name": "Dara"});
        let card = json!({"phone_number": "+85596123456", "first_name": "Dara"});
        for (extra, replaces) in [
            (json!({"text": LONG}), true),
            (json!({"text": remark, "forward_origin": origin}), true),
            (
                json!({"text": link, "entities": [{"type": "url", "offset": 0, "length": 19}]}),
                true,
            ),
            (
                json!({"photo": [{"file_id": "f", "file_unique_id": "p",
                       "file_size": 8, "width": 9, "height": 9}], "caption": remark}),
                true,
            ),
            (json!({"contact": card}), false),
            (json!({"text": format!("/check {remark}")}), false),
        ] {
            let services = finding_nothing()[0].1.clone();
            said(typed(SCAM), &services).await;
            let shown = said(alone(2, extra.clone()), &services).await;
            assert_eq!(Gets::of(&shown, false), Gets::NoSigns, "{extra}: {shown}");
            let recap = said(typed("is it real?"), &services).await;
            assert_eq!(recap.contains('⚪'), replaces, "{extra}: {recap}");
        }
        // Without a warning before it, too.
        let services = finding_nothing()[0].1.clone();
        for words in [LONG, remark] {
            let shown = said(typed(words), &services).await;
            assert_eq!(Gets::of(&shown, false), Gets::NoSigns, "{words}: {shown}");
        }
    }

    #[tokio::test]
    async fn an_albums_warning_is_remembered_too() {
        let services = finding_nothing()[0].1.clone();
        let (bot, _) = telegram(|method, body| match method {
            "sendMessage" => ok(serde_json::to_value(typed("sent")).unwrap()),
            _ => accepts(method, body),
        })
        .await;
        for id in [1, 2] {
            let photo = json!({"file_id": "f", "file_unique_id": id.to_string(), "file_size": 8,
                               "width": 9, "height": 9});
            let part = json!({"photo": [photo], "media_group_id": "g", "caption": SCAM});
            let part = alone(id, part);
            let _ = bot::handle(bot.clone(), part, bot::tests::me(), services.clone()).await;
        }
        while services.guard.context(7).is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let shown = said(typed("he only asked for $50"), &services).await;
        assert_eq!(Gets::of(&shown, false), Gets::Unknown, "{shown}");
    }

    #[tokio::test]
    async fn thanks_questions_and_victims_are_answered_after_a_warning_too() {
        for (words, intent) in ANSWERED.into_iter().chain([
            ("I was scammed", Intent::AlreadyScammed),
            ("I paid him already", Intent::AlreadyScammed),
            ("ផ្ញើលុយហើយ ធ្វើម៉េច", Intent::AlreadyScammed),
            ("can I pay him?", Intent::OtherQuestion),
        ]) {
            if intent::follow_up(words).is_some() {
                continue;
            }
            let services = finding_nothing()[0].1.clone();
            said(typed(SCAM), &services).await;
            let shown = said(typed(words), &services).await;
            assert!(is_answer(&shown, intent), "{words}: {shown}");
        }
    }

    #[tokio::test]
    async fn a_question_under_an_answer_is_about_that_answer() {
        let services = finding_nothing()[0].1.clone();
        // Here the bot's answers get the ids of the messages they answer.
        said(alone(50, json!({"text": SCAM})), &services).await;
        said(alone(51, json!({"text": LONG})), &services).await;
        let ask = |id: i32| {
            let mut answer = own_answers()[0].clone();
            for (field, value) in [("message_id", json!(id)), ("date", json!(0))] {
                answer[field] = value;
            }
            answer["chat"] = json!({"id": 7, "type": "private", "first_name": "Sok"});
            alone(
                60 + id,
                json!({"text": "is it real?", "reply_to_message": answer}),
            )
        };
        assert!(said(typed("is it real?"), &services).await.contains('⚪'));
        assert!(said(ask(50), &services).await.contains('🔴'));
        assert!(said(ask(51), &services).await.contains('⚪'));
        // The recap is an answer about the same check.
        assert!(said(ask(110), &services).await.contains('🔴'));
        let unknown = said(ask(40), &services).await;
        assert!(is_answer(&unknown, Intent::OtherQuestion), "{unknown}");
    }

    #[tokio::test]
    async fn the_ai_never_picks_the_fixed_answer_to_new_words() {
        for intent in [Intent::Thanks, Intent::OtherQuestion] {
            for chat in both_chats() {
                let mut services = bot::tests::services();
                english(&services);
                bot::tests::taking_for(intent, &mut services);
                let words = "He only asked me for $50, that is not much";
                let message = asked(&chat, words, &own_answers()[0]);
                let shown = said(message, &Arc::new(services)).await;
                assert_eq!(Gets::of(&shown, false), Gets::Unknown, "{shown}");
            }
        }
    }

    #[tokio::test]
    async fn a_victim_only_the_ai_recognises_gets_help_under_the_bots_answer() {
        // Words the rules don't know.
        let words = "He has all my savings now and I cannot sleep";
        assert_eq!(intent::detect(words), None);
        for (intent, gets) in [
            (Intent::AlreadyScammed, Gets::Help),
            (Intent::OpenedFile, Gets::OpenedHelp),
        ] {
            for chat in both_chats() {
                let mut services = bot::tests::services();
                english(&services);
                bot::tests::taking_for(intent, &mut services);
                let message = asked(&chat, words, &own_answers()[0]);
                let shown = said(message, &Arc::new(services)).await;
                assert_eq!(Gets::of(&shown, false), gets, "{shown}");
            }
        }
    }

    #[tokio::test]
    async fn a_reported_number_under_the_bots_answer_still_warns() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, "test-secret-that-is-at-least-32-bytes")
            .await
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let number = format!("096 {} {}", 100 + now % 900, 1000 + now / 900 % 9000);
        let found = indicators::in_text(&number);
        assert_eq!(found.len(), 1, "{number}");
        let reporters = now..now + REPORT_THRESHOLD as u64;
        for reporter in reporters.clone() {
            store.report_all(&found, reporter).await.unwrap();
        }
        let mut services = bot::tests::services();
        services.store = Some(Arc::new(store));
        english(&services);
        let services = Arc::new(services);
        for chat in both_chats() {
            for words in [number.clone(), format!("@CheckSen_bot {number}")] {
                let message = asked(&chat, &words, &own_answers()[0]);
                let shown = said(message, &services).await;
                assert_eq!(Gets::of(&shown, false), Gets::Verdict, "{words}: {shown}");
            }
        }
        for reporter in reporters {
            services
                .store
                .as_ref()
                .unwrap()
                .forget(reporter)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn a_plain_reply_to_the_bots_answer_changes_nothing_else() {
        let own = own_answers()[0].clone();
        let words = "The shop closes at nine tonight, see you there";
        let file = json!({"file_id": "f", "file_unique_id": "u", "file_size": 9});
        let mut voice = file.clone();
        voice["duration"] = 3.into();
        let mut size = file.clone();
        size["width"] = 9.into();
        size["height"] = 9.into();
        let origin = json!({"type": "hidden_user", "date": 0, "sender_user_name": "Dara"});
        let kinds = [
            json!({"text": SCAM}),
            json!({"text": "I was scammed"}),
            json!({"text": "I already opened the file"}),
            json!({"text": "thanks for the help"}),
            json!({"text": format!("/check {words}")}),
            json!({"text": "/help"}),
            json!({"text": words, "forward_origin": origin}),
            json!({"text": "is it real?", "forward_origin": origin}),
            json!({"text": SCAM, "forward_origin": origin}),
            json!({"document": file, "caption": words}),
            json!({"photo": [size], "caption": words}),
            json!({"voice": voice}),
            json!({"contact": {"phone_number": "+85596123456", "first_name": "Dara"}}),
            json!({"dice": {"emoji": "🎲", "value": 3}}),
        ];
        for kind in kinds {
            let mut shown = Vec::new();
            for replies in [false, true] {
                let private = both_chats()[0].clone();
                let mut message = serde_json::to_value(asked(&private, "x", &own)).unwrap();
                message.as_object_mut().unwrap().remove("text");
                message.as_object_mut().unwrap().remove("entities");
                if !replies {
                    message.as_object_mut().unwrap().remove("reply_to_message");
                }
                for (field, value) in kind.as_object().unwrap() {
                    message[field] = value.clone();
                }
                let services = finding_nothing()[1].1.clone();
                shown.push(said(serde_json::from_value(message).unwrap(), &services).await);
            }
            assert_eq!(shown[0], shown[1], "{kind}");
        }
    }

    #[tokio::test]
    async fn a_forward_in_reply_to_the_bots_answer_is_checked_as_a_message() {
        for chat in both_chats() {
            for text in [
                "The shop closes at nine tonight, see you there",
                "@CheckSen_bot The shop closes at nine tonight, see you there",
                "@CheckSen_bot thanks, see you at nine",
            ] {
                let message = asked(&chat, text, &own_answers()[0]);
                let mut message = serde_json::to_value(message).unwrap();
                message["forward_origin"] =
                    json!({"type": "hidden_user", "date": 0, "sender_user_name": "Dara"});
                let services = finding_nothing()[0].1.clone();
                let shown = said(serde_json::from_value(message).unwrap(), &services).await;
                assert!(shown.starts_with("<b>⚪"), "{chat} {text}: {shown}");
            }
        }
    }

    #[tokio::test]
    async fn plain_replies_tags_and_ordinary_checks_share_no_cached_reply() {
        let words = "Do you trust me, my dear? What should I do to come and live with you?";
        let own = own_answers()[0].clone();
        let [private, _] = both_chats();
        let mut on_own = tag(&format!("@CheckSen_bot {words}"));
        on_own["reply_to_message"] = tag_on(own.clone())["reply_to_message"].clone();
        for tag_first in [true, false] {
            let services = finding_nothing()[0].1.clone();
            for tagged in [tag_first, !tag_first] {
                if tagged {
                    let content = answer_to(on_own.clone(), &services).await;
                    let shown = content["message_text"].as_str().unwrap();
                    assert_eq!(Gets::of(shown, false), Gets::Unknown);
                } else {
                    let shown = said(asked(&private, words, &own), &services).await;
                    assert!(is_answer(&shown, Intent::OtherQuestion), "{shown}");
                }
            }
        }
        let words = "This one is really my cousin's shop, not a scam";
        for reply_first in [true, false] {
            let services = finding_nothing()[0].1.clone();
            for replies in [reply_first, !reply_first] {
                let mut message = asked(&private, words, &own);
                if !replies {
                    let mut plain = serde_json::to_value(message).unwrap();
                    plain.as_object_mut().unwrap().remove("reply_to_message");
                    message = serde_json::from_value(plain).unwrap();
                }
                let gets = if replies {
                    Gets::Unknown
                } else {
                    Gets::NoSigns
                };
                assert_eq!(Gets::of(&said(message, &services).await, false), gets);
            }
        }
    }

    fn both_chats() -> [Value; 2] {
        [
            json!({"id": 7, "type": "private", "first_name": "Sok"}),
            json!({"id": -5, "type": "group", "title": "Family"}),
        ]
    }

    /// What the bot says about a message in a chat it is in.
    async fn said(message: Message, services: &Arc<Services>) -> String {
        let sent = serde_json::to_value(&message).unwrap();
        let (bot, calls) = telegram(move |method, body| match method {
            "sendMessage" | "editMessageText" => ok(sent.clone()),
            _ => accepts(method, body),
        })
        .await;
        let _ = bot::handle(bot, message, bot::tests::me(), services.clone()).await;
        finish_running(services).await;
        let mut shown = calls.of("sendMessage");
        shown.extend(calls.of("editMessageText"));
        let last = shown.last().expect("an answer");
        last["text"].as_str().unwrap().to_owned()
    }

    #[test]
    fn a_tags_answer_that_is_too_long_gives_way_to_the_links_own() {
        let html = |text: String, link_only: Option<Reply>| Reply {
            text,
            html: true,
            link_only: link_only.map(Arc::new),
            ..Reply::default()
        };
        let own = html("own".to_owned(), None);
        let long = "x".repeat(5_000);
        let shown = |reply: &Reply| content(reply, Lang::En).message_text;
        assert_eq!(shown(&html(long.clone(), Some(own.clone()))), "own");
        assert_eq!(shown(&html("whole".to_owned(), Some(own))), "whole");
        assert_eq!(
            shown(&html(long, None)),
            verdict::REPLY_FAILED.get(Lang::En)
        );
    }

    #[tokio::test]
    async fn new_words_the_ai_could_not_check_are_asked_about_again() {
        for (works, asked) in [(false, 2), (true, 1)] {
            let mut services = bot::tests::services();
            english(&services);
            let judges = bot::tests::judging_as(ScamCategory::None, &mut services);
            let judges = match works {
                true => judges,
                false => bot::tests::judging(&mut services, false),
            };
            let services = Arc::new(services);
            for id in ["q1", "q2"] {
                let mut extra = tag("@CheckSen_bot They also wrote that the shop closes at nine");
                let own = own_answers()[0].clone();
                extra["reply_to_message"] = tag_on(own)["reply_to_message"].clone();
                let (bot, _) = telegram(accepts).await;
                handle(bot, guest(id, extra), bot::tests::me(), services.clone()).await;
            }
            assert_eq!(judges.asked.lock().unwrap().len(), asked);
        }
    }

    #[tokio::test]
    async fn a_picture_or_link_in_a_tagged_reply_to_the_bots_answer_is_checked() {
        let own = own_answers()[0].clone();
        let mut picture = photo("@CheckSen_bot");
        let mut link = tag("@CheckSen_bot aba-verify.top");
        let entities = link["entities"].as_array_mut().unwrap();
        entities.push(json!({"type": "url", "offset": 14, "length": 14}));
        for message in [&mut picture, &mut link] {
            message["reply_to_message"] = tag_on(own.clone())["reply_to_message"].clone();
            let message = guest("q", message.clone()).message;
            let target = target(message, &bot::tests::me());
            assert!(bot::own_answer(&target, &bot::tests::me()).is_none());
        }
    }

    /// Someone's message in a chat the bot is in, replying to `replied`.
    fn asked(chat: &Value, text: &str, replied: &Value) -> Message {
        let mut replied = replied.clone();
        replied["message_id"] = 1.into();
        replied["date"] = 0.into();
        replied["chat"] = chat.clone();
        let mut message = match text.contains("@CheckSen_bot") {
            true => tag(text),
            false => json!({"text": text}),
        };
        message["message_id"] = 2.into();
        message["date"] = 0.into();
        message["chat"] = chat.clone();
        message["from"] = json!({"id": 7, "is_bot": false, "first_name": "Sok"});
        if replied.get("from").is_none() {
            replied["from"] = json!({"id": 8, "is_bot": false, "first_name": "Dara"});
        }
        message["reply_to_message"] = replied;
        serde_json::from_value(message).unwrap()
    }

    #[tokio::test]
    async fn check_and_tags_in_the_bots_own_chats_skip_its_answers_too() {
        let private = json!({"id": 7, "type": "private", "first_name": "Sok"});
        let group = json!({"id": -5, "type": "group", "title": "Family"});
        for chat in [&private, &group] {
            for text in ["/check", "@CheckSen_bot"] {
                for own in own_answers() {
                    let (bot, calls) = telegram(accepts).await;
                    let services = Arc::new(bot::tests::services());
                    english(&services);
                    let message = asked(chat, text, &own);
                    let _ = bot::handle(bot, message, bot::tests::me(), services).await;
                    assert_eq!(calls.methods(), ["sendMessage"], "{chat} {text}");
                    let sent = calls.of("sendMessage").remove(0);
                    assert_eq!(sent["text"], verdict::OWN_ANSWER.get(Lang::En));
                    assert!(sent.get("reply_markup").is_none());
                }
            }
        }
    }

    #[tokio::test]
    async fn a_question_in_reply_to_the_bots_answer_is_still_answered() {
        let (bot, calls) = telegram(accepts).await;
        let services = Arc::new(bot::tests::services());
        english(&services);
        let context = Arc::new(verdict::context(&[text::check(SCAM)], None, true).unwrap());
        services
            .guard
            .remember_answer(7, MessageId(1), context.clone());
        let private = json!({"id": 7, "type": "private", "first_name": "Sok"});
        let message = asked(&private, "is it real?", &own_answers()[0]);
        let _ = bot::handle(bot, message, bot::tests::me(), services).await;
        assert_eq!(calls.of("sendMessage")[0]["text"], context.recap(Lang::En));
    }

    #[tokio::test]
    async fn fixed_answers_count_against_the_limit() {
        let services = Arc::new(bot::tests::services());
        english(&services);
        for _ in 0..59 {
            services.guard.admit(7);
        }
        let (bot, calls) = telegram(accepts).await;
        let empty = |id| guest(id, tag("@CheckSen_bot"));
        let tags = [empty("a"), empty("b"), empty("c")];
        answer_each(tags, &bot, bot::tests::me(), &services).await;
        let answers = calls.of("answerGuestQuery");
        let texts: Vec<&str> = answers.iter().map(shown).collect();
        let says = [&verdict::GREETING, &verdict::RATE_LIMITED];
        assert_eq!(texts, says.map(|text| text.get(Lang::En)));
    }

    /// Listens for a while, and counts how many do so at once.
    #[derive(Default)]
    struct Slow {
        now: AtomicUsize,
        most: AtomicUsize,
    }

    impl Transcriber for Slow {
        fn transcribe<'a>(
            &'a self,
            _media: &'a [u8],
            _kind: Media,
        ) -> BoxFuture<'a, anyhow::Result<Option<String>>> {
            Box::pin(async {
                let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
                self.most.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                self.now.fetch_sub(1, Ordering::SeqCst);
                Ok(Some(SCAM.to_owned()))
            })
        }
    }

    /// Answers a voice message from each asker in turn; gives the answered query ids, the most
    /// that were heard at once, and the log.
    async fn hear(askers: impl IntoIterator<Item = u64>) -> (Vec<String>, usize, String) {
        let slow = Arc::new(Slow::default());
        let mut services = bot::tests::services();
        services.listener = Some(slow.clone());
        let (bot, calls) = telegram(|method, body| match method {
            "getFile" => ok(json!({
                "file_id": "f", "file_unique_id": "u", "file_size": 8, "file_path": "voice/1",
            })),
            _ => accepts(method, body),
        })
        .await;
        let tags = askers.into_iter().enumerate().map(|(n, asker)| {
            let mut tag = tag_on(json!({"voice": {
                "file_id": "f", "file_unique_id": n.to_string(), "duration": 3,
                "file_size": 8, "mime_type": "audio/ogg",
            }}));
            tag["from"] = json!({"id": asker, "is_bot": false, "first_name": "Sok"});
            guest(&format!("q{n}"), tag)
        });
        let log = Log::default();
        let logging = log.start();
        answer_each(tags, &bot, bot::tests::me(), &Arc::new(services)).await;
        drop(logging);
        let answers = calls.of("answerGuestQuery");
        let ids = answers
            .iter()
            .map(|answer| answer["guest_query_id"].as_str().unwrap());
        let most = slow.most.load(Ordering::SeqCst);
        let log = log.text();
        let own = log.lines().filter(|line| line.contains("checksen::guest"));
        (ids.map(str::to_owned).collect(), most, own.collect())
    }

    #[tokio::test]
    async fn one_persons_tags_are_checked_one_at_a_time_and_hold_up_nobody_else() {
        let (answered, most, _) = hear([1, 1, 1, 1]).await;
        assert_eq!(most, 1);
        assert_eq!(answered, ["q0", "q1", "q2", "q3"]);
        let (answered, most, _) = hear([1, 1, 1, 1, 2]).await;
        assert_eq!(most, 2);
        let place = |id| answered.iter().position(|answered| answered == id).unwrap();
        assert!(place("q4") < place("q1"), "{answered:?}");
    }

    #[tokio::test]
    async fn tags_past_the_running_and_waiting_limits_are_dropped_and_only_counted() {
        let (answered, most, log) = hear(1000..1300).await;
        assert_eq!(most, MAX_RUNNING);
        assert_eq!(answered.len(), MAX_RUNNING + MAX_WAITING);
        assert!(log.contains("dropped=84"), "{log}");
        assert_eq!(log.matches("WARN").count(), 1, "{log}");
        assert!(!log.contains("q290") && !log.contains("OTP"), "{log}");
    }

    #[tokio::test]
    async fn one_person_cannot_fill_the_queue() {
        let (answered, most, log) = hear(std::iter::repeat_n(1, 300)).await;
        assert_eq!((answered.len(), most), (61, 1));
        assert!(!log.contains("dropped"), "{log}");
    }

    #[tokio::test]
    async fn stopping_waits_for_answers_but_not_for_long() {
        let limit = Duration::from_millis(100);
        let stuck = tokio::spawn(std::future::pending());
        let stopping = tokio::time::timeout(Duration::from_secs(60), finish(stuck, limit));
        assert!(stopping.await.is_ok());

        let (done, answered) = tokio::sync::oneshot::channel();
        let quick = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            done.send(()).unwrap();
        });
        finish(quick, Duration::from_secs(60)).await;
        assert!(answered.await.is_ok());
    }

    #[tokio::test]
    async fn a_panic_while_stopping_is_logged_without_its_message() {
        let log = Log::default();
        let logging = log.start();
        let broken = tokio::spawn(async { panic!("{SCAM}") });
        finish(broken, Duration::from_secs(60)).await;
        drop(logging);
        let log = log.text();
        assert!(log.contains("could not finish answering tags"), "{log}");
        assert!(!log.contains(SCAM), "{log}");
    }

    #[tokio::test]
    async fn asking_for_guest_updates_is_tried_again() {
        let tries = Arc::new(AtomicUsize::new(0));
        let count = tries.clone();
        let (bot, calls) =
            telegram(
                move |method, body| match count.fetch_add(1, Ordering::SeqCst) {
                    0 | 1 => json!({"ok": false, "error_code": 502}),
                    _ => accepts(method, body),
                },
            )
            .await;
        let pause = Duration::from_millis(1);
        let each = Duration::from_secs(60);
        assert!(allow_with_retries(&bot, each, pause).await.is_ok());
        assert_eq!(calls.of("getUpdates").len(), 3);

        let (refuses, calls) = telegram(|_, _| json!({"ok": false, "error_code": 502})).await;
        assert!(allow_with_retries(&refuses, each, pause).await.is_err());
        assert_eq!(calls.of("getUpdates").len(), 3);
    }

    #[tokio::test]
    async fn a_telegram_that_never_answers_holds_up_the_start_only_briefly() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bot = bot_at(silent.local_addr().unwrap());
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = silent.accept().await {
                open.push(socket);
            }
        });
        let short = Duration::from_millis(50);
        let trying = allow_with_retries(&bot, short, short);
        let tried = tokio::time::timeout(Duration::from_secs(60), trying).await;
        let error = tried.expect("gave up").unwrap_err();
        assert!(!format!("{error:?}").contains("NOT-A-REAL"));
        let longest = ALLOW_TIMEOUT * ALLOW_TRIES + ALLOW_PAUSE * (ALLOW_TRIES - 1);
        assert!(longest <= Duration::from_secs(15));
    }

    #[tokio::test]
    async fn the_log_tells_guest_mode_off_from_a_server_that_does_not_know_it() {
        let logged = |supports: Option<bool>| async move {
            let (bot, _) = telegram(move |_, _| {
                let mut me = serde_json::to_value(bot::tests::me()).unwrap();
                if let Some(supports) = supports {
                    me["supports_guest_queries"] = supports.into();
                }
                ok(me)
            })
            .await;
            let log = Log::default();
            let _logging = log.start();
            log_mode(bot).await;
            log.text()
                .lines()
                .filter(|line| line.contains("Guest Mode"))
                .collect::<String>()
        };
        assert_eq!(logged(Some(true)).await, "");
        let off = logged(Some(false)).await;
        assert!(
            off.contains("turn it on") && !off.contains("too old"),
            "{off}"
        );
        let old = logged(None).await;
        assert!(
            old.contains("too old") && !old.contains("turn it on"),
            "{old}"
        );
    }
}
