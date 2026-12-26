//! Long polling in place of teloxide's, which turns a whole message into an empty one when it
//! can't read one part of it, so a scam could hide behind a reply or a new kind of formatting.

use std::time::Duration;

use futures::StreamExt;
use futures::stream::{self, BoxStream};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use teloxide::RequestError;
use teloxide::backoff::exponential_backoff_strategy;
use teloxide::payloads::{self, GetUpdatesSetters};
use teloxide::prelude::*;
use teloxide::requests::{JsonRequest, Payload};
use teloxide::stop::{StopFlag, StopToken, mk_stop_token};
use teloxide::types::{
    AllowedUpdate, Chat, Document, ExternalReplyInfo, InlineKeyboardButton, MessageEntity,
    MessageKind, MessageOrigin, Recipient, UpdateId, UpdateKind, User,
};
use teloxide::update_listeners::{self, AsUpdateStream, UpdateListener};

use checksen::alerts::{self, Problem};
use checksen::verdict;

use crate::bot;
use crate::inline;

const TIMEOUT_SECONDS: u32 = 10;

/// The updates that hold a message to check.
const MESSAGES: [&str; 5] = [
    "message",
    "edited_message",
    "business_message",
    "edited_business_message",
    "guest_message",
];
const CAPTIONED: [&str; 6] = ["photo", "video", "animation", "audio", "voice", "document"];
/// Words come first, so a part that would hide them is left out.
const MAIN_PARTS: [&str; 23] = [
    "text",
    "entities",
    "photo",
    "video",
    "animation",
    "audio",
    "voice",
    "document",
    "contact",
    "caption",
    "caption_entities",
    "quote",
    "from",
    "sender_chat",
    "forward_origin",
    "via_bot",
    "media_group_id",
    "business_connection_id",
    "guest_query_id",
    "edit_date",
    "reply_markup",
    "link_preview_options",
    "reply_to_message",
];
/// What gives way to the words quoted under it, since a message has either.
const WORDLESS: [&str; 11] = [
    "sticker",
    "contact",
    "location",
    "venue",
    "video_note",
    "poll",
    "dice",
    "game",
    "story",
    "checklist",
    "paid_media",
];

#[derive(Serialize)]
struct GetUpdates(payloads::GetUpdates);

impl Payload for GetUpdates {
    type Output = Vec<Raw>;
    const NAME: &'static str = payloads::GetUpdates::NAME;
}

#[derive(Serialize, Deserialize)]
struct Raw {
    update_id: u32,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// Who writes our own warnings, which quote a scam's words.
struct Own {
    bot: u64,
    alerts: Option<Recipient>,
}

pub struct Polling {
    bot: Bot,
    own: Own,
    /// Sent until Telegram answers, which then keeps it.
    allowed: Option<Vec<AllowedUpdate>>,
    token: StopToken,
    flag: StopFlag,
    stopped: bool,
    offset: i32,
    failed: u32,
    wait: Duration,
}

impl UpdateListener for Polling {
    type Err = RequestError;

    fn stop_token(&mut self) -> StopToken {
        self.token.clone()
    }

    fn hint_allowed_updates(&mut self, hint: &mut dyn Iterator<Item = AllowedUpdate>) {
        self.allowed = Some(hint.collect());
    }
}

impl<'a> AsUpdateStream<'a> for Polling {
    type StreamErr = RequestError;
    type Stream = BoxStream<'a, Result<Update, RequestError>>;

    fn as_stream(&'a mut self) -> Self::Stream {
        stream::unfold(self, |polling| async {
            let batch = polling.next().await?;
            Some((stream::iter(batch), polling))
        })
        .flatten()
        .boxed()
    }
}

impl Polling {
    pub async fn new(bot: Bot, alerts: Option<Recipient>) -> Self {
        // getUpdates fails while there is a webhook.
        let builder = update_listeners::Polling::builder(bot.clone());
        drop(builder.delete_webhook().await);
        let (token, flag) = mk_stop_token();
        // A token starts with the bot's id.
        let id = bot.token().split(':').next();
        let id = id.and_then(|id| id.parse().ok()).unwrap_or_default();
        Self {
            bot,
            own: Own { bot: id, alerts },
            allowed: None,
            token,
            flag,
            stopped: false,
            offset: 0,
            failed: 0,
            wait: Duration::ZERO,
        }
    }

    async fn next(&mut self) -> Option<Vec<Result<Update, RequestError>>> {
        if self.stopped {
            return None;
        }
        let mut ask = payloads::GetUpdates::new()
            .offset(self.offset)
            .timeout(TIMEOUT_SECONDS);
        ask.allowed_updates = self.allowed.clone();
        let answer = tokio::select! {
            biased;
            () = self.flag.clone() => {
                self.stopped = true;
                // Confirms what was handled, so a restart doesn't get it again.
                let last = payloads::GetUpdates::new().offset(self.offset).timeout(0u32).limit(1);
                let confirmed = JsonRequest::new(self.bot.clone(), GetUpdates(last)).await;
                return Some(vec![Err(confirmed.err()?)]);
            }
            answer = async {
                tokio::time::sleep(self.wait).await;
                JsonRequest::new(self.bot.clone(), GetUpdates(ask)).await
            } => answer,
        };
        alerts::tried(Problem::Updates, answer.is_ok());
        self.wait = match &answer {
            Err(RequestError::RetryAfter(wait)) => wait.duration(),
            Err(_) => exponential_backoff_strategy(self.failed),
            Ok(_) => Duration::ZERO,
        };
        self.failed = match &answer {
            Ok(_) | Err(RequestError::RetryAfter(_)) => 0,
            Err(_) => self.failed + 1,
        };
        let updates = match answer {
            Ok(updates) => updates,
            Err(error) => return Some(vec![Err(error)]),
        };
        self.allowed = None;
        if let Some(last) = updates.last() {
            self.offset = UpdateId(last.update_id).as_offset();
        }
        let read = |raw| Ok(read(raw, &self.own));
        Some(updates.into_iter().map(read).collect())
    }
}

impl Own {
    fn wrote(&self, origin: &Value) -> bool {
        match MessageOrigin::deserialize(origin) {
            Ok(MessageOrigin::User { sender_user, .. }) => sender_user.id.0 == self.bot,
            Ok(MessageOrigin::Channel { chat, .. }) => bot::is_channel(&chat, &self.alerts),
            _ => false,
        }
    }
}

fn read(mut raw: Raw, own: &Own) -> Update {
    for name in MESSAGES {
        if let Some(message) = raw.rest.get_mut(name) {
            leave_topic(message);
            add_quotes(message, own);
        }
    }
    let update = parse(&raw);
    let message = match &update.kind {
        UpdateKind::Error(_) => None,
        UpdateKind::Message(message)
        | UpdateKind::EditedMessage(message)
        | UpdateKind::BusinessMessage(message)
        | UpdateKind::EditedBusinessMessage(message) => Some(message),
        UpdateKind::CallbackQuery(query) if query.regular_message().is_some() => {
            query.regular_message()
        }
        _ => return update,
    };
    let whole = |msg: &Message| !is_empty(msg) && !msg.reply_to_message().is_some_and(is_empty);
    if message.is_some_and(whole) {
        return update;
    }
    raw.rest.values_mut().for_each(mend);
    for (name, part) in &mut raw.rest {
        if MESSAGES.contains(&name.as_str()) {
            rescue(part);
        } else if let Some(message) = part.get_mut("message") {
            rescue(message);
        }
    }
    parse(&raw)
}

/// Keeps only the main parts of a message that still can't be read.
fn rescue(message: &mut Value) {
    if is_unread(message) {
        *message = main_parts(message);
    } else if let Some(replied) = message.get_mut("reply_to_message")
        && is_unread(replied)
    {
        *replied = main_parts(replied);
    }
}

fn is_unread(message: &Value) -> bool {
    Message::deserialize(message).map_or(true, |message| is_empty(&message))
}

/// The id, date, chat, sender, words and media of a message, without any that can't be read.
fn main_parts(message: &Value) -> Value {
    let mut kept = json!({
        "message_id": message["message_id"], "date": message["date"],
        "chat": readable_chat(&message["chat"]),
    });
    for name in MAIN_PARTS {
        let Some(part) = message.get(name) else {
            continue;
        };
        let had_words = !is_unread(&kept);
        kept[name] = match name {
            "reply_to_message" => main_parts(part),
            "sender_chat" => readable_chat(part),
            "quote" => json!({"text": part["text"], "position": 0}),
            "from" if !reads::<User>(part) => json!({
                "id": part["id"], "is_bot": part["is_bot"] == true,
                "first_name": part["first_name"].as_str().unwrap_or_default(),
            }),
            _ => part.clone(),
        };
        let unread = Message::deserialize(&kept).map(|message| is_empty(&message));
        if unread.map_or(true, |empty| empty && had_words)
            && let Some(kept) = kept.as_object_mut()
        {
            kept.remove(name);
        }
    }
    kept
}

fn readable_chat(chat: &Value) -> Value {
    if reads::<Chat>(chat) {
        return chat.clone();
    }
    let kind = match chat["id"].as_i64() {
        Some(id) if id > 0 => "private",
        _ => "supergroup",
    };
    json!({"id": chat["id"], "type": kind, "title": chat["title"].as_str().unwrap_or_default()})
}

/// In a forum topic, a message that replies to nothing still replies to the topic's opening.
fn leave_topic(message: &mut Value) {
    let opens = |replied: &Value| replied.get("forum_topic_created").is_some();
    if message.get("reply_to_message").is_some_and(opens)
        && let Some(fields) = message.as_object_mut()
    {
        fields.remove("reply_to_message");
    }
}

/// Adds the words quoted from another chat to a message, and to the one it replies to. A quote
/// from the same chat is left alone, since that message was checked itself.
fn add_quotes(message: &mut Value, own: &Own) {
    match message.get_mut("reply_to_message") {
        // It never says what it replies to itself, only when that is in another chat.
        Some(replied) if replied.get("external_reply").is_some() => add_quote(replied, own),
        Some(_) => {}
        None => add_quote(message, own),
    }
}

/// `bot::own_words` takes them apart again.
fn add_quote(message: &mut Value, own: &Own) {
    let Some(quoted) = message["quote"]["text"].as_str().map(str::to_owned) else {
        return;
    };
    // A part of a page counts only by its origin, since a scammer could quote just the example.
    if verdict::is_own_page(&quoted) || own.wrote(&message["external_reply"]["origin"]) {
        return;
    }
    let has = |kind: &&str| message.get(kind).is_some();
    let captioned = has(&"caption") || CAPTIONED.iter().any(has);
    let (field, entities) = match captioned {
        true => ("caption", "caption_entities"),
        false => ("text", "entities"),
    };
    let number = message["contact"]["phone_number"].as_str();
    let own = message[field].as_str().or(number).unwrap_or_default();
    let words = format!("{own}{}{quoted}", bot::BEFORE_QUOTE);
    let start = words.len() - quoted.len();
    // Telegram marks no links in a quote.
    let links = inline::link_words(&quoted).filter_map(|link| {
        let at = start + quoted.find(link)?;
        let units = |text: &str| text.encode_utf16().count();
        Some(json!({"type": "url", "offset": units(&words[..at]), "length": units(link)}))
    });
    let marked = message[entities].as_array().cloned().unwrap_or_default();
    message[entities] = marked.into_iter().chain(links).collect();
    message[field] = words.into();
    if !captioned && let Some(fields) = message.as_object_mut() {
        fields.retain(|name, _| !WORDLESS.contains(&name.as_str()));
    }
}

/// Like teloxide, hands on what it can't read, which is how guest updates are found.
fn parse(raw: &Raw) -> Update {
    // From text, since teloxide can't read an update from a `Value`.
    let text = serde_json::to_string(raw).unwrap_or_default();
    match serde_json::from_str(&text) {
        Ok(update)
            if !matches!(
                update,
                Update {
                    kind: UpdateKind::Error(_),
                    ..
                }
            ) =>
        {
            update
        }
        _ => Update {
            id: UpdateId(raw.update_id),
            kind: UpdateKind::Error(Value::Object(raw.rest.clone())),
        },
    }
}

fn is_empty(message: &Message) -> bool {
    matches!(message.kind, MessageKind::Empty {})
}

/// Completes what teloxide can't read in a message and those inside it, or takes it out when it
/// holds no words, links or files.
fn mend(part: &mut Value) {
    let fields = match part {
        Value::Array(parts) => return parts.iter_mut().for_each(mend),
        Value::Object(fields) => fields,
        _ => return,
    };
    for (name, value) in fields.iter_mut() {
        mend(value);
        match name.as_str() {
            "entities" | "caption_entities" => keep_readable::<MessageEntity>(value),
            "inline_keyboard" => {
                let rows = value.as_array_mut().into_iter().flatten();
                rows.for_each(keep_readable::<InlineKeyboardButton>);
            }
            // It must still count as a forward.
            "forward_origin" if !reads::<MessageOrigin>(value) => {
                *value = json!({"type": "hidden_user", "sender_user_name": ""});
            }
            // Only a document may leave its type out, but in none may it be unreadable.
            "video" | "audio" | "voice" | "animation" | "document"
                if value.is_object()
                    && (value.get("mime_type").is_none() || !reads::<Document>(value)) =>
            {
                value["mime_type"] = Value::Null;
            }
            _ => {}
        }
    }
    fields.retain(|name, value| name != "external_reply" || reads::<ExternalReplyInfo>(value));
    // The words sent with a kind of media it doesn't know.
    if comes_out_empty(part) && part.get("caption").is_some() {
        part["text"] = part["caption"].clone();
        part["entities"] = part.get("caption_entities").cloned().unwrap_or(json!([]));
    }
    if comes_out_empty(part) {
        let fields: Vec<_> = part.as_object().into_iter().flat_map(Map::keys).collect();
        tracing::warn!(?fields, "a message can't be read");
    }
}

fn comes_out_empty(part: &Value) -> bool {
    part.get("message_id").is_some() && Message::deserialize(part).is_ok_and(|msg| is_empty(&msg))
}

fn reads<T: DeserializeOwned>(part: &Value) -> bool {
    T::deserialize(part).is_ok()
}

fn keep_readable<T: DeserializeOwned>(parts: &mut Value) {
    let Some(parts) = parts.as_array_mut() else {
        return;
    };
    parts.retain_mut(|part| {
        if reads::<T>(part) {
            return true;
        }
        // Whatever is new about it, its link must be checked.
        if let Some(url) = part["url"].as_str().and_then(bot::url_from_entity_text) {
            part["url"] = url.as_str().into();
            if part.get("type").is_some() {
                part["type"] = "text_link".into();
            }
        }
        reads::<T>(part)
    });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use checksen::analyzers::intent::Intent;
    use checksen::verdict::{Lang, Scam};
    use teloxide::types::{ChatId, UserId};

    use super::*;
    use crate::bot::Services;
    use crate::bot::tests::{me, services, taking_for};
    use crate::guest::tests::{Log, ok, run_until, telegram};

    const SCAM: &str = "Send me the OTP code now";
    const WARNS: i64 = -5;
    const DELETES: i64 = -6;

    fn media(kind: &str) -> Value {
        json!({
            "caption": SCAM,
            kind: {"file_id": "f", "file_unique_id": kind, "file_size": 8, "duration": 3,
                   "width": 9, "height": 9},
        })
    }

    /// What every message in a forum topic replies to when it replies to nothing else.
    fn topic() -> Value {
        let opening = json!({"forum_topic_created": {"name": "News", "icon_color": 7322096}});
        with(&sent(1, WARNS, 8, &opening), &json!({}))
    }

    /// Ordinary messages of every kind that quote these words from another chat.
    fn quoting(words: &str) -> Vec<(&'static str, Value)> {
        let person = json!({"type": "hidden_user", "date": 0, "sender_user_name": "Dara"});
        let quote = json!({"quote": {"text": words, "position": 0},
                           "external_reply": {"origin": person}});
        let sticker = json!({"file_id": "f", "file_unique_id": "s", "file_size": 8, "width": 9,
            "height": 9, "type": "regular", "is_animated": false, "is_video": false});
        let photo = json!([{"file_id": "f", "file_unique_id": "q", "file_size": 8,
                            "width": 9, "height": 9}]);
        let mut file = media("document");
        file.as_object_mut().unwrap().remove("caption");
        [
            (
                "quoted under words",
                json!({"text": "See you at the market tomorrow"}),
            ),
            ("quoted under a greeting", json!({"text": "hi"})),
            ("quoted under a question", json!({"text": "is it real?"})),
            ("quoted under thanks", json!({"text": "ok thanks"})),
            (
                "quoted under a tag",
                json!({"text": "@CheckSen_bot",
                       "entities": [{"type": "mention", "offset": 0, "length": 13}]}),
            ),
            ("quoted under a sticker", json!({"sticker": sticker})),
            ("quoted under a photo", json!({"photo": photo})),
            (
                "quoted under a caption",
                json!({"photo": photo, "caption": "Lunch"}),
            ),
            ("quoted under a file", file),
            (
                "quoted in a forum topic",
                json!({"text": "Look", "reply_to_message": topic()}),
            ),
            (
                "quoted under a contact",
                json!({"contact": {"phone_number": "012345678", "first_name": "Dara"}}),
            ),
        ]
        .map(|(name, message)| (name, with(&message, &quote)))
        .into()
    }

    /// Scams with a part that teloxide can't read.
    fn unreadable() -> Vec<(&'static str, Value)> {
        let formatted = |entity: &Value| json!({"text": SCAM, "entities": [entity]});
        let button =
            |button: Value| json!({"text": SCAM, "reply_markup": {"inline_keyboard": [[button]]}});
        let date = json!({"type": "date_time", "offset": 0, "length": 4, "unix_time": 1});
        let bare = json!({"type": "text_link", "offset": 0, "length": 4, "url": "shop.example"});
        let person = json!({"type": "hidden_user", "date": 0, "sender_user_name": "Dara"});
        let news = json!({"id": -1009, "type": "channel", "title": "News"});
        let post = json!({"type": "channel", "chat": news, "message_id": 4, "date": 0});
        let photo = json!([{"file_id": "f", "file_unique_id": "p", "file_size": 8,
                            "width": 9, "height": 9}]);
        let quote = json!({"text": "at 9", "position": 0, "entities": [date]});
        let mut odd_type = media("document");
        odd_type["document"]["mime_type"] = "apk".into();
        let replied = with(&sent(1, 8, 8, &formatted(&date)), &json!({}));
        let mut scams = vec![
            (
                "a reply to a text in another chat",
                json!({"text": SCAM, "external_reply": {"origin": person}}),
            ),
            (
                "a reply to a photo in another chat",
                json!({"text": SCAM, "external_reply": {"origin": person, "photo": photo}}),
            ),
            (
                "a reply that quotes a channel",
                json!({
                    "text": SCAM, "quote": quote,
                    "external_reply": {"origin": post, "chat": news, "message_id": 4},
                }),
            ),
            ("new formatting", formatted(&date)),
            (
                "new formatting in a caption",
                json!({"photo": photo, "caption": SCAM, "caption_entities": [date]}),
            ),
            ("a text link without http", formatted(&bare)),
            (
                "a new kind of button",
                button(json!({"text": "Open", "new_kind": {}})),
            ),
            (
                "a button link without http",
                button(json!({"text": "Open", "url": "shop.example"})),
            ),
            (
                "a new kind of forward",
                json!({"text": SCAM, "forward_origin": {"type": "planet", "date": 0}}),
            ),
            (
                "a reply to new formatting",
                json!({"text": SCAM, "reply_to_message": replied}),
            ),
            ("a file whose type isn't one", odd_type),
            (
                "a reply to something unreadable",
                json!({"text": SCAM, "reply_to_message": {"message_id": 1, "text": "Lunch?"}}),
            ),
            (
                "a caption in reply to something unreadable",
                json!({"photo": photo, "caption": SCAM, "reply_to_message": {"text": "Lunch?"}}),
            ),
            (
                "a file in reply to something unreadable",
                with(
                    &media("document"),
                    &json!({"reply_to_message": "a new kind"}),
                ),
            ),
            (
                "a new kind of sender",
                json!({"text": SCAM, "sender_chat": {"id": -77, "type": "planet"}}),
            ),
            (
                "a part of another shape",
                json!({"text": SCAM, "via_bot": "a new kind"}),
            ),
            (
                "in a forum topic",
                json!({"text": SCAM, "reply_to_message": topic()}),
            ),
            ("a new kind of media", media("live_photo")),
            (
                "a new kind of media with a quote",
                with(
                    &media("live_photo"),
                    &json!({"quote": {"text": "at 9", "position": 0}}),
                ),
            ),
        ];
        scams.extend(quoting(SCAM));
        for kind in ["video", "audio", "voice", "animation", "document"] {
            scams.push((kind, media(kind)));
        }
        scams
    }

    fn with(message: &Value, extra: &Value) -> Value {
        let mut message = message.clone();
        for (field, value) in extra.as_object().unwrap() {
            message[field] = value.clone();
        }
        message
    }

    fn sent(id: u64, chat: i64, from: u64, extra: &Value) -> Value {
        let kind = if chat < 0 { "group" } else { "private" };
        let message = json!({
            "message_id": id, "date": 0,
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Dara"},
            "from": {"id": from, "is_bot": false, "first_name": "Dara"},
        });
        with(&message, extra)
    }

    fn accepts(method: &str, body: &Value) -> Value {
        match method {
            "getMe" => ok(serde_json::to_value(me()).unwrap()),
            "getWebhookInfo" => ok(json!({
                "url": "", "has_custom_certificate": false, "pending_update_count": 0,
            })),
            // Each connection is named after its owner.
            "getBusinessConnection" => {
                let id = body["business_connection_id"].as_str().unwrap();
                let owner: u64 = id.parse().unwrap();
                ok(json!({
                    "id": id, "user_chat_id": owner, "date": 0, "is_enabled": true,
                    "user": {"id": owner, "is_bot": false, "first_name": "Sok"},
                }))
            }
            "sendMessage" => ok(json!({
                "message_id": 1, "date": 0, "text": "sent",
                "chat": {"id": 7, "type": "private", "first_name": "Sok"},
            })),
            "deleteMessage" => ok(true.into()),
            "answerGuestQuery" => ok(json!({"inline_message_id": "i"})),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        }
    }

    /// Hands these out until they are confirmed.
    fn gives(updates: Vec<Value>) -> impl Fn(&str, &Value) -> Value {
        let after = updates.last().unwrap()["update_id"].as_i64().unwrap() + 1;
        move |method, body| match method {
            "getUpdates" if body["offset"].as_i64() == Some(after) => ok(json!([])),
            "getUpdates" => ok(updates.clone().into()),
            _ => accepts(method, body),
        }
    }

    #[tokio::test]
    async fn no_part_the_library_cannot_read_hides_a_scam() {
        let scams = unreadable();
        // Each scam has its own people, so that no limit is reached.
        let ids = |n: usize| {
            let n = n as u64;
            (100 + n, 200 + n, 300 + n, 400 + n)
        };
        let mention = json!({"type": "mention", "offset": 0, "length": 13});
        let mut updates = Vec::new();
        for (n, (_, scam)) in scams.iter().enumerate() {
            let (id, owner, tag, tag_on) = ids(n);
            let connected = json!({"business_connection_id": owner.to_string()});
            let query = |id: u64| json!({"guest_query_id": id.to_string()});
            let asks = json!({
                "text": "@CheckSen_bot", "entities": [mention],
                "reply_to_message": sent(1, 8, 8, scam),
            });
            for (kind, message) in [
                ("message", sent(id, id as i64, id, scam)),
                ("message", sent(id, WARNS, id, scam)),
                ("message", sent(id, DELETES, id, scam)),
                ("business_message", with(&sent(id, 8, 8, scam), &connected)),
                ("guest_message", with(&sent(id, 8, tag, scam), &query(tag))),
                (
                    "guest_message",
                    with(&sent(id, 8, tag_on, &asks), &query(tag_on)),
                ),
            ] {
                updates.push(json!({"update_id": updates.len() + 1, kind: message}));
            }
        }
        let services = services();
        services.protected.set(
            ChatId(WARNS),
            Some(crate::protect::Choice {
                delete: false,
                ai: false,
            }),
        );
        services.protected.set(
            ChatId(DELETES),
            Some(crate::protect::Choice {
                delete: true,
                ai: false,
            }),
        );
        let (bot, calls) = telegram(gives(updates)).await;
        let warns = |text: &Value| text.as_str().is_some_and(|text| text.contains('🔴'));
        let missing = || {
            let mut sent = calls.of("sendMessage");
            sent.retain(|body| warns(&body["text"]));
            let mut answers = calls.of("answerGuestQuery");
            answers.retain(|body| warns(&body["result"]["input_message_content"]["message_text"]));
            let told: BTreeSet<_> = sent
                .iter()
                .filter_map(|body| body["chat_id"].as_u64())
                .collect();
            let warned: BTreeSet<_> = sent
                .iter()
                .filter(|body| body["chat_id"] == WARNS)
                .filter_map(|body| body["reply_parameters"]["message_id"].as_u64())
                .collect();
            let deleted: BTreeSet<_> = calls
                .of("deleteMessage")
                .iter()
                .filter_map(|body| body["message_id"].as_u64())
                .collect();
            let answered: BTreeSet<u64> = answers
                .iter()
                .filter_map(|body| body["guest_query_id"].as_str()?.parse().ok())
                .collect();
            let mut missing = Vec::new();
            for (n, (name, _)) in scams.iter().enumerate() {
                let (id, owner, tag, tag_on) = ids(n);
                for (place, seen, id) in [
                    ("private", &told, id),
                    ("group", &warned, id),
                    ("deleting group", &deleted, id),
                    ("guard", &told, owner),
                    ("tag", &answered, tag),
                    ("tag in reply", &answered, tag_on),
                ] {
                    if !seen.contains(&id) {
                        missing.push(format!("{place}: {name}"));
                    }
                }
            }
            missing
        };
        let started = Instant::now();
        let done = |_: &_| missing().is_empty() || started.elapsed() > Duration::from_secs(40);
        run_until(&bot, &calls, services, done).await;
        assert_eq!(missing(), [""; 0]);
    }

    #[tokio::test]
    async fn what_replies_to_something_unreadable_still_knows_who_sent_it() {
        let unreadable =
            json!({"message_id": 1, "text": "x", "sender_chat": {"id": -77, "type": "planet"}});
        let whole = with(
            &sent(
                2,
                WARNS,
                7,
                &json!({"text": SCAM, "business_connection_id": "7"}),
            ),
            &json!({"reply_to_message": unreadable, "from": {"id": 7, "is_bot": false}}),
        );
        let read = message(json!({"update_id": 1, "message": whole}));
        assert_eq!(read.from.as_ref().unwrap().id, UserId(7));
        assert_eq!(read.chat.id, ChatId(WARNS));
        assert_eq!(read.text(), Some(SCAM));
        let read = serde_json::to_value(read).unwrap();
        assert_eq!(read["business_connection_id"], "7");
    }

    #[test]
    fn who_wrote_a_message_outlasts_what_cannot_be_read() {
        let planet = json!({"type": "planet", "id": -77, "date": 0});
        let extra = json!({"text": SCAM, "via_bot": "a new kind",
                           "sender_chat": planet, "forward_origin": planet});
        let read = message(json!({"update_id": 1, "message": sent(1, WARNS, 7, &extra)}));
        assert_eq!(read.sender_chat.as_ref().unwrap().id, ChatId(-77));
        assert!(read.forward_origin().is_some());
    }

    fn message(update: Value) -> Message {
        match read(
            serde_json::from_value(update).unwrap(),
            &Own {
                bot: 99,
                alerts: None,
            },
        )
        .kind
        {
            UpdateKind::Message(message) => message,
            UpdateKind::CallbackQuery(query) => query.regular_message().unwrap().clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn links_files_and_senders_outlast_what_cannot_be_read() {
        for (name, scam) in unreadable() {
            if name.starts_with("quoted") {
                continue;
            }
            let whole = sent(1, 7, 7, &scam);
            let tapped = json!({"update_id": 1, "callback_query": {
                "id": "1", "chat_instance": "i", "data": "x", "from": whole["from"],
                "message": with(&sent(2, 7, 99, &json!({"text": "?", "date": 1})),
                                &json!({"reply_to_message": whole})),
            }});
            let tapped = message(tapped).reply_to_message().unwrap().clone();
            let sent = message(json!({"update_id": 1, "message": whole}));
            for read in [sent, tapped] {
                let words = read.text().or(read.caption()).unwrap();
                assert_eq!(words.split("\n\n").next(), Some(SCAM), "{name}");
                assert_eq!(read.from.as_ref().unwrap().id, UserId(7), "{name}");
                let forwarded = scam.get("forward_origin").is_some();
                assert_eq!(read.forward_origin().is_some(), forwarded, "{name}");
                let link = scam.to_string().contains("shop.example");
                let read = serde_json::to_value(&read).unwrap();
                let kept = read.to_string().contains("http://shop.example/");
                assert_eq!(kept, link, "{name}");
                for kind in ["photo", "video", "audio", "voice", "document"] {
                    let had = scam.get(kind).is_some();
                    assert_eq!(read.get(kind).is_some(), had, "{name}: {kind}");
                }
            }
        }
    }

    #[test]
    fn what_stays_unread_is_logged_by_its_field_names_only() {
        let log = Log::default();
        let logging = log.start();
        let unread = sent(1, 7, 7, &json!({"new_thing": {"note": SCAM}}));
        let read = message(json!({"update_id": 1, "message": unread}));
        drop(logging);
        assert!(is_empty(&read));
        let log = log.text();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("new_thing"), "{log}");
        for private in ["OTP", "note", "Dara", "Family"] {
            assert!(!log.contains(private), "{log}");
        }
    }

    #[tokio::test]
    async fn an_error_is_waited_out_and_logged_without_the_message_in_it() {
        let message = sent(1, 7, 7, &json!({"text": SCAM}));
        let updates = gives(vec![json!({"update_id": 5, "message": message})]);
        let polls = Arc::new(AtomicUsize::new(0));
        let (bot, calls) = telegram(move |method, body| match method {
            "getUpdates" if body["timeout"] != 0 => match polls.fetch_add(1, Ordering::SeqCst) {
                0 => json!({"ok": true, "result": {"text": SCAM}}),
                1 => json!({"ok": false, "error_code": 429, "description": "Too Many Requests",
                            "parameters": {"retry_after": 1}}),
                _ => updates(method, body),
            },
            _ => updates(method, body),
        })
        .await;
        let log = Log::default();
        let logging = log.start();
        let started = Instant::now();
        run_until(&bot, &calls, services(), |calls| {
            !calls.of("sendMessage").is_empty()
        })
        .await;
        drop(logging);
        assert!(started.elapsed() >= Duration::from_secs(2));
        let log = log.text();
        let failed = log.matches("could not get updates").count();
        assert_eq!(failed, 2, "{log}");
        assert!(!log.contains("OTP"), "{log}");
        let polls = calls.of("getUpdates");
        let last = polls.last().unwrap();
        assert_eq!((&last["offset"], &last["limit"]), (&json!(6), &json!(1)));
    }

    #[tokio::test]
    async fn the_kinds_of_update_are_asked_for_until_telegram_answers() {
        let polls = AtomicUsize::new(0);
        let (bot, calls) = telegram(move |method, _| match method {
            "getUpdates" if polls.fetch_add(1, Ordering::SeqCst) == 0 => {
                json!({"ok": false, "error_code": 429, "description": "Too Many Requests",
                       "parameters": {"retry_after": 1}})
            }
            "getUpdates" => ok(json!([])),
            _ => ok(json!(true)),
        })
        .await;
        let mut polling = Polling::new(bot, None).await;
        polling.hint_allowed_updates(&mut [AllowedUpdate::BusinessMessage].into_iter());
        for fails in [true, false, false] {
            let batch = polling.next().await.unwrap();
            assert_eq!(batch.iter().any(Result::is_err), fails);
        }
        let asked = calls.of("getUpdates");
        let asked: Vec<_> = asked.iter().map(|poll| &poll["allowed_updates"]).collect();
        let kinds = json!(["business_message"]);
        assert_eq!(asked, [&kinds, &kinds, &Value::Null]);
    }

    fn quote(own: &str, quoted: &str) -> Value {
        json!({"text": own, "quote": {"text": quoted, "position": 0}})
    }

    /// What someone (7) is answered in their own chat with the bot, or in a group.
    async fn answers(chat: i64, messages: Vec<Value>, services: Services) -> Vec<String> {
        let updates = (1..)
            .zip(messages)
            .map(|(id, message)| json!({"update_id": id, "message": sent(id, chat, 7, &message)}));
        let (bot, calls) = telegram(gives(updates.collect())).await;
        run_until(&bot, &calls, services, |calls| {
            calls
                .of("getUpdates")
                .iter()
                .any(|poll| poll["offset"].as_i64() > Some(1))
        })
        .await;
        let sent = calls.of("sendMessage").into_iter();
        sent.map(|body| body["text"].as_str().unwrap().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn an_ordinary_quote_from_another_chat_stays_quiet() {
        let chats = [
            quote("ok, I'll pay tomorrow", "Dinner at 7, $5 each"),
            quote("បាទ ស្អែកជួបគ្នា", "ស្អែកប្រជុំម៉ោង ៩ ណា"),
            quote(
                "Which one?",
                "The code for the door is 4567, don't tell the kids",
            ),
            // From this chat, so it was checked itself.
            with(
                &quote("ok", SCAM),
                &json!({"reply_to_message": sent(90, WARNS, 8, &json!({"text": SCAM}))}),
            ),
        ];
        let services = services();
        services.protected.set(
            ChatId(WARNS),
            Some(crate::protect::Choice {
                delete: false,
                ai: false,
            }),
        );
        assert_eq!(answers(WARNS, chats.to_vec(), services).await, [""; 0]);
        let guarded = |(id, message): (u64, &Value)| {
            let message = with(
                &sent(id, 8, 8, message),
                &json!({"business_connection_id": "7"}),
            );
            json!({"update_id": id, "business_message": message})
        };
        let updates = (1..).zip(&chats).map(guarded).collect();
        let (bot, calls) = telegram(gives(updates)).await;
        run_until(&bot, &calls, bot::tests::services(), |calls| {
            calls
                .of("getUpdates")
                .iter()
                .any(|poll| poll["offset"] == 5)
        })
        .await;
        assert!(calls.of("sendMessage").is_empty());
    }

    #[tokio::test]
    async fn quoted_words_are_checked_but_never_answered() {
        for (own, quoted, shown) in [
            ("/check", SCAM, "🔴"),
            ("/check", "The meeting is on Friday at nine", "⚪"),
            ("/help", "hi", "CheckSen"),
            ("/lang en", "ok", "English"),
            ("Look at what they wrote to me", "/forget", "⚪"),
            ("Look at what they wrote to me", "I was scammed", "⚪"),
            ("Look at what they wrote to me", "is it real?", "⚪"),
            ("Look at this", "Open aba-verify.example/login now", "🟠"),
        ] {
            let services = services();
            services.guard.language(7, Some(Lang::En));
            let told = answers(7, vec![quote(own, quoted)], services).await;
            assert_eq!(told.len(), 1, "{own} {quoted}: {told:?}");
            assert!(told[0].contains(shown), "{own} {quoted}: {told:?}");
        }
    }

    #[tokio::test]
    async fn a_guess_about_quoted_words_is_not_taken_for_the_person_who_quotes_them() {
        for guess in [
            Intent::AlreadyScammed,
            Intent::AsksPrivacy,
            Intent::Greeting,
        ] {
            let mut services = services();
            taking_for(guess, &mut services);
            services.guard.language(7, Some(Lang::En));
            let quote = quote("Look at what they wrote to me", "I lost my phone on Friday");
            let told = answers(7, vec![quote], services).await;
            assert!(told.last().unwrap().contains('⚪'), "{guess:?}: {told:?}");
        }
    }

    #[tokio::test]
    async fn words_quoted_after_a_warning_are_a_new_message_to_check() {
        const WORDS: &str = "The picnic is on Friday at the river";
        for unreadable in [
            json!({}),
            json!({"via_bot": "a new kind"}),
            json!({"quote": {"text": WORDS, "position": "a new kind"}}),
        ] {
            let services = services();
            services.guard.language(7, Some(Lang::En));
            let quote = with(&quote("he wrote this too", WORDS), &unreadable);
            let told = answers(7, vec![json!({"text": SCAM}), quote], services).await;
            assert_eq!(told.len(), 2, "{unreadable}: {told:?}");
            assert!(
                told[0].contains('🔴') && told[1].contains('⚪'),
                "{unreadable}: {told:?}"
            );
        }
    }

    #[tokio::test]
    async fn quotes_of_our_own_warnings_are_left_alone() {
        let user = |id: u64| {
            json!({"type": "user", "date": 0,
                   "sender_user": {"id": id, "is_bot": id == 99, "first_name": "CheckSen"}})
        };
        let post = |id: i64, username: &str| {
            json!({"type": "channel", "date": 0, "message_id": 4, "chat":
                   {"id": id, "type": "channel", "title": "Alerts", "username": username}})
        };
        let page = Scam::ALL[0].warning(Lang::En);
        let (_, example) = page.trim().split_once('\n').unwrap();
        let alerts = [
            None,
            Some(ChatId(-1007).into()),
            Some(Recipient::ChannelUsername("@SenAlerts".to_owned())),
        ];
        for channel in &alerts {
            let is_ours = channel.is_some();
            for (name, quoted, origin, checked) in [
                ("this bot", SCAM, user(99), false),
                ("someone", SCAM, user(8), true),
                ("our channel", SCAM, post(-1007, "senalerts"), !is_ours),
                ("another channel", SCAM, post(-1008, "SenAlerts2"), true),
                ("a page from someone", &*page, user(8), false),
                ("a page from nowhere", &*page, Value::Null, false),
                ("a part of a page", example, user(8), true),
                ("a part from nowhere", example, Value::Null, true),
            ] {
                let mut sent = sent(1, WARNS, 7, &quote("careful everyone", quoted));
                if !origin.is_null() {
                    sent["external_reply"] = json!({"origin": origin});
                }
                let raw = json!({"update_id": 1, "message": sent});
                let own = Own {
                    bot: 99,
                    alerts: channel.clone(),
                };
                let UpdateKind::Message(read) =
                    read(serde_json::from_value(raw).unwrap(), &own).kind
                else {
                    panic!("{name}");
                };
                let text = read.text().unwrap();
                assert!(text.starts_with("careful everyone"), "{name}");
                assert_eq!(text.contains(quoted), checked, "{name}, {channel:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_group_keeps_a_warning_that_quotes_ours_but_not_the_scam_beside_it() {
        let post = json!({"type": "channel", "date": 0, "message_id": 4,
                          "chat": {"id": -1007, "type": "channel", "title": "Alerts"}});
        for (own, removed) in [("careful everyone", 0), (SCAM, 1)] {
            let services = Services {
                alert_channel: Some(ChatId(-1007).into()),
                ..services()
            };
            services.protected.set(
                ChatId(DELETES),
                Some(crate::protect::Choice {
                    delete: true,
                    ai: false,
                }),
            );
            let message = with(
                &quote(own, SCAM),
                &json!({"external_reply": {"origin": post}}),
            );
            let told = answers(DELETES, vec![message], services).await;
            assert_eq!(told.len(), removed, "{own}: {told:?}");
        }
    }
}
