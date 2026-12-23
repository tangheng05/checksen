//! Guest Mode: someone tags `@CheckSen_bot` in a chat the bot isn't in, and it answers once, there.
//! teloxide 0.17 doesn't know these updates, and its dispatcher logs whole updates it can't read,
//! so they are taken out of the stream first and answered with raw API calls.

use std::future::ready;
use std::sync::Arc;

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
    MessageKind, ParseMode, UpdateKind,
};
use teloxide::update_listeners::{AsUpdateStream, Polling, UpdateListener, polling_default};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::task::JoinSet;

use checksen::verdict::{self, Lang};

use crate::bot::{self, Services};
use crate::guard::Reply;
use crate::inline;

/// Every kind of update the dispatcher handles, and the one it can't.
const ALLOWED_UPDATES: [&str; 6] = [
    "message",
    "edited_message",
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
}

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
    let code = answer.error_code.unwrap_or_default();
    anyhow::ensure!(answer.ok, "Telegram answered with error {code}");
    Ok(answer.result)
}

/// Telegram keeps this list for later calls that leave it out. No offset, so nothing is confirmed.
pub async fn allow_guest_updates(bot: &Bot) -> anyhow::Result<()> {
    let body = json!({"timeout": 0, "limit": 1, "allowed_updates": ALLOWED_UPDATES});
    call(bot, "getUpdates", &body).await.map(drop)
}

/// Whether Guest Mode is on in BotFather, which teloxide's `Me` doesn't say.
pub async fn is_on(bot: &Bot) -> anyhow::Result<bool> {
    let me = call(bot, "getMe", &json!({})).await?;
    Ok(me["supports_guest_queries"] == true)
}

/// Passes on what the dispatcher can read, and sends tags to `answer_all`.
pub struct Listener<L> {
    inner: L,
    guests: UnboundedSender<Guest>,
    /// `allow_guest_updates` worked, so the dispatcher's own list mustn't replace it.
    keeps_allowed: bool,
}

/// teloxide's own long polling, with guest updates when Telegram allows them.
pub async fn listen(bot: &Bot, guests: UnboundedSender<Guest>) -> Listener<Polling<Bot>> {
    // First, because it removes a webhook, and getUpdates fails while there is one.
    let inner = polling_default(bot.clone()).await;
    let allowed = allow_guest_updates(bot).await;
    if let Err(error) = &allowed {
        tracing::warn!(%error, "could not ask for guest updates; tags in other chats go unanswered");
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
            let mut fields = raw.as_object().into_iter().flat_map(|raw| raw.keys());
            let kind = fields.find(|field| *field != "update_id");
            tracing::warn!(kind, "skipped an update the bot can't read");
        }
    }
    None
}

/// Unlike teloxide's own handler, never logs the URL or the updates in an unreadable answer.
pub async fn log_poll_error(error: RequestError) {
    let error = match error {
        RequestError::InvalidJson { .. } => "unreadable answer".to_owned(),
        RequestError::Network(error) => Arc::into_inner(error).map_or_else(
            || "network error".to_owned(),
            |error| format!("{:#}", anyhow::Error::from(error.without_url())),
        ),
        error => error.to_string(),
    };
    tracing::error!(error, "could not get updates");
}

/// Answers each tag in its own task, and returns when the listener is gone and all are answered.
pub async fn answer_all(
    bot: Bot,
    me: Me,
    services: Arc<Services>,
    mut guests: UnboundedReceiver<Guest>,
) {
    let mut answering = JoinSet::new();
    while let Some(guest) = guests.recv().await {
        answering.spawn(handle(bot.clone(), guest, me.clone(), services.clone()));
        while answering.try_join_next().is_some() {}
    }
    while answering.join_next().await.is_some() {}
}

pub async fn handle(bot: Bot, guest: Guest, me: Me, services: Arc<Services>) {
    let Guest { query_id, message } = guest;
    // The bot's own help names it, so answering bots could go around in circles.
    if bot::sent_by_bot(&message) || !services.guard.first_guest_query(&query_id) {
        return;
    }
    let (asker, lang) = asker(&message, &services).await;
    let target = target(message, &me);
    let content = if target.text() == Some("") {
        InputMessageContentText::new(verdict::GREETING.get(lang))
    } else {
        match bot::guest_reply(&bot, &target, asker, lang, &services).await {
            Some(reply) => content(&reply, lang),
            None => return,
        }
    };
    let result = inline::article("CheckSen", "", content);
    let body = json!({"guest_query_id": query_id, "result": result});
    if let Err(error) = call(&bot, "answerGuestQuery", &body).await {
        tracing::warn!(%error, "could not answer a tag");
    }
}

/// Whose limit a tag counts against, and their saved language; nothing is learned from the tag.
async fn asker(message: &Message, services: &Services) -> (u64, Lang) {
    let guard = &services.guard;
    match (&message.sender_chat, &message.from) {
        (None, Some(user)) => {
            let store = services.store.as_deref();
            let lang = guard.saved_language(user.id.0, None, store).await;
            (user.id.0, lang)
        }
        // Their own key, since the bot may know a chat with the same id.
        (chat, _) => {
            let chat = chat.as_ref().unwrap_or(&message.chat);
            (guard.key(("guest chat", chat.id)), Lang::Km)
        }
    }
}

/// What to check: the message replied to, or else the tag's own words.
fn target(mut message: Message, me: &Me) -> Message {
    if let Some(replied) = message.reply_to_message() {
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
    match verdict::fit(&reply.text) {
        Some(html) => InputMessageContentText::new(html).parse_mode(ParseMode::Html),
        None => InputMessageContentText::new(verdict::REPLY_FAILED.get(lang)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    use std::time::Duration;

    use checksen::analyzers::llm::{Media, Transcriber};
    use checksen::analyzers::text;
    use futures::future::BoxFuture;
    use teloxide::stop::mk_stop_token;
    use teloxide::types::ChatId;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc::unbounded_channel;

    use super::*;
    use crate::guard::Admission;

    const TOKEN: &str = "123456:NOT-A-REAL-TOKEN";
    const SCAM: &str = "Send me the OTP code now";

    /// What the bot asked a stand-in for Telegram, by method.
    #[derive(Clone, Default)]
    struct Calls(Arc<Mutex<Vec<(String, Value)>>>);

    impl Calls {
        fn of(&self, method: &str) -> Vec<Value> {
            let calls = self.0.lock().unwrap();
            let named = calls.iter().filter(|(name, _)| name == method);
            named.map(|(_, body)| body.clone()).collect()
        }

        fn methods(&self) -> Vec<String> {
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
    async fn telegram(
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
                        if body.len() >= length {
                            break (head.to_owned(), body.to_owned());
                        }
                    };
                    let path = head.split(' ').nth(1).unwrap();
                    let answer = if path.starts_with(&format!("/custom/file/bot{TOKEN}/")) {
                        "the file".to_owned()
                    } else {
                        let method = path.strip_prefix(&format!("/custom/bot{TOKEN}/")).unwrap();
                        let method = method[..1].to_lowercase() + &method[1..];
                        let body = serde_json::from_str(&body).unwrap_or(Value::Null);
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

    fn ok(result: Value) -> Value {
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
    fn read(raw: &Value) -> Update {
        serde_json::from_str(&raw.to_string()).unwrap()
    }

    fn unread(raw: Value) -> Update {
        let mut update = read(&raw);
        assert!(matches!(update.kind, UpdateKind::Error(_)));
        update.kind = UpdateKind::Error(raw);
        update
    }

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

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
        fn start(&self) -> tracing::subscriber::DefaultGuard {
            let log = self.clone();
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .with_writer(move || log.clone())
                    .finish(),
            )
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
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

    fn handlers_dispatcher(
        bot: &Bot,
        services: &Arc<Services>,
    ) -> Dispatcher<Bot, RequestError, teloxide::dispatching::DefaultKey> {
        Dispatcher::builder(bot.clone(), crate::handlers())
            .dependencies(dptree::deps![
                services.clone(),
                None::<Arc<crate::store::Store>>
            ])
            .build()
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
        handlers_dispatcher(&bot, &services)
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
        assert!(is_on(&bot).await.unwrap());
        let (off, _) = telegram(|_, _| ok(serde_json::to_value(bot::tests::me()).unwrap())).await;
        assert!(!is_on(&off).await.unwrap());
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
        for _ in 0..28 {
            services.guard.admit(7);
        }
        let (bot, calls) = telegram(accepts).await;
        let me = bot::tests::me();
        let tagged = || guest("q1", tag_on(json!({"text": SCAM})));
        tokio::join!(
            handle(bot.clone(), tagged(), me.clone(), services.clone()),
            handle(bot.clone(), tagged(), me.clone(), services.clone()),
        );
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
        for _ in 0..30 {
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
        let context = Arc::new(verdict::context(&checks, None).unwrap());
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
        assert!(services.guard.first_warning(-5, 39) && services.guard.first_warning(-5, 40));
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
    async fn run_until(bot: &Bot, calls: &Calls, done: impl Fn(&Calls) -> bool) {
        let services = Arc::new(bot::tests::services());
        let (guests, queue) = unbounded_channel();
        let listener = listen(bot, guests).await;
        let mut dispatcher = handlers_dispatcher(bot, &services);
        let stop = dispatcher.shutdown_token();
        let answering = answer_all(bot.clone(), bot::tests::me(), services, queue);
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
            )
        };
        tokio::time::timeout(Duration::from_secs(20), running)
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
        run_until(&bot, &calls, both_answered).await;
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
        run_until(&bot, &calls, both_answered).await;
        let asked = calls.of("getUpdates")[1]["allowed_updates"].clone();
        assert_eq!(asked.as_array().unwrap().len(), ALLOWED_UPDATES.len() - 1);
    }
}
