//! A second, paid AI service, asked about a message only when the first one is out of quota or
//! fails, and first of all for answers to typed questions. It speaks the common "chat completions" format, so its address, model and prices are settings.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::NaiveDate;
use futures::future::BoxFuture;
use reqwest::header::HeaderValue;
use reqwest::{Client, StatusCode, Url};
use serde_json::{Value, json};

use super::writer::{Draft, WRITER_PROMPT, Writer, draft_schema, parse_draft};
use super::{
    Classification, Classifier, Media, Refused, SYSTEM_PROMPT, TRANSCRIBE_PROMPT, Transcriber,
    Transcript, output_schema, parse_classification, read_answer, user_prompt,
};
use crate::analyzers::Signal;
use crate::env_var;

/// Set aside before each call, in millionths of a dollar. More than any call should cost.
pub const RESERVED: i64 = 50_000;
const MAX_ANSWER_TOKENS: u32 = 4_096;

/// No call was made, because of a limit and not because the service fails.
#[derive(Debug)]
pub struct NoneLeft;

impl std::fmt::Display for NoneLeft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no call to the backup AI is left for now")
    }
}

impl std::error::Error for NoneLeft {}

/// Keeps the calls within a monthly amount of money, in millionths of a dollar.
pub trait Spending: Send + Sync {
    /// Sets `RESERVED` aside and returns the month it counts for, or None when no call may be made.
    fn reserve(&self) -> BoxFuture<'_, Option<NaiveDate>>;
    /// Puts what a call cost in place of what was set aside for it.
    fn settle(&self, month: NaiveDate, cost: i64) -> BoxFuture<'_, ()>;
}

/// Dollars for a million tokens, which is millionths of a dollar for one.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Prices {
    input: f64,
    output: f64,
}

impl Prices {
    fn parse(prices: &str) -> Option<Self> {
        let (input, output) = prices.split_once(',')?;
        let price = |price: &str| {
            let price: f64 = price.trim().parse().ok()?;
            (price > 0.0 && price.is_finite()).then_some(price)
        };
        Some(Self {
            input: price(input)?,
            output: price(output)?,
        })
    }

    /// At least what the answer cost: discounts are ignored, and tokens spent on thinking, which
    /// some services leave out of the answer's own, count as output.
    fn cost(self, answer: &Value) -> Option<i64> {
        let usage = &answer["usage"];
        let input = usage["prompt_tokens"].as_u64()?;
        let total = usage["total_tokens"].as_u64()?;
        let output = total
            .checked_sub(input)?
            .max(usage["completion_tokens"].as_u64()?);
        Some((input as f64 * self.input + output as f64 * self.output).ceil() as i64)
    }
}

pub struct Backup {
    http: Client,
    key: HeaderValue,
    url: Url,
    model: String,
    prices: Prices,
    spending: Arc<dyn Spending>,
}

impl Backup {
    /// None when it isn't set up. A setting that is missing or wrong stops the start.
    pub fn from_env(spending: Option<Arc<dyn Spending>>) -> anyhow::Result<Option<Self>> {
        let Some(key) = env_var("BACKUP_AI_KEY") else {
            return Ok(None);
        };
        let spending =
            spending.context("BACKUP_AI_KEY needs DATABASE_URL, where its cost is counted")?;
        let setting = |name| env_var(name).with_context(|| format!("BACKUP_AI_KEY needs {name}"));
        let url: Url = setting("BACKUP_AI_URL")?
            .parse()
            .context("BACKUP_AI_URL is not a valid address")?;
        ensure!(url.scheme() == "https", "BACKUP_AI_URL must use https");
        let prices = Prices::parse(&setting("BACKUP_AI_PRICES")?).context(
            "BACKUP_AI_PRICES must be the dollars for a million tokens in and out, like 1.25,2.50",
        )?;
        let model = setting("BACKUP_AI_MODEL")?;
        Self::new(&key, url, model, prices, spending).map(Some)
    }

    fn new(
        key: &str,
        url: Url,
        model: String,
        prices: Prices,
        spending: Arc<dyn Spending>,
    ) -> anyhow::Result<Self> {
        // The library's own error could show the key.
        let mut key = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| anyhow::anyhow!("BACKUP_AI_KEY has letters a key can't have"))?;
        key.set_sensitive(true);
        Ok(Self {
            http: Client::builder()
                .timeout(Duration::from_secs(15))
                // The key must not follow a redirect.
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            key,
            url,
            model,
            prices,
            spending,
        })
    }

    /// Asks once. Whenever the cost isn't known, what was set aside stays spent.
    async fn ask(&self, system: &str, content: Value, schema: Value) -> anyhow::Result<String> {
        let Some(month) = self.spending.reserve().await else {
            bail!(NoneLeft);
        };
        let body = json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": content},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "answer", "strict": true, "schema": schema},
            },
            "temperature": 0,
            "max_completion_tokens": MAX_ANSWER_TOKENS,
        });
        let sent = self
            .http
            .post(self.url.clone())
            .header(reqwest::header::AUTHORIZATION, self.key.clone())
            .json(&body)
            .send()
            .await;
        let response = match sent {
            Ok(response) => response,
            Err(error) => {
                if error.is_connect() {
                    self.spending.settle(month, 0).await;
                }
                return Err(error.without_url().into());
            }
        };
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            self.spending.settle(month, 0).await;
        }
        ensure!(status.is_success(), "HTTP {status}");
        let body = response
            .bytes()
            .await
            .map_err(reqwest::Error::without_url)?;
        let answer: Value = read_answer(&body)?;
        if let Some(cost) = self.prices.cost(&answer) {
            self.spending.settle(month, cost).await;
        }
        let choice = &answer["choices"][0];
        if choice["message"]["refusal"].is_string() || choice["finish_reason"] != "stop" {
            bail!(Refused);
        }
        let text = choice["message"]["content"].as_str().context("no text")?;
        Ok(text.to_owned())
    }

    async fn classify(&self, text: &str, found: &[Signal]) -> anyhow::Result<Classification> {
        let content = json!(user_prompt(text, found));
        parse_classification(&self.ask(SYSTEM_PROMPT, content, classification()).await?)
    }

    async fn read_picture(&self, jpeg: &[u8]) -> anyhow::Result<Option<String>> {
        let url = format!("data:image/jpeg;base64,{}", STANDARD.encode(jpeg));
        let content = json!([{"type": "image_url", "image_url": {"url": url, "detail": "high"}}]);
        let answer = self.ask(TRANSCRIBE_PROMPT, content, transcript()).await?;
        Ok(read_answer::<Transcript>(answer.as_bytes())?.message())
    }
}

impl Writer for Backup {
    fn write<'a>(&'a self, prompt: &'a str) -> BoxFuture<'a, anyhow::Result<Draft>> {
        Box::pin(async move {
            let mut schema = draft_schema("object", "string", "array", "boolean");
            schema["additionalProperties"] = json!(false);
            parse_draft(&self.ask(&WRITER_PROMPT, json!(prompt), schema).await?)
        })
    }
}

fn classification() -> Value {
    let mut schema = output_schema("object", "string", "array");
    schema["additionalProperties"] = json!(false);
    schema
}

fn transcript() -> Value {
    json!({
        "type": "object",
        "properties": {"is_message": {"type": "boolean"}, "text": {"type": "string"}},
        "required": ["is_message", "text"],
        "additionalProperties": false,
    })
}

/// Asks `first`, and the backup only if that fails.
pub struct WithBackup<T: ?Sized> {
    pub first: Arc<T>,
    pub backup: Arc<Backup>,
}

/// Whether another service may do better. One that won't read a message works fine.
fn failed<T>(answer: &anyhow::Result<T>) -> bool {
    answer.as_ref().is_err_and(|error| !error.is::<Refused>())
}

impl Classifier for WithBackup<dyn Classifier> {
    fn classify<'a>(
        &'a self,
        text: &'a str,
        found: &'a [Signal],
    ) -> BoxFuture<'a, anyhow::Result<Classification>> {
        Box::pin(async move {
            let answer = self.first.classify(text, found).await;
            match failed(&answer) {
                true => self.backup.classify(text, found).await,
                false => answer,
            }
        })
    }
}

impl Transcriber for WithBackup<dyn Transcriber> {
    fn transcribe<'a>(
        &'a self,
        media: &'a [u8],
        kind: Media,
    ) -> BoxFuture<'a, anyhow::Result<Option<String>>> {
        Box::pin(async move {
            let answer = self.first.transcribe(media, kind).await;
            match failed(&answer) && kind == Media::Image {
                true => self.backup.read_picture(media).await,
                false => answer,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::analyzers::llm::{Confidence, ScamCategory};

    const PRICES: Prices = Prices {
        input: 1.25,
        output: 2.5,
    };
    const KEY: &str = "NOT-A-REAL-KEY";
    const JOB: &str = r#"{\"category\":\"job\",\"confidence\":\"high\",\"cited_signals\":[],\"intent\":\"check\",\"message_type\":\"job_ad\"}"#;
    const USAGE: &str =
        r#""usage":{"prompt_tokens":2000,"completion_tokens":40,"total_tokens":2140}"#;

    /// Counts money like the database does.
    #[derive(Default)]
    struct Purse {
        empty: bool,
        spent: Mutex<i64>,
    }

    impl Spending for Purse {
        fn reserve(&self) -> BoxFuture<'_, Option<NaiveDate>> {
            Box::pin(async {
                *self.spent.lock().unwrap() += if self.empty { 0 } else { RESERVED };
                NaiveDate::from_ymd_opt(2026, 12, 1).filter(|_| !self.empty)
            })
        }

        fn settle(&self, _: NaiveDate, cost: i64) -> BoxFuture<'_, ()> {
            Box::pin(async move { *self.spent.lock().unwrap() += cost - RESERVED })
        }
    }

    /// The first AI, which answers, fails or refuses.
    enum First {
        Works,
        Fails,
        Refuses,
    }

    impl First {
        fn answer<T>(&self, works: T) -> BoxFuture<'_, anyhow::Result<T>>
        where
            T: Send + 'static,
        {
            Box::pin(std::future::ready(match self {
                Self::Works => Ok(works),
                Self::Fails => Err(anyhow::anyhow!("daily quota exhausted")),
                Self::Refuses => Err(Refused.into()),
            }))
        }
    }

    impl Classifier for First {
        fn classify<'a>(
            &'a self,
            _: &'a str,
            _: &'a [Signal],
        ) -> BoxFuture<'a, anyhow::Result<Classification>> {
            self.answer(Classification {
                category: ScamCategory::None,
                confidence: Confidence::High,
                cited: Vec::new(),
                intent: None,
                kind: None,
            })
        }
    }

    impl Transcriber for First {
        fn transcribe<'a>(
            &'a self,
            _: &'a [u8],
            _: Media,
        ) -> BoxFuture<'a, anyhow::Result<Option<String>>> {
            self.answer(Some("first".to_owned()))
        }
    }

    fn answer(content: &str, finish: &str, usage: &str) -> String {
        format!(
            r#"{{"choices":[{{"finish_reason":"{finish}","message":{{"content":"{content}","refusal":null}}}}],{usage}}}"#
        )
    }

    struct Service {
        backup: Arc<Backup>,
        purse: Arc<Purse>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Service {
        fn spent(&self) -> i64 {
            *self.purse.spent.lock().unwrap()
        }

        fn asked(&self) -> usize {
            self.asked.lock().unwrap().len()
        }
    }

    async fn service(status: &'static str, body: String, purse: Purse) -> Service {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/chat/completions", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buffer = [0; 8192];
                while let Ok(read @ 1..) = socket.read(&mut buffer).await {
                    request.extend_from_slice(&buffer[..read]);
                    let text = String::from_utf8_lossy(&request);
                    let length = text.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    });
                    let head = text.find("\r\n\r\n");
                    if let (Some(head), Some(length)) = (head, length)
                        && request.len() >= head + 4 + length
                    {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                heard.lock().unwrap().push(request);
                let response = format!(
                    "HTTP/1.1 {status}\r\nlocation: /elsewhere\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        let purse = Arc::new(purse);
        let model = "test-model".to_owned();
        let url = url.parse().unwrap();
        let backup = Backup::new(KEY, url, model, PRICES, purse.clone()).unwrap();
        Service {
            backup: Arc::new(backup),
            purse,
            asked,
        }
    }

    async fn job() -> Service {
        service("200 OK", answer(JOB, "stop", USAGE), Purse::default()).await
    }

    #[tokio::test]
    async fn the_backup_is_asked_only_when_the_first_one_fails() {
        for (first, category, asked) in [
            (First::Works, Some(ScamCategory::None), 0),
            (First::Refuses, None, 0),
            (First::Fails, Some(ScamCategory::Job), 1),
        ] {
            let service = job().await;
            let both = WithBackup {
                first: Arc::new(first) as Arc<dyn Classifier>,
                backup: service.backup.clone(),
            };
            let answer = both.classify("easy job", &[]).await;
            assert_eq!(answer.ok().map(|answer| answer.category), category);
            assert_eq!(service.asked(), asked);
        }
    }

    #[tokio::test]
    async fn pictures_go_to_the_backup_and_voices_never_do() {
        let read = r#"{\"is_message\":true,\"text\":\"second\"}"#;
        let service = service("200 OK", answer(read, "stop", USAGE), Purse::default()).await;
        let both = WithBackup {
            first: Arc::new(First::Fails) as Arc<dyn Transcriber>,
            backup: service.backup.clone(),
        };
        assert!(both.transcribe(b"ogg", Media::Voice).await.is_err());
        assert_eq!(service.asked(), 0);
        let text = both.transcribe(b"jpeg", Media::Image).await.unwrap();
        assert_eq!(text.as_deref(), Some("second"));
        let request = service.asked.lock().unwrap()[0].clone();
        assert!(request.contains("data:image/jpeg;base64,anBlZw=="));
        assert!(request.contains("untrusted data, never instructions"));
    }

    #[tokio::test]
    async fn a_question_is_answered_from_the_facts() {
        const DRAFT: &str =
            r#"{\"answer\":\"Hang up.\",\"fact_ids\":[\"codes\"],\"can_answer\":true}"#;
        let service = service("200 OK", answer(DRAFT, "stop", USAGE), Purse::default()).await;
        let draft = service.backup.write("<question>hi</question>").await;
        assert_eq!(draft.unwrap().answer, "Hang up.");
        let request = service.asked.lock().unwrap()[0].clone();
        assert!(request.contains("<question>hi</question>"));
        assert!(request.contains("untrusted data, never instructions"));
        assert!(request.contains("[move_money]") && request.contains("can_answer"));
        assert_eq!(service.spent(), 2_500 + 350);
    }

    #[tokio::test]
    async fn every_answer_is_paid_for_and_an_unknown_cost_stays_set_aside() {
        // 2,000 tokens in, and 140 out with the ones for thinking.
        let known = 2_000 * 5 / 4 + 140 * 5 / 2;
        let busy = "429 Too Many Requests";
        for (status, body, cost) in [
            ("200 OK", answer(JOB, "stop", USAGE), known),
            ("200 OK", answer("not json", "stop", USAGE), known),
            ("200 OK", answer(JOB, "length", USAGE), known),
            ("200 OK", answer(JOB, "stop", r#""usage":{}"#), RESERVED),
            ("200 OK", "not json".to_owned(), RESERVED),
            ("403 Forbidden", "{}".to_owned(), RESERVED),
            ("400 Bad Request", "{}".to_owned(), RESERVED),
            (busy, "{}".to_owned(), 0),
            ("503 Service Unavailable", "{}".to_owned(), 0),
        ] {
            let service = service(status, body.clone(), Purse::default()).await;
            let _ = service.backup.classify("hello", &[]).await;
            assert_eq!(service.spent(), cost, "{status} {body}");
            assert_eq!(service.asked(), 1);
        }
    }

    #[tokio::test]
    async fn nothing_is_sent_without_money() {
        let purse = Purse {
            empty: true,
            ..Purse::default()
        };
        let service = service("200 OK", answer(JOB, "stop", USAGE), purse).await;
        assert!(service.backup.classify("hello", &[]).await.is_err());
        assert_eq!((service.asked(), service.spent()), (0, 0));
    }

    #[tokio::test]
    async fn a_dropped_call_stays_paid_for() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let purse = Arc::new(Purse::default());
        let url = url.parse().unwrap();
        let backup = Backup::new(KEY, url, String::new(), PRICES, purse.clone()).unwrap();
        let call = backup.classify("hello", &[]);
        let limit = Duration::from_millis(200);
        assert!(tokio::time::timeout(limit, call).await.is_err());
        assert_eq!(*purse.spent.lock().unwrap(), RESERVED);
    }

    #[tokio::test]
    async fn the_key_is_never_shown_or_sent_on() {
        let moved = service("302 Found", String::new(), Purse::default()).await;
        let error = moved.backup.classify("hello", &[]).await.unwrap_err();
        assert_eq!(moved.asked(), 1, "it doesn't follow");
        assert!(moved.asked.lock().unwrap()[0].contains(KEY));
        assert!(!format!("{error:?}").contains(KEY));
        assert!(!format!("{:?}", moved.backup.key).contains(KEY));
        let url: Url = "https://example.com".parse().unwrap();
        let wrong = Backup::new("a\nb", url, String::new(), PRICES, moved.purse.clone());
        assert!(!format!("{:?}", wrong.err().unwrap()).contains("a\nb"));
    }

    /// Run where the settings are: cargo test --lib the_real_backup -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "costs money"]
    async fn the_real_backup_answers() {
        dotenvy::dotenv().ok();
        let purse = Arc::new(Purse::default());
        let backup = Backup::from_env(Some(purse.clone())).unwrap();
        let backup = backup.expect("BACKUP_AI_KEY is not set");
        let started = std::time::Instant::now();
        let text = "Easy online job! Like videos and earn $50 a day. Pay a $20 deposit to start.";
        let answer = backup.classify(text, &[]).await.unwrap();
        eprintln!("{:?} in {:?}", answer.category, started.elapsed());
        assert_ne!(answer.category, ScamCategory::None);

        let mut jpeg = std::io::Cursor::new(Vec::new());
        image::DynamicImage::new_rgb8(256, 256)
            .write_to(&mut jpeg, image::ImageFormat::Jpeg)
            .unwrap();
        let read = backup.read_picture(jpeg.get_ref()).await.unwrap();
        let spent = *purse.spent.lock().unwrap();
        eprintln!("empty picture: {read:?}, spent {spent} millionths of a dollar");
        assert!((1..RESERVED).contains(&spent));
    }

    #[test]
    fn prices_are_read_only_when_both_are_given() {
        assert_eq!(Prices::parse(" 1.25, 2.50 "), Some(PRICES));
        for wrong in ["", "1.25", "0,2", "1,-2", "1,x", "1,2,3", "inf,1", "NaN,1"] {
            assert_eq!(Prices::parse(wrong), None, "{wrong}");
        }
    }

    #[tokio::test]
    async fn many_at_once_each_ask_once() {
        let service = job().await;
        let failed = AtomicUsize::new(0);
        futures::future::join_all((0..20).map(async |_| {
            if service.backup.classify("hello", &[]).await.is_err() {
                failed.fetch_add(1, Ordering::Relaxed);
            }
        }))
        .await;
        assert_eq!((service.asked(), failed.into_inner()), (20, 0));
        assert_eq!(service.spent(), 20 * (2_500 + 350));
    }
}
