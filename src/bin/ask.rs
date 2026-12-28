//! Asks the AI that answers typed questions the ones in `evals/data/questions.jsonl`, and writes a
//! page with the answers for a person to judge. `cargo run --bin ask -- answers.html`

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use anyhow::Context;
use checksen::analyzers::llm::backup::{Backup, RESERVED, Spending};
use checksen::analyzers::llm::gemini::GeminiClassifier;
use checksen::analyzers::llm::writer::{Writer, question_prompt};
use checksen::analyzers::{contacts, text};
use checksen::verdict::{self, Lang, escape, talk};
use chrono::NaiveDate;
use futures::future::BoxFuture;
use serde::Deserialize;

/// The most one run may cost, in millionths of a dollar.
const LIMIT: i64 = 500_000;
/// Gemini's free tier allows about 15 questions a minute for each of its two models.
const PAUSE: Duration = Duration::from_millis(2_300);

#[derive(Deserialize)]
struct Asked {
    id: u32,
    lang: String,
    text: String,
    /// A message that was checked just before.
    #[serde(default)]
    after: Option<String>,
}

#[derive(Default)]
struct Purse(AtomicI64);

impl Spending for Purse {
    fn reserve(&self) -> BoxFuture<'_, Option<NaiveDate>> {
        let spent = self.0.fetch_add(RESERVED, Ordering::Relaxed);
        let allowed = spent + RESERVED <= LIMIT;
        if !allowed {
            self.0.fetch_sub(RESERVED, Ordering::Relaxed);
        }
        Box::pin(async move { allowed.then_some(NaiveDate::MIN) })
    }

    fn settle(&self, _: NaiveDate, cost: i64) -> BoxFuture<'_, ()> {
        self.0.fetch_add(cost - RESERVED, Ordering::Relaxed);
        Box::pin(async {})
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let page = std::env::args()
        .nth(1)
        .context("say where to write the page")?;
    let questions = Path::new(env!("CARGO_MANIFEST_DIR")).join("evals/data/questions.jsonl");
    let questions = fs::read_to_string(questions)?;
    let questions = questions.lines().map(serde_json::from_str);
    let questions: Vec<Asked> = questions.collect::<Result<_, _>>()?;

    let purse = Arc::new(Purse::default());
    let paid = Backup::from_env(Some(purse.clone()))?;
    let (name, writer): (_, Arc<dyn Writer>) = match paid {
        Some(paid) => ("the paid AI", Arc::new(paid)),
        None => {
            let gemini = GeminiClassifier::from_env(Duration::from_secs(15), 3)?;
            let gemini = gemini.context("set BACKUP_AI_KEY or GEMINI_API_KEY")?;
            ("Gemini", Arc::new(gemini))
        }
    };
    println!("Asking {name} {} questions...", questions.len());
    let rows = questions.iter().zip(0..).map(async |(asked, at)| {
        tokio::time::sleep(PAUSE * at).await;
        row(asked, writer.as_ref()).await
    });
    let rows = futures::future::join_all(rows).await;
    let spent = purse.0.load(Ordering::Relaxed) as f64 / 1e6;
    let style = "body{font:17px/1.6 system-ui,'Noto Sans Khmer',sans-serif;max-width:720px;margin:32px auto;padding:0 16px;background:#fff;color:#1d1d1f}article{border-top:1px solid #ddd;padding:16px 0}p{white-space:pre-wrap;margin:6px 0}.a{background:#eef6ff;border-radius:12px;padding:12px}.no{background:#fff1e6}small{color:#666}";
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>CheckSen answers</title><style>{style}</style><h1>CheckSen answers</h1><p>Written by {name}. Cost: ${spent:.3}. Orange answers are not sent: people get the fixed answer instead.</p>{}",
        rows.concat()
    );
    fs::write(&page, html)?;
    println!("Done: {page} (cost ${spent:.3})");
    Ok(())
}

async fn row(asked: &Asked, writer: &dyn Writer) -> String {
    let lang = Lang::from_code(&asked.lang).unwrap_or(Lang::Km);
    let result = asked.after.as_deref();
    let result = result.and_then(|after| verdict::context(&[text::check(after)], None, true));
    let told = result.as_ref().map(|result| result.told());
    let started = std::time::Instant::now();
    let draft = writer
        .write(&question_prompt(&asked.text, lang, told, &[]))
        .await;
    let seconds = started.elapsed().as_secs_f32();
    let (class, answer) = match draft {
        Err(error) => ("a no", format!("Failed: {}", escape(&error.to_string()))),
        Ok(draft) => match draft.checked(lang) {
            Ok(answer) => {
                let about = contacts::mentioned(&asked.text);
                ("a", talk::reply(&answer, &draft.fact_ids, about, lang))
            }
            Err(why) => (
                "a no",
                format!("Not sent ({why:?}): {}", escape(&draft.answer)),
            ),
        },
    };
    let after = asked.after.as_deref().map_or_else(String::new, |after| {
        format!("<small>After checking: {}</small>", escape(after))
    });
    format!(
        "<article>{after}<p><b>{}. {}</b></p><p class='{class}'>{answer}</p><small>{seconds:.1} s</small></article>",
        asked.id,
        escape(&asked.text)
    )
}
