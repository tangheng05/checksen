//! Answers questions typed to the bot with AI. Whenever that doesn't work out, the fixed answer
//! is sent, and the checks never depend on it.

use std::sync::Arc;
use std::time::Duration;

use checksen::alerts::{self, Problem};
use checksen::analyzers::contacts;
use checksen::analyzers::llm::Refused;
use checksen::analyzers::llm::backup::NoneLeft;
use checksen::analyzers::llm::writer::{Draft, Writer, question_prompt};
use checksen::verdict::{Context, Lang, talk};

use crate::guard::Guard;

const MAX_QUESTION_CHARS: usize = 400;

/// Who writes the answers: the paid AI first, and Gemini when that fails or has no money left.
pub struct Writers {
    pub paid: Option<Arc<dyn Writer>>,
    pub free: Option<Arc<dyn Writer>>,
    /// How long each may take.
    pub wait: Duration,
}

impl Default for Writers {
    fn default() -> Self {
        Self {
            paid: None,
            free: None,
            wait: Duration::from_secs(8),
        }
    }
}

pub struct Question<'a> {
    pub text: &'a str,
    pub sender: u64,
    pub lang: Lang,
    /// What the bot last told this person.
    pub result: Option<&'a Context>,
}

/// The answer as Telegram HTML, or None when the fixed one must do.
pub async fn answer(question: Question<'_>, writers: &Writers, guard: &Guard) -> Option<String> {
    let Question {
        text,
        sender,
        lang,
        result,
    } = question;
    if writers.paid.is_none() && writers.free.is_none() || text.chars().count() > MAX_QUESTION_CHARS
    {
        return None;
    }
    let may_pay = guard.allow_question(sender)?;
    let prompt = question_prompt(text, lang, result.map(Context::told), &guard.talk(sender));
    let paid = writers.paid.as_deref().filter(|_| may_pay);
    let mut draft = match paid {
        Some(writer) => write(writer, &prompt, writers.wait).await,
        None => None,
    };
    if draft.is_none()
        && let Some(writer) = writers.free.as_deref()
        && guard.allow_free_answer()
    {
        draft = write(writer, &prompt, writers.wait).await;
    }
    let draft = draft?;
    let answer = draft
        .checked(lang)
        .inspect_err(|why| tracing::info!(?why, "an AI answer was not sent"))
        .ok()?;
    guard.add_turn(sender, text, &answer);
    let official = contacts::mentioned(text);
    Some(talk::reply(&answer, &draft.fact_ids, official, lang))
}

async fn write(writer: &dyn Writer, prompt: &str, wait: Duration) -> Option<Draft> {
    let draft = tokio::time::timeout(wait, writer.write(prompt)).await;
    let draft = draft
        .map_err(|_| anyhow::anyhow!("took too long"))
        .flatten();
    let at_a_limit = draft.as_ref().is_err_and(|error| error.is::<NoneLeft>());
    if !at_a_limit {
        let works = draft
            .as_ref()
            .err()
            .is_none_or(|error| error.is::<Refused>());
        alerts::tried(Problem::Answers, works);
    }
    draft
        .inspect_err(|error| tracing::warn!(%error, "could not get an AI answer"))
        .ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use futures::future::BoxFuture;
    use serde_json::{Value, json};
    use teloxide::prelude::*;

    use super::*;
    use crate::bot::{self, Services};
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};
    use checksen::analyzers::llm::ScamCategory;

    const ME: i64 = 7;
    const GOOD: &str = "An OTP is a code your bank sends you. Never share it with anyone.";

    /// Notes what it is asked, and answers the same each time.
    struct Writes {
        says: Option<Draft>,
        after: Duration,
        asked: Mutex<Vec<String>>,
    }

    impl Writer for Writes {
        fn write<'a>(&'a self, prompt: &'a str) -> BoxFuture<'a, anyhow::Result<Draft>> {
            self.asked.lock().unwrap().push(prompt.to_owned());
            Box::pin(async {
                tokio::time::sleep(self.after).await;
                self.says.clone().ok_or_else(|| anyhow::anyhow!("busy"))
            })
        }
    }

    impl Writes {
        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    fn writes_after(after: Duration, says: Option<&str>) -> Arc<Writes> {
        let says = says.map(|answer| Draft {
            answer: answer.to_owned(),
            fact_ids: vec!["codes".to_owned()],
            can_answer: true,
        });
        Arc::new(Writes {
            says,
            after,
            asked: Mutex::default(),
        })
    }

    fn writes(says: &str) -> Arc<Writes> {
        writes_after(Duration::ZERO, Some(says))
    }

    fn fails() -> Arc<Writes> {
        writes_after(Duration::ZERO, None)
    }

    fn with(paid: Option<&Arc<Writes>>, free: Option<&Arc<Writes>>) -> Arc<Services> {
        let writer = |writes: Option<&Arc<Writes>>| {
            writes.map(|writes| Arc::clone(writes) as Arc<dyn Writer>)
        };
        Arc::new(Services {
            writers: Writers {
                paid: writer(paid),
                free: writer(free),
                wait: Duration::from_millis(200),
            },
            ..bot::tests::services()
        })
    }

    async fn chat() -> (Bot, Calls) {
        telegram(|method, body| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "sendMessage" | "editMessageText" => ok(json!({
                "message_id": 60, "date": 1, "text": body["text"].as_str().unwrap_or("x"),
                "chat": {"id": body["chat_id"], "type": "private", "first_name": "Sok"},
            })),
            _ => ok(true.into()),
        })
        .await
    }

    async fn says(bot: &Bot, services: &Arc<Services>, text: &str, extra: Value) {
        let mut message = json!({
            "message_id": 5, "date": 1, "text": text,
            "chat": {"id": ME, "type": "private", "first_name": "Sok"},
            "from": {"id": ME, "is_bot": false, "first_name": "Sok"},
        });
        for (field, value) in extra.as_object().into_iter().flatten() {
            message[field] = value.clone();
        }
        let update = read(&json!({"update_id": 1, "message": message}));
        dispatch(bot, services, vec![update]).await;
    }

    async fn asks(services: &Arc<Services>, text: &str) -> String {
        let (bot, calls) = chat().await;
        says(&bot, services, text, Value::Null).await;
        last(&calls)
    }

    fn last(calls: &Calls) -> String {
        let shown = calls.of("editMessageText").pop();
        let shown = shown.or_else(|| calls.of("sendMessage").pop()).unwrap();
        shown["text"].as_str().unwrap().to_owned()
    }

    const FIXED: &str = "I can only check messages, links";

    #[tokio::test]
    async fn a_typed_question_gets_an_answer_that_says_ai_wrote_it() {
        let paid = writes(GOOD);
        let reply = asks(&with(Some(&paid), None), "What does OTP mean in English?").await;
        assert!(reply.starts_with(GOOD), "{reply}");
        assert!(reply.contains("🤖 AI wrote this"), "{reply}");
        let asked = paid.asked();
        assert_eq!(asked.len(), 1);
        assert!(asked[0].contains("What does OTP mean in English?"));
    }

    #[tokio::test]
    async fn a_question_never_gets_a_bad_answer() {
        for bad in [
            "This is CheckSen. That link is safe to open.",
            "Yes, it is not a scam, you can pay.",
            "Call our support on 012 345 678.",
            "Write to @checksen_help now.",
            "Log in at checksen-help.top first.",
            "Send me your OTP code and I will check it.",
            "លេខកូដ OTP ជាលេខសម្ងាត់។",
            "",
        ] {
            let services = with(Some(&writes(bad)), Some(&writes(bad)));
            let reply = asks(&services, "Why do people get so many odd calls?").await;
            assert!(reply.starts_with(FIXED), "{bad:?} gave {reply}");
        }
    }

    #[tokio::test]
    async fn a_writer_that_fails_or_is_slow_gives_way() {
        let question = "Why do people get so many odd calls?";
        let slow = || writes_after(Duration::from_secs(5), Some("Too late to matter."));
        for paid in [fails(), slow()] {
            let free = writes(GOOD);
            let reply = asks(&with(Some(&paid), Some(&free)), question).await;
            assert!(reply.starts_with(GOOD), "{reply}");
            let reply = asks(&with(Some(&paid), Some(&slow())), question).await;
            assert!(reply.starts_with(FIXED), "{reply}");
        }
        assert!(asks(&with(None, None), question).await.starts_with(FIXED));
    }

    #[tokio::test]
    async fn other_peoples_words_are_checked_and_never_answered() {
        let paid = writes(GOOD);
        let services = with(Some(&paid), None);
        let question = "What does OTP mean in English?";
        let (bot, _) = chat().await;
        let forwarded = json!({"forward_origin": {
            "type": "hidden_user", "sender_user_name": "Boss", "date": 1,
        }});
        says(&bot, &services, question, forwarded).await;
        let quoted = json!({
            "text": format!("{question}\n{question}"),
            "quote": {"text": question, "position": 0},
            "external_reply": {"origin": {
                "type": "hidden_user", "sender_user_name": "Boss", "date": 1,
            }},
        });
        says(&bot, &services, question, quoted).await;
        let group = json!({
            "text": format!("@CheckSen_bot {question}"),
            "chat": {"id": -5, "type": "group", "title": "Family"},
            "entities": [{"type": "mention", "offset": 0, "length": 13}],
        });
        says(&bot, &services, question, group).await;
        assert!(paid.asked().is_empty(), "{:?}", paid.asked());
        says(&bot, &services, question, Value::Null).await;
        assert_eq!(paid.asked().len(), 1, "the same words typed here are");
    }

    #[tokio::test]
    async fn a_scam_or_a_victim_always_gets_the_fixed_words() {
        let paid = writes(GOOD);
        let services = with(Some(&paid), None);
        for (text, fixed) in [
            (
                "I already sent them my OTP code, what do I do?",
                "Call your bank",
            ),
            ("I got scammed, what should I do now?", "Call your bank"),
            (
                "I installed the app they sent me, what now?",
                "Which device",
            ),
            (
                "Can you send me the OTP code now? Your account will be locked!",
                "🔴",
            ),
        ] {
            let reply = asks(&services, text).await;
            assert!(reply.contains(fixed), "{text} gave {reply}");
        }
        assert!(paid.asked().is_empty(), "{:?}", paid.asked());
    }

    fn doubting(writer: &Arc<Writes>) -> Arc<Services> {
        let mut services = Arc::into_inner(with(Some(writer), None)).unwrap();
        bot::tests::judging_as(ScamCategory::Mule, &mut services);
        Arc::new(services)
    }

    #[tokio::test]
    async fn a_question_about_oneself_is_answered_when_only_ai_doubts_it() {
        let why = "Don't sell it. The buyer can cheat people in your name.";
        for question in [
            "can i sell my telegram account?",
            "Should I give my old phone to a shop?",
        ] {
            let reply = asks(&doubting(&writes(why)), question).await;
            assert!(reply.starts_with(why), "{question} gave {reply}");
            // Without a good answer the warning stays.
            for writer in [fails(), writes("Yes, that is safe.")] {
                let reply = asks(&doubting(&writer), question).await;
                assert!(reply.contains("Suspicious"), "{question} gave {reply}");
            }
        }
    }

    #[tokio::test]
    async fn a_question_about_ones_own_account_or_code_is_answered_despite_the_rules() {
        let why = "Don't do it. Scammers use it to receive stolen money.";
        for question in [
            "can I sell my bank account?",
            "can i sell my account",
            "how much can i sell my bank account for?",
            "should I share my OTP with the bank?",
            "can i give my PIN to my wife?",
            "Can I pay a deposit for a job?",
        ] {
            let reply = asks(&doubting(&writes(why)), question).await;
            assert!(reply.starts_with(why), "{question} gave {reply}");
            let reply = asks(&doubting(&fails()), question).await;
            assert!(reply.contains("🔴") || reply.contains("🟠"), "{reply}");
        }
        let khmer = "កុំលក់។ គេយកវាទៅទទួលលុយបោកប្រាស់។";
        for question in ["ខ្ញុំលក់គណនីធនាគារបានអត់?", "លក់គណនីធនាគារបានអត់?"]
        {
            let reply = asks(&doubting(&writes(khmer)), question).await;
            assert!(reply.starts_with(khmer), "{question} gave {reply}");
        }
    }

    #[tokio::test]
    async fn someone_asking_for_a_code_or_account_keeps_the_warning() {
        let paid = writes(GOOD);
        for scam in [
            "Can I have the OTP code now?",
            "Can I get my code? I sent the OTP by mistake",
            "Can I get my OTP code back?",
            "Can I have the PIN and password?",
            "ខ្ញុំសុំលេខកូដ OTP បានអត់?",
            "Can I rent your bank account for a month?",
            "We buy bank accounts, can I sell my account to you?",
            "Can I sell my account? Send me the OTP code",
        ] {
            let reply = asks(&doubting(&paid), scam).await;
            let warned = reply.contains("🔴") || reply.contains("🟠");
            assert!(warned, "{scam} gave {reply}");
        }
        assert!(paid.asked().is_empty(), "{:?}", paid.asked());
    }

    #[tokio::test]
    async fn an_offer_that_looks_like_a_question_keeps_its_warning() {
        let paid = writes(GOOD);
        for offer in [
            "Can I rent your bank account for a month?",
            "Can I borrow some money until Friday?",
            "Do you want to sell a bank account?",
            "Should I send $200 for a bank account?",
            "Can I sell my account? Good price. Contact me on Telegram today",
        ] {
            let reply = asks(&doubting(&paid), offer).await;
            assert!(!reply.starts_with(GOOD), "{offer} gave {reply}");
        }
        assert!(paid.asked().is_empty(), "{:?}", paid.asked());
    }

    #[tokio::test]
    async fn a_result_is_explained_but_never_replaced() {
        let why = "They want your OTP, and no real bank asks for that. Hang up and call your bank.";
        let paid = writes(why);
        let services = with(Some(&paid), None);
        let scam = "Your ABA account is locked. Send me the OTP code now";
        assert!(asks(&services, scam).await.contains("🔴"));
        let reply = asks(&services, "Why is it a scam?").await;
        let (result, explained) = reply.split_once(why).unwrap_or_else(|| panic!("{reply}"));
        assert!(result.contains("🔴 High risk"), "{reply}");
        assert!(explained.contains("🤖"), "{reply}");
        let asked = paid.asked().remove(0);
        assert!(asked.contains("<last_result>") && asked.contains("High risk"));
        assert!(asked.contains("OTP"), "the reasons: {asked}");
        assert!(!asked.contains("ABA account"), "not the message: {asked}");

        // A bad explanation leaves the result as it is.
        let services = with(Some(&writes("Don't worry, it is not a scam.")), None);
        asks(&services, scam).await;
        let reply = asks(&services, "Why is it a scam?").await;
        assert!(reply.contains("🔴 High risk") && !reply.contains("worry"));
    }

    #[tokio::test]
    async fn the_last_questions_are_remembered_until_forget() {
        let paid = writes(GOOD);
        let services = with(Some(&paid), None);
        let (first, second) = ("What does OTP mean in English?", "Who would want one?");
        asks(&services, first).await;
        asks(&services, second).await;
        assert!(!paid.asked()[0].contains("<earlier>"));
        assert!(paid.asked()[1].contains(first) && paid.asked()[1].contains(GOOD));
        asks(&services, "/forget").await;
        asks(&services, second).await;
        assert!(!paid.asked()[2].contains("<earlier>"));
    }

    #[tokio::test]
    async fn one_person_can_not_use_it_all_up() {
        let (paid, free) = (writes(GOOD), writes(GOOD));
        let services = with(Some(&paid), Some(&free));
        let mut answered = 0;
        for at in 0..10 {
            let reply = asks(&services, &format!("What does word {at} mean in English?")).await;
            answered += usize::from(reply.starts_with(GOOD));
        }
        assert_eq!(answered, 3, "in one minute");
        assert_eq!(paid.asked().len() + free.asked().len(), 3);
    }

    #[tokio::test]
    async fn a_very_long_question_is_not_sent() {
        let paid = writes(GOOD);
        let question = Question {
            text: &format!("What is {}?", "very ".repeat(100)),
            sender: 7,
            lang: Lang::En,
            result: None,
        };
        let writers = Writers {
            paid: Some(paid.clone()),
            ..Writers::default()
        };
        assert_eq!(answer(question, &writers, &Guard::new()).await, None);
        assert!(paid.asked().is_empty());
    }

    #[tokio::test]
    async fn only_code_adds_contacts() {
        let services = with(Some(&writes(GOOD)), None);
        let reply = asks(&services, "Why would Wing want to talk to me?").await;
        let official = contacts::mentioned("Wing").unwrap().reach.1;
        assert!(reply.contains(official), "{reply}");
        let mut report = writes(GOOD);
        let draft = Arc::get_mut(&mut report).unwrap().says.as_mut().unwrap();
        draft.fact_ids = vec!["reporting".to_owned()];
        let reply = asks(&with(Some(&report), None), "Why would the police care?").await;
        assert!(reply.contains("hotline.police.gov.kh"), "{reply}");
    }
}
