//! What a log may say about a failed call to Telegram. Its raw answer can hold a whole message, and
//! its own words can quote one.

use checksen::alerts::{self, Problem};
use teloxide::{ApiError, RequestError};

pub fn telegram(error: &RequestError) -> String {
    match error {
        RequestError::InvalidJson { .. } => "unreadable answer".to_owned(),
        RequestError::Api(ApiError::CantParseEntities(_)) => "can't parse entities".to_owned(),
        // Telegram puts what it quotes in quotation marks.
        RequestError::Api(ApiError::Unknown(words)) => {
            format!("Telegram said: {}", before_quote(words).trim())
        }
        RequestError::Network(_) => format!("{:#}", anyhow::Error::from(error.clone())),
        _ => error.to_string(),
    }
}

fn before_quote(words: &str) -> &str {
    let quote = words.char_indices().find(|&(at, c)| {
        let word = || words[at + 1..].split(|c: char| !c.is_alphanumeric()).next();
        let apostrophe = || {
            words[..at].ends_with(char::is_alphabetic)
                && matches!(word(), Some("t" | "s" | "re" | "ve" | "ll" | "d" | "m"))
        };
        c == '"' || c == '\'' && !apostrophe()
    });
    quote.map_or(words, |(at, _)| &words[..at])
}

/// `telegram` for an error that may also come from somewhere else, like a failed file check.
pub fn any(error: &anyhow::Error) -> String {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref())
        .map_or_else(|| error.to_string(), telegram)
}

/// Notes whether something could be sent, unless only the chat is why not.
pub fn noted<T>(sent: Result<T, RequestError>) -> Result<T, RequestError> {
    if !sent.as_ref().is_err_and(is_the_chats) {
        alerts::tried(Problem::Replies, sent.is_ok());
    }
    sent
}

/// Whether nothing can reach this person any more.
pub fn has_left(error: &RequestError) -> bool {
    use ApiError::{BotBlocked, UserDeactivated};
    matches!(error, RequestError::Api(BotBlocked | UserDeactivated))
}

/// Whether only the chat is why a reply can't be sent, like a person who blocked the bot.
pub fn is_the_chats(error: &RequestError) -> bool {
    use ApiError::{
        CantParseEntities, InvalidToken, MessageIsTooLong, MessageTextIsEmpty, Unknown,
    };
    match error {
        RequestError::Api(Unknown(words)) => {
            words.starts_with("Bad Request") || words.starts_with("Forbidden")
        }
        RequestError::Api(error) => !matches!(
            error,
            CantParseEntities(_) | InvalidToken | MessageIsTooLong | MessageTextIsEmpty
        ),
        error => matches!(error, RequestError::MigrateToChatId(_)),
    }
}

/// For the errors handlers return, which teloxide's own handler logs whole.
pub async fn log_unanswered(error: RequestError) {
    tracing::error!(error = telegram(&error), "could not handle an update");
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::Context;
    use serde_json::json;
    use teloxide::types::Seconds;

    use super::*;
    use crate::bot;
    use crate::guest::tests::{Log, dispatch, ok, read, telegram as stand_in};

    const SCAM: &str = "Send me the OTP code now";

    fn unreadable() -> RequestError {
        let source = Arc::new(serde_json::from_str::<u8>(&json!(SCAM).to_string()).unwrap_err());
        assert!(source.to_string().contains("OTP"), "serde quotes it too");
        RequestError::InvalidJson {
            source,
            raw: format!(r#"{{"ok":true,"result":{{"text":"{SCAM}"}}}}"#).into(),
        }
    }

    #[test]
    fn errors_keep_their_kind_but_not_the_message() {
        let quoted = |start: &str| format!("{start} \"{SCAM}\" at byte offset 4");
        for (error, says) in [
            (unreadable(), "unreadable answer"),
            (
                ApiError::CantParseEntities(quoted("Bad Request: can't parse entities: tag"))
                    .into(),
                "can't parse",
            ),
            (
                ApiError::Unknown(quoted("Bad Request: wrong button")).into(),
                "Bad Request: wrong button",
            ),
            (
                ApiError::Unknown("Bad Request: TOPIC_CLOSED".to_owned()).into(),
                "TOPIC_CLOSED",
            ),
            (ApiError::BotBlocked.into(), "bot was blocked by the user"),
            (
                RequestError::RetryAfter(Seconds::from_seconds(7)),
                "Retry after 7",
            ),
        ] {
            let wrapped = Err::<(), _>(error.clone()).context("could not download");
            for shown in [telegram(&error), any(&wrapped.unwrap_err())] {
                assert!(shown.contains(says), "{shown}");
                assert!(!shown.contains("OTP"), "{shown}");
            }
        }
        assert_eq!(any(&anyhow::anyhow!("photo too large")), "photo too large");
    }

    #[test]
    fn people_who_block_the_bot_are_no_reason_for_an_alert() {
        let unknown = |words: &str| RequestError::Api(ApiError::Unknown(words.to_owned()));
        for theirs in [
            ApiError::BotBlocked.into(),
            ApiError::ChatNotFound.into(),
            unknown("Bad Request: not enough rights to send text messages to the chat"),
            unknown("Forbidden: bot is not a member of the channel chat"),
        ] {
            assert!(is_the_chats(&theirs), "{theirs}");
        }
        for ours in [
            unreadable(),
            RequestError::RetryAfter(Seconds::from_seconds(7)),
            ApiError::CantParseEntities("Bad Request: can't parse entities".to_owned()).into(),
            ApiError::InvalidToken.into(),
            unknown("Internal Server Error"),
        ] {
            assert!(!is_the_chats(&ours));
        }
    }

    #[test]
    fn an_apostrophe_is_not_a_quotation_mark() {
        for (words, says) in [
            (
                "Bad Request: message can't be sent",
                "Bad Request: message can't be sent",
            ),
            (
                "the bot isn't allowed; it'll 'OTP'",
                "the bot isn't allowed; it'll",
            ),
            ("can't parse \"OTP\"", "can't parse"),
            ("can't use tag'OTP now'", "can't use tag"),
            ("tag'OT'P", "tag"),
            ("don't", "don't"),
        ] {
            let error = ApiError::Unknown(words.to_owned()).into();
            assert_eq!(telegram(&error), format!("Telegram said: {says}"));
        }
    }

    #[tokio::test]
    async fn an_unreadable_answer_from_telegram_is_logged_without_the_message_in_it() {
        let (bot, calls) = stand_in(|method, _| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            _ => ok(json!({"text": SCAM})),
        })
        .await;
        let update = read(&json!({"update_id": 1, "message": {
            "message_id": 1, "date": 0, "text": SCAM,
            "chat": {"id": 7, "type": "private", "first_name": "Sok"},
            "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
        }}));
        let log = Log::default();
        let logging = log.start();
        dispatch(&bot, &Arc::new(bot::tests::services()), vec![update]).await;
        drop(logging);
        let log = log.text();
        assert!(!calls.of("sendMessage").is_empty());
        assert!(log.contains("could not send the reply"), "{log}");
        assert!(log.contains("could not handle an update"), "{log}");
        assert!(!log.contains("OTP"), "{log}");
    }

    #[tokio::test]
    async fn an_update_without_a_handler_is_logged_by_its_kind() {
        let (bot, _) = stand_in(|_, _| ok(serde_json::to_value(bot::tests::me()).unwrap())).await;
        let update = read(&json!({"update_id": 1, "channel_post": {
            "message_id": 1, "date": 0, "text": SCAM,
            "chat": {"id": -7, "type": "channel", "title": "News"},
        }}));
        let log = Log::default();
        let logging = log.start();
        dispatch(&bot, &Arc::new(bot::tests::services()), vec![update]).await;
        drop(logging);
        let log = log.text();
        assert!(log.contains("channel_post"), "{log}");
        assert!(!log.contains("OTP"), "{log}");
    }
}
