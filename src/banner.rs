//! Sen's pictures above the main commands. Telegram loads them from the website, and shows only
//! the words when it can't. Never on a result or an alert.

use teloxide::types::LinkPreviewOptions;

use checksen::verdict::Lang;

const FOLDER: &str = "https://checksen.horizxon.tech/bot/";
/// Telegram keeps a picture it has seen, so a changed one needs a new number.
const VERSION: &str = "v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Banner {
    Welcome,
    Scams,
    Quiz,
    Guard,
    Protect,
    Family,
    Connected,
}

impl Banner {
    const ALL: [Self; 7] = [
        Self::Welcome,
        Self::Scams,
        Self::Quiz,
        Self::Guard,
        Self::Protect,
        Self::Family,
        Self::Connected,
    ];

    fn file(self, lang: Lang) -> String {
        let name = match self {
            Self::Welcome => "welcome",
            Self::Scams => "scams",
            Self::Quiz => "quiz",
            Self::Guard => "guard",
            Self::Protect => "protect",
            Self::Family => "family",
            Self::Connected => "connected",
        };
        format!("{name}-{}-{VERSION}.png", lang.code())
    }

    /// For a message's `link_preview_options`.
    pub fn above(self, lang: Lang) -> LinkPreviewOptions {
        LinkPreviewOptions {
            is_disabled: false,
            url: Some(format!("{FOLDER}{}", self.file(lang))),
            prefer_small_media: false,
            prefer_large_media: true,
            show_above_text: true,
        }
    }
}

/// Whether a preview is one of these pictures, on a message of the bot that someone passed on.
pub fn is_ours(url: &str) -> bool {
    let files = || {
        Banner::ALL
            .into_iter()
            .flat_map(|banner| [Lang::Km, Lang::En].map(|lang| banner.file(lang)))
    };
    url.strip_prefix(FOLDER)
        .is_some_and(|file| files().any(|known| known == file))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
    use crate::bot::tests::services;
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};

    async fn asks(text: &str, chat: &str) -> Calls {
        let (bot, calls) = telegram(|method, body| match method {
            "getMe" => ok(json!(crate::bot::tests::me())),
            "getChatMember" => ok(json!({"status": "administrator", "is_anonymous": false,
                "user": {"id": body["user_id"], "is_bot": false, "first_name": "Sok"},
                "can_be_edited": false, "can_manage_chat": true, "can_change_info": true,
                "can_delete_messages": true, "can_invite_users": true, "can_restrict_members": true,
                "can_manage_video_chats": true, "can_promote_members": true,
                "can_post_stories": true, "can_edit_stories": true, "can_delete_stories": true})),
            "sendMessage" => ok(json!({"message_id": 1, "date": 1, "text": "x",
                "chat": {"id": 7, "type": "private", "first_name": "Sok"}})),
            _ => ok(json!(true)),
        })
        .await;
        let update = read(&json!({"update_id": 1, "message": {
            "message_id": 5, "date": 1, "text": text,
            "chat": {"id": 7, "type": chat, "first_name": "Sok", "title": "Family"},
            "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
            "entities": [{"type": "bot_command", "offset": 0,
                          "length": text.split(' ').next().unwrap().len()}],
        }}));
        dispatch(&bot, &Arc::new(services()), vec![update]).await;
        calls
    }

    fn shown(calls: &Calls) -> Vec<Value> {
        let sent = calls.of("sendMessage");
        sent.iter()
            .map(|body| body["link_preview_options"]["url"].clone())
            .collect()
    }

    #[tokio::test]
    async fn each_main_command_has_its_banner_in_its_language() {
        for (command, chat, banner) in [
            ("/start", "private", "welcome"),
            ("/scams", "private", "scams"),
            ("/quiz", "private", "quiz"),
            ("/protect", "group", "protect"),
        ] {
            let shown = shown(&asks(command, chat).await);
            let url = format!("{FOLDER}{banner}-km-v1.png");
            assert_eq!(shown, [json!(url)], "{command}");
        }
    }

    #[tokio::test]
    async fn results_and_serious_answers_have_no_banner() {
        for text in [
            "/help",
            "/privacy",
            "/forget",
            "/lang",
            "/suggest",
            "Send me the OTP code now",
            "I was scammed",
        ] {
            for shown in shown(&asks(text, "private").await) {
                assert_eq!(shown, Value::Null, "{text}");
            }
        }
    }

    #[test]
    fn every_banner_file_exists_in_both_languages_and_is_small() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("web/public/bot");
        for banner in Banner::ALL {
            for lang in [Lang::Km, Lang::En] {
                let file = folder.join(banner.file(lang));
                let picture = std::fs::read(&file).unwrap_or_else(|_| panic!("{file:?}"));
                assert!(picture.len() < 300 * 1024, "{file:?}");
                let size = image::load_from_memory(&picture).unwrap();
                assert_eq!((size.width(), size.height()), (1280, 720));
            }
        }
    }

    #[test]
    fn only_the_exact_pictures_are_ours() {
        for banner in Banner::ALL {
            assert!(is_ours(&banner.above(Lang::Km).url.unwrap()));
        }
        for url in [
            "https://checksen.horizxon.tech/bot/",
            "https://checksen.horizxon.tech/bot/quiz-km-v1.png?next=aba-verify.top",
            "https://checksen.horizxon.tech.aba-verify.top/bot/quiz-km-v1.png",
            "http://checksen.horizxon.tech/bot/quiz-km-v1.png",
        ] {
            assert!(!is_ours(url), "{url}");
        }
    }
}
