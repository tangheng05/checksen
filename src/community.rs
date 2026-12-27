use teloxide::types::{InlineKeyboardButton, Recipient};

use checksen::verdict::{self, Lang};

/// Opens the community channel; only a public one has a link anyone can follow.
pub fn button(channel: Option<&Recipient>, lang: Lang) -> Option<InlineKeyboardButton> {
    let Some(Recipient::ChannelUsername(name)) = channel else {
        return None;
    };
    let url = format!("https://t.me/{}", name.strip_prefix('@')?);
    let url = url.parse().ok()?;
    Some(InlineKeyboardButton::url(
        verdict::JOIN_BUTTON.get(lang),
        url,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use teloxide::types::{ChatId, InlineKeyboardButtonKind};

    #[test]
    fn only_a_public_channel_gets_a_button() {
        let public = Recipient::ChannelUsername("@CheckSenAlerts".to_owned());
        for lang in [Lang::Km, Lang::En] {
            let button = button(Some(&public), lang).unwrap();
            let InlineKeyboardButtonKind::Url(url) = button.kind else {
                panic!("not a link");
            };
            assert_eq!(url.as_str(), "https://t.me/CheckSenAlerts");
        }
        assert!(button(Some(&ChatId(-1005).into()), Lang::En).is_none());
        assert!(button(None, Lang::En).is_none());
    }
}
