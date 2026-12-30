//! The contact details in a message that people can report as a scam: phone numbers, Telegram
//! usernames and websites. Only these are stored, never the message they came from.

use std::sync::LazyLock;

use regex::Regex;

use super::{link, sites, text};

/// Enough for any real message; a message stuffed with numbers isn't a reason to hit the database harder.
const MAX_INDICATORS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndicatorKind {
    KhqrAccount,
    Phone,
    TelegramUsername,
    Domain,
}

impl IndicatorKind {
    /// The name stored in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KhqrAccount => "khqr_account",
            Self::Phone => "phone",
            Self::TelegramUsername => "telegram_username",
            Self::Domain => "domain",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::KhqrAccount,
            Self::Phone,
            Self::TelegramUsername,
            Self::Domain,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == name)
    }
}

/// A normalized value, so the same number or site written two ways counts as one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
}

impl Indicator {
    pub fn khqr_account(account: &str) -> Self {
        Self {
            kind: IndicatorKind::KhqrAccount,
            value: account.trim().to_lowercase(),
        }
    }

    /// The website a host belongs to, unless it's a known site that can't be reported as a whole.
    pub fn domain(host: &str) -> Option<Self> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        // Free hosting is reported per site (x.github.io), and other known sites never.
        if sites::identify(&host).is_some_and(|site| site.kind != sites::Kind::Hosting) {
            return None;
        }
        Some(Self {
            kind: IndicatorKind::Domain,
            value: psl::domain_str(&host)?.to_owned(),
        })
    }
}

/// Cambodian numbers: 0XX or +855 XX, then 6 or 7 digits, with optional spaces or dashes.
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+?855[\s.-]?|0)([1-9]\d)[\s.-]?(\d{3})[\s.-]?(\d{3,4})").expect("valid regex")
});

/// The number on a shared contact card. Cambodian numbers are written as `in_text` writes
/// them; others keep their country code, as Telegram gives it.
pub fn phone(number: &str) -> Option<Indicator> {
    if let Some(found) = in_text(number)
        .into_iter()
        .find(|found| found.kind == IndicatorKind::Phone)
    {
        return Some(found);
    }
    let digits: String = number.chars().filter(char::is_ascii_digit).collect();
    (8..=15).contains(&digits.len()).then_some(Indicator {
        kind: IndicatorKind::Phone,
        value: digits,
    })
}

/// Phone numbers and Telegram usernames in a message, without Telegram's own accounts or the bot.
pub fn in_text(message: &str) -> Vec<Indicator> {
    let digits: String = message
        .chars()
        .map(|c| match c {
            '០'..='៩' => char::from(b'0' + (c as u32 - '០' as u32) as u8),
            _ => c,
        })
        .collect();
    // Not \b, which fails next to Khmer letters: only digits may not touch the number.
    let digit_at = |at: Option<char>| at.is_some_and(|c| c.is_ascii_digit());
    let phones = PHONE
        .captures_iter(&digits)
        .filter(|captures| {
            let found = captures.get(0).expect("whole match");
            !digit_at(digits[..found.start()].chars().next_back())
                && !digit_at(digits[found.end()..].chars().next())
        })
        .map(|captures| Indicator {
            kind: IndicatorKind::Phone,
            value: format!("855{}{}{}", &captures[1], &captures[2], &captures[3]),
        });
    let usernames = text::telegram_usernames(message)
        .into_iter()
        // The bot's shared warnings name it, and nobody should report it for that.
        .filter(|name| !link::is_own_account(name) && !link::is_official_telegram(name))
        .map(|name| Indicator {
            kind: IndicatorKind::TelegramUsername,
            value: name,
        });
    let mut found: Vec<Indicator> = Vec::new();
    for indicator in phones.chain(usernames) {
        if !found.contains(&indicator) {
            found.push(indicator);
        }
        if found.len() == MAX_INDICATORS {
            break;
        }
    }
    found
}

/// The phone number or Telegram username that is all a message holds.
pub fn alone(message: &str) -> Option<Indicator> {
    static ONLY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:\+?[\d\s().-]+|@\w+)$").expect("valid regex"));
    let message = message.trim();
    if !ONLY.is_match(message) {
        return None;
    }
    let mut found = in_text(&message.replace(['(', ')'], ""));
    match found.len() {
        0 if message.starts_with('+') => phone(message),
        1 => Some(found.remove(0)),
        _ => None,
    }
}

/// Whether a message gives an account at a bank, like "ABA 000 111 222".
pub fn names_bank_account(message: &str) -> bool {
    static ACCOUNT: LazyLock<Regex> = LazyLock::new(|| {
        let bank = r"(?:(?-u:\b)(?:aba|acleda|wing|canadia|sathapana|vattanac|hattha|prasac|chip ?mong|truemoney)(?: ?bank)?(?-u:\b)|អេប៊ីអេ|អេស៊ីលីដា|វីង|កាណាឌីយ៉ា|ស្ថាបនា|ប្រាសាក់)";
        let number = r"(?-u:\b)\d(?:[ .-]?\d){8,15}(?-u:\b)";
        Regex::new(&format!(
            r"{bank}[^\d]{{0,30}}{number}|{number}[^\d]{{0,15}}{bank}"
        ))
        .expect("valid regex")
    });
    ACCOUNT.is_match(&text::Normalized::new(message).spaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(message: &str) -> Vec<String> {
        in_text(message)
            .into_iter()
            .map(|found| found.value)
            .collect()
    }

    #[test]
    fn phone_numbers_are_found_however_they_are_written() {
        assert_eq!(values("Call 012 345 678 now"), ["85512345678"]);
        assert_eq!(values("តេ ០៩៦ ៧៧៧ ៨៨៨៨"), ["855967778888"]);
        assert_eq!(values("+855 12-345-678 or 012345678"), ["85512345678"]);
        assert!(values("Order #2024 costs 15,000 riel").is_empty());
        assert_eq!(values("តេ012345678ឥឡូវ"), ["85512345678"]);
        assert!(values("ref 1012345678 or 0123456789012").is_empty());
    }

    #[test]
    fn a_number_or_username_is_alone_only_without_other_words() {
        for (message, value) in [
            (" 012 345 678 ", "85512345678"),
            ("០១២៣៤៥៦៧៨", "85512345678"),
            ("(012) 345-678", "85512345678"),
            ("+66 81 234 5678", "66812345678"),
            ("@Sok_Dara99", "sok_dara99"),
        ] {
            let found = alone(message).map(|found| found.value.to_ascii_lowercase());
            assert_eq!(found.as_deref(), Some(value), "{message}");
        }
        for message in [
            "",
            "call 012 345 678",
            "012 345 678 012 345 679",
            "000 123 456",
            "1234567890123",
            "12.50",
            "@telegram",
            "@sok",
        ] {
            assert_eq!(alone(message), None, "{message}");
        }
    }

    #[test]
    fn a_banks_name_with_an_account_number_is_an_account() {
        for message in [
            "send it back to ABA 000 111 222",
            "ABA account number: 000111222",
            "Pay to 000-111-222 (ABA)",
            "ACLEDA 0001 2345 6789 12",
            "គណនីABA៖ ០០០ ១១១ ២២២",
            "ផ្ញើមកអេស៊ីលីដា 000111222 វិញ",
            "Wing\n000 111 222",
        ] {
            assert!(names_bank_account(message), "{message}");
        }
        for message in [
            "ABA",
            "Order 000 111 222",
            "ABA branch on street 271, open until 5",
            "ABA gave me 15,000,000 riel",
            "Baba sent 000 111 222",
            "I paid with ABA. The parcel number is on the box and it is long: 000 111 222",
            "ABA 0001112223334445556667778",
        ] {
            assert!(!names_bank_account(message), "{message}");
        }
    }

    #[test]
    fn usernames_are_found_but_not_telegrams_own() {
        assert_eq!(
            values("Contact @ABA_Support_KH or t.me/fast_loan_kh, not @telegram"),
            ["aba_support_kh", "fast_loan_kh"]
        );
    }

    #[test]
    fn the_bots_own_username_is_never_offered_for_reporting() {
        assert_eq!(
            values("Ask @CheckSen_bot or t.me/checksen_bot first, https://t.me/CHECKSEN_BOT"),
            Vec::<String>::new()
        );
        assert_eq!(
            values("Not @CheckSen_bot, message @fast_loan_kh or call 012 345 678"),
            ["85512345678", "fast_loan_kh"]
        );
    }

    #[test]
    fn only_unknown_sites_and_free_hosting_can_be_reported() {
        let domain = |host: &str| Indicator::domain(host).map(|found| found.value);
        assert_eq!(
            domain("login.aba-verify.top"),
            Some("aba-verify.top".to_owned())
        );
        assert_eq!(
            domain("aba-bank.github.io"),
            Some("aba-bank.github.io".to_owned())
        );
        assert_eq!(domain("www.ababank.com"), None);
        assert_eq!(domain("t.me"), None);
    }

    #[test]
    fn a_shared_contacts_number_is_normalized_like_one_in_a_message() {
        let phone = |number: &str| phone(number).map(|found| found.value);
        assert_eq!(phone("+85512345678").as_deref(), Some("85512345678"));
        assert_eq!(phone("85512345678").as_deref(), Some("85512345678"));
        assert_eq!(phone("012 345 678").as_deref(), Some("85512345678"));
        assert_eq!(phone("+66 81 234 5678").as_deref(), Some("66812345678"));
        assert_eq!(phone("1234"), None);
        assert_eq!(phone("not a number"), None);
    }

    #[test]
    fn a_message_full_of_numbers_gives_a_few() {
        let message = (0..20).map(|n| format!("01{n:07} ")).collect::<String>();
        assert_eq!(in_text(&message).len(), MAX_INDICATORS);
    }
}
