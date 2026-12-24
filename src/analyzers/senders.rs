//! Who a forwarded message came from: an official channel, or a personal account posing as a bank or Telegram.

use super::link;

/// Official Telegram channels, by username. Only add handles you have confirmed in Telegram itself.
const OFFICIAL_CHANNELS: &[(&str, &str)] = &[
    ("telegram", "Telegram"),
    ("telegramtips", "Telegram"),
    ("durov", "Pavel Durov"),
];

/// Where a forwarded message came from, as Telegram reports it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sender {
    /// A person's account rather than a channel or group.
    pub personal: bool,
    pub name: String,
    pub username: Option<String>,
}

/// The owner of the official channel a message was forwarded from.
pub fn official(sender: &Sender) -> Option<&'static str> {
    if sender.personal {
        return None;
    }
    let username = sender.username.as_deref()?.to_ascii_lowercase();
    OFFICIAL_CHANNELS
        .iter()
        .find(|(handle, _)| *handle == username)
        .map(|(_, owner)| *owner)
}

/// The brand a personal account claims to be. Banks and Telegram never write to people from personal accounts.
pub fn impersonated(sender: &Sender) -> Option<&'static str> {
    if !sender.personal {
        return None;
    }
    let name_as_handle = sender.name.split_whitespace().collect::<Vec<_>>().join("_");
    sender
        .username
        .as_deref()
        .and_then(link::impersonated_brand)
        .or_else(|| link::impersonated_brand(&name_as_handle))
        .or_else(|| link::office_brand(&sender.name))
        .or_else(|| {
            sender
                .name
                .to_lowercase()
                .contains("telegram")
                .then_some("Telegram")
        })
}

/// The brand an account claims to be an office of. Stricter than `impersonated`, for people
/// someone may know: a relative can be "Dara Wing Agent".
pub fn office(sender: &Sender) -> Option<&'static str> {
    link::office_brand(&sender.name)
        .or_else(|| sender.username.as_deref().and_then(link::office_brand))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(name: &str, username: Option<&str>) -> Sender {
        Sender {
            personal: true,
            name: name.to_owned(),
            username: username.map(str::to_owned),
        }
    }

    #[test]
    fn personal_accounts_posing_as_banks_or_telegram_are_caught() {
        assert_eq!(impersonated(&person("ABA Bank Support", None)), Some("ABA"));
        assert_eq!(
            impersonated(&person("Sokha", Some("ACLEDA_Help_Desk"))),
            Some("ACLEDA")
        );
        assert_eq!(
            impersonated(&person("Telegram Security", None)),
            Some("Telegram")
        );
        for (name, brand) in [
            ("ជំនួយ វីង", "Wing"),
            ("ABA ផ្លូវការ", "ABA"),
            ("សេវាអតិថិជន អេស៊ីលីដា", "ACLEDA"),
        ] {
            assert_eq!(impersonated(&person(name, None)), Some(brand), "{name}");
        }
        for name in ["Wing", "វីង", "សុខា វីង", "ភ្នាក់ងារ វីង"]
        {
            assert_eq!(impersonated(&person(name, None)), None, "{name}");
        }
        assert_eq!(impersonated(&person("សុខា", Some("sokha_kh"))), None);
        let channel = Sender {
            personal: false,
            ..person("ABA Bank Support", None)
        };
        assert_eq!(impersonated(&channel), None);
    }

    #[test]
    fn people_who_work_at_a_bank_are_not_its_office() {
        for (name, brand) in [
            ("ABA Bank Support", "ABA"),
            ("ACLEDA_Help_Desk", "ACLEDA"),
            ("Telegram Security", "Telegram"),
            ("Wing Customer Service", "Wing"),
            ("🏦 ABA BANK 24/7 — Official ✅", "ABA"),
            ("AbaBankOnline168", "ABA"),
            ("Chip Mong Bank Info", "Chip Mong"),
            ("Verification Center - Bakong", "Bakong"),
            ("សេវាអតិថិជន ABA", "ABA"),
            ("ABA ផ្លូវការ", "ABA"),
            ("ធនាគារ ABA ផ្នែកសេវាអតិថិជន", "ABA"),
            ("ក្រុមការងារ គាំទ្រ Wing កម្ពុជា", "Wing"),
            ("Telegram\u{200B}សន្តិសុខ", "Telegram"),
            ("ABA Support KH", "ABA"),
            ("ជំនួយ ABA Cambodia", "ABA"),
            ("ជំនួយ វីង", "Wing"),
            ("ABA Bank", "ABA"),
            ("Chip Mong Bank", "Chip Mong"),
            ("ABA Bank Cambodia", "ABA"),
            ("ធនាគារ ABA", "ABA"),
            ("ABA ធនាគារ កម្ពុជា", "ABA"),
            ("ធនាគារ អេស៊ីលីដា", "ACLEDA"),
            ("ធនាគារ ស្ថាបនា", "Sathapana"),
            ("ធនាគារវីង ភ្នំពេញ", "Wing"),
            ("Wing Alerts", "Wing"),
            ("ABA Call Centers Phnom Penh", "ABA"),
            ("ACLEDA Loans Dept.", "ACLEDA"),
            ("Bakong Refund", "Bakong"),
            ("Telegram Staff", "Telegram"),
            ("ABA សុវត្ថិភាព", "ABA"),
            ("កម្ចី វីង", "Wing"),
            ("បុគ្គលិកបម្រើអតិថិជន Wing", "Wing"),
            ("ធនាគារ វីង ផ្លូវការ", "Wing"),
            ("សេវាអតិថិជន អេ ប៊ី អេ", "ABA"),
            ("អេស៊ីលីដា ផ្នែកគាំទ្រ", "ACLEDA"),
            ("បាគង ជំនួយ", "Bakong"),
            ("ធនាគារ បាគង", "Bakong"),
            ("បាគង ផ្លូវការ", "Bakong"),
            ("ជំនួយអតិថិជន បាគង", "Bakong"),
            ("សេវាអតិថិជន កាណាឌីយ៉ា", "Canadia"),
            ("ធនាគារ ខេប៊ីប្រាសាក់ ជំនួយ", "PRASAC"),
            ("ធនាគារ ស្ថាបនា ផ្លូវការ", "Sathapana"),
            ("សែលកាត សេវាអតិថិជន", "Cellcard"),
            ("សន្តិសុខ តេឡេក្រាម", "Telegram"),
        ] {
            assert_eq!(office(&person(name, None)), Some(brand), "{name}");
            let by_username = person("Sokha", Some(name));
            assert_eq!(office(&by_username), Some(brand), "{name}");
        }
        for name in [
            "Dara Wing Agent",
            "Srey Neang ABA Team",
            "Dara Wing Service",
            "Dara Telegram",
            "Wing",
            "Aba",
            "Wing Agent",
            "Telegram",
            "Support",
            "Bank Support",
            "ដារ៉ា ABA Support",
            "ABA Support សុខា",
            "ដារ៉ា ABA",
            "សុខា សេវា Wing",
            "សេវាអតិថិជន",
            "Wing KH",
            "Wing Service",
            "Wing Services",
            "Wing Online",
            "Wing Phnom Penh",
            "ABA Team",
            "ABA Info Bot",
            "Sokha ABA Bank",
            "សេវាកម្ម ACLEDA ២៤",
            "មជ្ឈមណ្ឌលសេវា វីង",
            "ផ្នែក ABA ភ្នំពេញ",
            "សុខា ធនាគារ ABA",
            "វីង",
            "ដារ៉ា វីង",
            "ភ្នាក់ងារ វីង",
            "ជំនួយ វីង សុខា",
            "បាគង",
            "សន្តិសុខ បាគង",
            "បុគ្គលិក បាគង",
            "ក្រុមការងារ គាំទ្រ បាគង",
            "ស្ថាបនា",
            "ក្រុមការងារ ស្ថាបនា",
            "ជំនួយ ប្រាសាទ បាគង",
            "Wing Cambodia",
            "Sokha",
            "",
        ] {
            assert_eq!(office(&person(name, None)), None, "{name}");
            assert_eq!(office(&person("Sokha", Some(name))), None, "{name}");
        }
        // Many ways to read a long name don't take long.
        let long = "ababank".repeat(500);
        assert_eq!(office(&person(&long, None)), Some("ABA"));
        assert_eq!(office(&person(&format!("{long}dara"), None)), None);
    }

    #[test]
    fn only_listed_channels_are_official() {
        let channel = |username: &str| Sender {
            personal: false,
            name: "Telegram News".to_owned(),
            username: Some(username.to_owned()),
        };
        assert_eq!(official(&channel("Telegram")), Some("Telegram"));
        assert_eq!(official(&channel("telegram_news_kh")), None);
        assert_eq!(official(&person("Telegram", Some("telegram"))), None);
    }
}
