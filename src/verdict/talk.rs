//! What the bot knows, for the AI that answers questions people type to it.

use std::sync::LazyLock;

use super::{
    ABOUT_CODES, ABOUT_CONTACT, ALREADY_SCAMMED, HOW_TO_REPORT, Lang, POLICE_SITE, Scam, Text,
    escape, how_to_reach, text,
};
use crate::analyzers::contacts::Official;

pub struct Fact {
    pub id: &'static str,
    pub text: String,
}

const WRITTEN_BY_AI: Text = text(
    "🤖 AI សរសេរចម្លើយនេះ វាអាចខុស។ មិនច្បាស់ កុំទាន់បង់លុយ។",
    "🤖 AI wrote this and can be wrong. Not sure? Don't pay yet.",
);
const REPORT_ONLINE: Text = text(
    "🚩 រាយការណ៍ទៅប៉ូលិសតាមអនឡាញ៖",
    "🚩 Report it to the police online:",
);

/// An AI answer as Telegram HTML, with the contacts that only code may add.
pub fn reply(answer: &str, fact_ids: &[String], about: Option<&Official>, lang: Lang) -> String {
    let reports = fact_ids
        .iter()
        .any(|id| matches!(id.as_str(), "reporting" | "already_scammed"));
    let police = reports.then(|| format!("{} {POLICE_SITE}", REPORT_ONLINE.get(lang)));
    let contacts = about.map(|official| how_to_reach(official, lang));
    let contacts: Vec<String> = contacts.into_iter().chain(police).collect();
    [
        escape(answer),
        escape(&contacts.join("\n")),
        WRITTEN_BY_AI.get(lang).to_owned(),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join("\n\n")
}

/// The id a writer uses for the result it was given.
pub const LAST_RESULT: &str = "last_result";

const ABOUT_THE_BOT: [(&str, &str); 5] = [
    (
        "bot",
        "CheckSen is a Telegram bot, not a person, and AI writes these answers. People send or forward it a message, link, KHQR code, screenshot, voice message or file, and it replies with a risk level and the reasons. /scams explains common scams, /quiz is for practice, /help lists everything, and /suggest sends an idea or a problem to the team.",
    ),
    (
        "risk_levels",
        "High risk means strong scam signs: don't pay, tap or reply. Suspicious means some signs: check with the person or company another way first. When no signs are found, that is no promise, because CheckSen can miss a scam and new tricks appear all the time.",
    ),
    (
        "khqr",
        "CheckSen shows who a KHQR code really pays. Before paying, compare that name and the name in your bank app with who you mean to pay. Scanning a KHQR takes nothing by itself; money leaves when you confirm the payment. Paying one never brings money in, so nobody needs you to scan one to receive money. Scanning a Telegram login QR lets someone else into your account.",
    ),
    (
        "groups_and_chats",
        "Group admins can send /protect so CheckSen watches the group for scams. /guard shows how to let it watch your private chats; it then warns only you.",
    ),
    (
        "privacy",
        "/privacy shows what CheckSen keeps and what AI sees. /forget deletes what it keeps about you.",
    ),
];

pub static FACTS: LazyLock<Vec<Fact>> = LazyLock::new(|| {
    let bot = ABOUT_THE_BOT.map(|(id, text)| Fact {
        id,
        text: text.to_owned(),
    });
    let advice: [(&str, &Text); 4] = [
        ("codes_and_passwords", &ABOUT_CODES),
        ("checking_a_number", &ABOUT_CONTACT),
        ("already_scammed", &ALREADY_SCAMMED),
        ("reporting", &HOW_TO_REPORT),
    ];
    let advice = advice.map(|(id, text)| Fact {
        id,
        text: text
            .get(Lang::En)
            .replace(POLICE_SITE, "the police's online form"),
    });
    let scams = Scam::ALL.map(|scam| {
        let card = scam.card();
        let [title, how, spot, act] =
            [&card.title, &card.how, &card.spot, &card.act].map(|text| text.get(Lang::En));
        Fact {
            id: scam.id(),
            text: format!("{title}. {how} How to spot it: {spot} What to do: {act}"),
        }
    });
    bot.into_iter().chain(advice).chain(scams).collect()
});
