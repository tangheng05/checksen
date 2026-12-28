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

/// What Cambodia's ministries, police and National Bank warned about, from the pages named here.
const WARNINGS: [(&str, &str); 12] = [
    // https://cambodianess.com/article/one-click-total-control-cambodia-warns-of-telegram-malware-surge
    // https://www.vietnam.vn/en/campuchia-canh-bao-nguy-co-lua-dao-cong-nghe-cao-qua-telegram
    (
        "dangerous_files",
        "The telecom ministry warned about files on Telegram that look like ordinary documents, often with Khmer names, and steal passwords or control the computer. Don't open a file whose name ends in exe, bat, vbs, msi, scr or sh, or in zip if you didn't expect it, even from a friend: their account may be stolen. Never press Run or Install. Send the file here first.",
    ),
    // https://cambodianess.com/article/one-click-total-control-cambodia-warns-of-telegram-malware-surge
    // https://cambodianess.com/article/public-warned-of-fake-cash-reward-video-scam
    (
        "opened_a_file",
        "If you opened a bad file or app: in Telegram, end sessions you don't know and change your Two-Step Verification password. Scan the computer for viruses, and log out of bank and other accounts on it. On a phone, delete the app. Call your bank at once to block your account or card. Keep screenshots.",
    ),
    // https://cambodianess.com/article/one-click-total-control-cambodia-warns-of-telegram-malware-surge
    (
        "lost_telegram",
        "If you can't get into your Telegram: try a device that used it before and ask for the code by SMS, or use Telegram's password recovery by email. Tell your friends not to send money, and report it to the police if someone uses your name.",
    ),
    // https://opendevelopmentcambodia.net/announcements/announcement-rising-incidents-of-fraudulent-activities-on-telegram/
    (
        "fake_telegram_support",
        "The telecom regulator warned about messages pretending to be Telegram itself. They say your account was hacked or will be deleted, and ask for a password or code. Don't answer or tap. Look at Settings → Devices yourself.",
    ),
    // https://www.akp.gov.kh/post/detail/379158
    (
        "account_protection",
        "The telecom regulator warned about people who sell \"account protection\" or \"page protection\" and claim to know Facebook or have special tools. Nobody can promise that for a fee. Don't pay, don't share codes, and don't make people you don't know well an admin of your page.",
    ),
    // https://cambodianess.com/article/public-warned-of-fake-cash-reward-video-scam
    (
        "video_rewards",
        "The telecom ministry warned about posts on Facebook and TikTok that promise cash for watching videos. They send you to a link or group, ask for bank details, then have you install an app that steals your OTP, PIN and money.",
    ),
    // https://www.thestar.com.my/aseanplus/aseanplus-news/2026/06/22/beware-facebook-shoppers-cambodian-police-bust-telegram-scam-over-us100000-extorted
    (
        "live_shoppers",
        "Police arrested a man who watched Facebook Live sales, then wrote to buyers on Telegram as the shop. He said they had paid wrongly and blocked the shop's account, so they must pay more. If they refused, fake police accounts would threaten arrest. Don't pay again: contact the shop on the page where you ordered.",
    ),
    // https://freshnews.com.kh/localnews/418180-2026-02-13-21-46-28
    (
        "online_loan_papers",
        "Police warned about online loans on Facebook and Telegram that ask for photos of your ID card, family book and workplace, then send a QR for a \"paperwork\" or \"admin\" fee, again and again. No loan comes, and they use your photos and friends to shame you. If they have your ID card, don't pay, keep screenshots and tell the police.",
    ),
    // http://nokorwatnews.com/archives/1417570
    (
        "fake_qr",
        "Police warned that scammers put their own QR over a shop's real one, or use a QR that opens a fake website asking for passwords. Check the receiver's name and the amount before you confirm. If the name is wrong, stop and ask the shop.",
    ),
    // https://opendevelopmentcambodia.net/announcements/public-notice-nbc-warning-on-fraudulent-activities-and-scams-using-the-banks-name-and-image/
    (
        "selling_accounts",
        "The National Bank warned people not to sell their bank account, even for a lot of money. Scammers use it to receive stolen money, and you can be involved in a crime. The same goes for renting or lending it. Scammers also use the National Bank's name, logo and leaders' photos.",
    ),
    // https://www.thestar.com.my/aseanplus/aseanplus-news/2026/12/24/cambodia-warns-public-to-guard-against-cyberattacks
    (
        "ai_voices",
        "The telecom ministry warned that AI can copy a person's face or voice. If someone you know asks for money or a code by voice message or video, hang up and call their usual number, or ask something only they know.",
    ),
    // https://cambodianess.com/article/cambodia-launches-the-kapea-scams-app-to-help-the-public-report-online-scams
    (
        "police_app",
        "The National Police have an app called Kapea Scams, in Khmer and English, on Google Play and the App Store. People can report scams in it, and it warns about scam phone numbers and blocks their calls.",
    ),
];

pub static FACTS: LazyLock<Vec<Fact>> = LazyLock::new(|| {
    let written = ABOUT_THE_BOT.iter().chain(&WARNINGS);
    let written = written.map(|&(id, text)| Fact {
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
    written.chain(advice).chain(scams).collect()
});
