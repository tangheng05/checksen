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

const ABOUT_THE_BOT: [(&str, &str); 6] = [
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
        "Group admins can send /protect so CheckSen watches the group for scams. /guard shows how to let it watch your private chats; it then warns you when someone sends you a scam. /family lets a relative who agrees have a helper, who is told the kind of scam and the time when that relative gets a High risk message, never the message itself.",
    ),
    (
        "privacy",
        "/privacy shows what CheckSen keeps and what AI sees. /forget deletes what it keeps about you.",
    ),
    (
        "words",
        "What words mean: OTP is a one-time code, sent by SMS or shown in an app, that proves it's you. PIN is your secret number for a card or app. Never give an OTP or PIN to anyone: banks never ask for them. KHQR is Cambodia's QR code for paying from any bank app. Phishing is a fake page or message that steals your password. Malware is a harmful app or file. Two-Step Verification is an extra password for Telegram.",
    ),
];

/// What Cambodia's ministries, police and National Bank warned about, from the pages named here.
const WARNINGS: [(&str, &str); 20] = [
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
        "The National Bank warned people not to sell their bank account, even for a lot of money. Scammers use it to receive stolen money, and you can be involved in a crime. The same goes for renting or lending it. Don't sell or lend your Telegram or Facebook account either: the buyer can cheat people in your name. Scammers also use the National Bank's name, logo and leaders' photos.",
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
    // https://e.vnexpress.net/news/news/crime/cambodia-arrests-2-for-using-hun-sen-s-name-in-180-000-telegram-scam-4853163.html
    // https://akp.gov.kh/post/detail/359793
    (
        "famous_people",
        "Scammers copy the Telegram or Facebook accounts of leaders, ministers and other famous people, then ask people to invest or send money. Police arrested two people who did this with a copy of a leader's channel. A name, photo or logo proves nothing. Don't invest or pay because of a message from a famous name.",
    ),
    // https://akp.gov.kh/post/detail/359793
    (
        "family_emergency",
        "The information ministry warned about messages that say a relative was in an accident, or that your bank account will be closed, unless you send money right away. Call that relative or another family member yourself first.",
    ),
    // https://thestar.com.my/aseanplus/aseanplus-news/2026/09/01/illegal-online-lender-in-cambodia-arrested-for-leaking-borrowers-nude-photos-in-sextortion-scheme
    (
        "private_photo_loans",
        "Police arrested an online lender who made borrowers send private photos, then posted them when they couldn't pay. Lending online outside licensed banks and lenders is banned in Cambodia. Never send private photos for a loan. If someone threatens you with them, it's not your fault: keep screenshots and go to the police.",
    ),
    // https://www.wingbank.com.kh/en/company/security-awareness-center/scam-awareness
    (
        "fake_wing",
        "Wing Bank warned about fake Wing pages, Telegram groups and apps. They promise a fast loan or a prize, then ask for a \"commission fee\", your OTP, PIN or a photo of your ID card. Use only the Wing Bank app, and if you shared something, freeze your account in the app or call the number in it.",
    ),
    // https://e.vnexpress.net/news/news/crime/cambodia-arrests-2-for-using-hun-sen-s-name-in-180-000-telegram-scam-4853163.html
    (
        "quiz_prizes",
        "Police warned about messages that say someone won a reward just for answering some questions, and that you should hurry. They want a payment first, or your PIN and card details. Don't tap, and don't send it on to friends.",
    ),
    // https://m.freshnews.com.kh/localnews/423100-2026-04-03-16-05-28
    (
        "online_betting",
        "Online betting, casino and lottery games are against the law in Cambodia, and many are tied to scams. Don't send money to play, or to \"unlock\" winnings.",
    ),
    // https://www.phnompenhpost.com/national/edc-release-warnings-falsified-bills
    (
        "electricity_bills",
        "The electricity company EDC warned about people who call or write in its name and ask for a transfer for a bill, a new meter or to keep the power on. Don't pay them. Check the bill in your bank's app or at an EDC office.",
    ),
    // https://cambodianess.com/article/banks-limit-transactions-amid-global-cyberattacks
    // https://www.jianhuadaily.com/20261226/384452
    // https://dap-news.com/national/2026/12/29/657960/
    (
        "bank_attacks",
        "In late December the National Bank said attackers got into some banks and moved customers' money. For about two weeks from December 25, KHQR transfers between personal accounts at different banks are limited to 2 million riel each; bigger ones are done at a bank counter. Ignore offers to lift the limit or get you compensation. If money left your account without you, call your bank at once. Banks must cover losses caused by their own fault.",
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
