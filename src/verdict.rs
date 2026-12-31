pub mod family;
pub mod quiz;
pub mod talk;

use std::collections::HashSet;
use std::sync::LazyLock;

use khqr_core::{Currency, DecodedKhqr};

use crate::analyzers::contacts::Official;
use crate::analyzers::file::{Detector, FileInfo, FileKind, Unread, VirusTotal};
use crate::analyzers::indicators::{Indicator, IndicatorKind};
use crate::analyzers::inside::Power;
use crate::analyzers::intent::Intent;
use crate::analyzers::link::{self, LinkInfo};
use crate::analyzers::llm::{MessageKind, ScamCategory};
use crate::analyzers::page::ASKS;
use crate::analyzers::pictures::Pictures;
use crate::analyzers::reputation::Threat;
use crate::analyzers::sites::{Kind, Site};
use crate::analyzers::text::is_blank;
use crate::analyzers::{Check, Signal, Subject};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    Km,
    En,
}

impl Lang {
    /// Khmer script wins; otherwise Latin letters mean English.
    pub fn of(text: &str) -> Option<Self> {
        if text.chars().any(|c| ('\u{1780}'..='\u{17FF}').contains(&c)) {
            Some(Self::Km)
        } else if text.chars().any(|c| c.is_ascii_alphabetic()) {
            Some(Self::En)
        } else {
            None
        }
    }

    /// The code saved for a chosen language, and given to /lang.
    pub fn code(self) -> &'static str {
        match self {
            Self::Km => "km",
            Self::En => "en",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        [Self::Km, Self::En]
            .into_iter()
            .find(|lang| code.eq_ignore_ascii_case(lang.code()))
    }

    fn pick<'a>(self, km: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Km => km,
            Self::En => en,
        }
    }
}

pub struct Text {
    km: &'static str,
    en: &'static str,
}

impl Text {
    pub fn get(&self, lang: Lang) -> &'static str {
        lang.pick(self.km, self.en)
    }
}

const fn text(km: &'static str, en: &'static str) -> Text {
    Text { km, en }
}

/// What CheckSen does; `help` adds what it keeps and which AI sees messages.
const HELP_BODY: Text = text(
    "🔎 របៀបប្រើ\nផ្ញើ ឬ forward អ្វីដែលអ្នកមិនច្បាស់មកខ្ញុំ៖ សារ link កូដ KHQR, screenshot{voice} ឬ file។\nខ្ញុំនឹងប្រាប់កម្រិតហានិភ័យ និងមូលហេតុ។{ask}\n\n👇 ប៊ូតុងក្រោមចម្លើយរបស់ខ្ញុំ\n🚩 រាយការណ៍ បើដឹងថាជាការបោកប្រាស់\n👍 👎 ប្រាប់ថាខ្ញុំត្រូវ ឬខុស\n📣 ប្រាប់គ្រួសារឱ្យប្រយ័ត្ន\n\n👥 ក្នុង group\n/check ឆែកសារមួយ (reply លើសារនោះ)\n/protect ជួយមើលសារបោកប្រាស់ និង file មានមេរោគ (សម្រាប់ admin)\n/protect delete លុបសារបោកច្បាស់ៗដែរ (សម្រាប់ admin)\n/unprotect បិទមុខងារនេះ (សម្រាប់ admin)\n\n👤 សម្រាប់អ្នក\n/guard ជួយមើល chat ឯកជនរបស់អ្នក\n/family ដឹងពេលអ្នកបោកផ្ញើសារទៅគ្រួសារអ្នក\n/scams ល្បិចបោកប្រាស់ទូទៅ និងរបៀបសម្គាល់\n/quiz សាកល្បង៖ បោក ឬអត់?\n/lang ប្តូរភាសា (ខ្មែរ ឬ English)\n/suggest ផ្ញើមតិ ឬប្រាប់បញ្ហាដល់ក្រុមការងារ\n/forget លុបការរាយការណ៍ និងសារដែលបានចែករំលែក\n/privacy អ្វីដែលខ្ញុំរក្សាទុក និងអ្វីដែល AI ឃើញ\n\n💬 ក្នុង chat ណាក៏បាន វាយ @CheckSen_bot រួចដាក់សារ ឬ link ដែលចង់ឆែក។\n🆘 ផ្ញើលុយ ឬបើក file គ្រោះថ្នាក់ហើយ? ប្រាប់ខ្ញុំ ខ្ញុំនឹងប្រាប់ថាត្រូវធ្វើអ្វី។",
    "🔎 How to use\nSend or forward me anything you're unsure about: a message, link, KHQR code, screenshot{voice} or file.\nI'll tell you the risk level and why.{ask}\n\n👇 Buttons under my reply\n🚩 Report it, if you know it's a scam\n👍 👎 Tell me if I was right or wrong\n📣 Warn your family\n\n👥 In a group\n/check Check one message (reply to it)\n/protect Watch for scams and virus files (admins)\n/protect delete Also delete clear scams (admins)\n/unprotect Turn that off (admins)\n\n👤 For you\n/guard Watch your private chats\n/family Hear when a scammer writes to your family\n/scams Common scams and how to spot them\n/quiz Scam or not? Test yourself\n/lang Khmer or English\n/suggest Tell our team an idea or problem\n/forget Delete your reports and shared messages\n/privacy What I keep and what AI sees\n\n💬 In any chat, type @CheckSen_bot and then the message or link to check.\n🆘 Already sent money or opened a bad file? Tell me, and I'll show you what to do.",
);
/// Only AI can answer any question.
const HELP_ASK: Text = text(
    "\nមានសំណួរអំពីការបោកប្រាស់? វាយសួរខ្ញុំមក។",
    "\nGot a question about scams? Just type it.",
);
/// Only AI can listen, so without it voice messages aren't offered.
const HELP_VOICE: Text = text(", សារសំឡេង", ", voice message");
pub const WELCOME: Text = text(
    "👋 សួស្តី! ខ្ញុំជា CheckSen\nមុនចុច link ឬបង់លុយ ផ្ញើមកឱ្យខ្ញុំឆែកសិន៖\n💬 សារដែលអ្នកមិនច្បាស់ (forward មកក៏បាន)\n🔗 link\n📷 កូដ KHQR ឬ screenshot\n📁 file ដូចជា .apk\n📞 លេខទូរស័ព្ទ ឬ @username\n⏱ តែប៉ុន្មានវិនាទី ខ្ញុំប្រាប់កម្រិតហានិភ័យ និងមូលហេតុ។ មើលបន្ថែម៖ /help\n\nI reply in English too: just write to me in English.",
    "👋 Hi! I'm CheckSen\nBefore you click a link or pay, send it to me first:\n💬 a message you're unsure about (forwarding works)\n🔗 a link\n📷 a KHQR code or a screenshot\n📁 a file, like an .apk\n📞 a phone number or @username\n⏱ Within seconds I'll tell you the risk level and why. More: /help",
);
pub const EXAMPLE_BUTTON: Text = text("💬 មើលឧទាហរណ៍", "💬 See an example");
pub const SCAMMED_BUTTON: Text = text("🆘 ខ្ញុំត្រូវគេបោក", "🆘 I was scammed");
const EXAMPLE_INTRO: Text = text("💬 ឧទាហរណ៍ បើអ្នកបានសារនេះ៖", "💬 Say you get this message:");
const EXAMPLE_MESSAGE: Text = text(
    "គណនីធនាគាររបស់អ្នកនឹងត្រូវបិទថ្ងៃនេះ។ សូមផ្ញើលេខកូដ OTP មកយើង ដើម្បីកុំឱ្យបិទ។",
    "Your bank account will be locked today. Send us your OTP code to keep it open.",
);
const EXAMPLE_ANSWER: Text = text(
    "Forward មកខ្ញុំ ខ្ញុំនឹងឆ្លើយថា៖",
    "Forward it to me, and I'll answer:",
);
pub const TRY_QUIZ_BUTTON: Text = text("🎮 សាកលេង quiz", "🎮 Try the quiz");
pub const COMMON_SCAMS_BUTTON: Text = text("📚 ល្បិចបោកប្រាស់ទូទៅ", "📚 Common scams");
pub const GREETING: Text = text(
    "សួស្តី! 👋 ផ្ញើសារ link កូដ QR ឬ screenshot ដែលអ្នកមិនច្បាស់ មកឱ្យខ្ញុំឆែក។",
    "Hi! 👋 Send me a message, link, QR code or screenshot you're unsure about, and I'll check it.",
);
pub const CANT_LISTEN: Text = text(
    "ខ្ញុំមិនទាន់អាចស្តាប់ ឬមើលវាបានទេ។ សូមវាយប្រាប់អ្វីដែលគេនិយាយ ឬផ្ញើ screenshot មកវិញ។",
    "I can't listen to or watch this yet. Type what they said, or send me a screenshot instead.",
);
pub const VOICE_TOO_LONG: Text = text(
    "សារសំឡេងនេះវែងពេកសម្រាប់ខ្ញុំ (លើស ២ នាទី)។ សូមវាយប្រាប់ត្រង់ចំណុចសំខាន់ ឬផ្ញើ screenshot មកវិញ។",
    "This voice message is too long for me (over 2 minutes). Type the important part, or send a screenshot instead.",
);
pub const VOICE_UNHEARD: Text = text(
    "ខ្ញុំស្តាប់ពាក្យក្នុងសារសំឡេងនេះមិនច្បាស់ទេ។ សូមវាយប្រាប់អ្វីដែលគេនិយាយ។",
    "I couldn't make out the words in this voice message. Please type what they said.",
);
pub const ABOUT_CONTACT: Text = text(
    "បើចង់ឆែកលេខ ឬ username សូមវាយផ្ញើមកខ្ញុំ ឬ share contact គេមក ខ្ញុំនឹងប្រាប់ថាមានអ្នកផ្សេងធ្លាប់រាយការណ៍ឬអត់។ ប៉ុន្តែលេខតែមួយ មើលមិនដឹងថាអ្នកណាជាម្ចាស់ពិតទេ៖\n• បើគេថាមកពីធនាគារ ឬក្រុមហ៊ុនណាមួយ សូមតេទៅលេខក្នុង app ឬគេហទំព័រផ្លូវការរបស់ក្រុមហ៊ុននោះ កុំតេទៅលេខដែលគេឱ្យ។\n• បើគេឱ្យបង់លុយ សូមផ្ញើកូដ QR ឬសារដែលគេផ្ញើ មកឱ្យខ្ញុំឆែក។",
    "To check a number or username, type it here or share their contact card, and I'll tell you whether others reported it. But a number alone can't show who's really behind it:\n• If they say they're from a bank or company, call the number in that company's official app or website, not a number they gave you.\n• If they want you to pay, send me their QR code or the message they sent, and I'll check it.",
);
pub const NOTHING_IN_PHOTO: Text = text(
    "រូបនេះមិនមានកូដ QR ឬអក្សរសារសម្រាប់ឱ្យខ្ញុំឆែកទេ។ បើជារូប QR សូមថតឱ្យច្បាស់ ឱ្យឃើញកូដទាំងមូល។ បើជាសារ សូមផ្ញើ screenshot សារនោះ ឬ paste អក្សរសារនោះមក។",
    "This photo has no QR code or message text for me to check. If it's a QR, take a clear photo of the whole code. If it's a message, send a screenshot of it or paste the text.",
);
/// For messages forwarded from Telegram's own service account, which nobody else can send as.
pub const FROM_TELEGRAM: Text = text(
    "ℹ️ សារនេះពិតជាមកពីគណនីផ្លូវការរបស់ Telegram មែន។\n👉 កុំឱ្យលេខកូដក្នុងសារនេះទៅនរណាម្នាក់ឡើយ សូម្បីតែអ្នកដែលអះអាងថាមកពី Telegram ក៏ដោយ។ បើអ្នកមិនបានសុំលេខកូដនេះទេ មានគេកំពុងព្យាយាមចូលគណនីរបស់អ្នក៖ សូមបើក Two-Step Verification ក្នុង Settings → Privacy and Security។",
    "ℹ️ This message really is from Telegram's official account.\n👉 Never give the code in it to anyone, even someone who says they're from Telegram. If you didn't ask for this code, someone is trying to get into your account: turn on Two-Step Verification in Settings → Privacy and Security.",
);
pub const TOO_SHORT: Text = text(
    "ខ្ញុំមិនអាចឆែកតែប៉ុណ្ណឹងបានទេ។ សូម forward សារទាំងមូល link ឬ KHQR ដែលអ្នកទទួលបាន មកឱ្យខ្ញុំ។",
    "I can't check this on its own. Forward me the whole message, link or KHQR you got.",
);
pub const NOTHING_TO_CHECK: Text = text(
    "ទីតាំង (location) មិនមានអ្វីត្រូវឆែកទេ។ សូមផ្ញើសារ link ឬកូដ QR ដែលអ្នកមិនច្បាស់ មកឱ្យខ្ញុំ។",
    "There's nothing to check in a location. Send me a message, link or QR code you're unsure about.",
);
const QR_IN_CHAT: Text = text(
    "ផ្ញើ QR នេះទៅ CheckSen ក្នុង chat ផ្ទាល់ខ្លួន ដើម្បីដឹងថាវាបង់ទៅអ្នកណាពិតប្រាកដ។",
    "Send this QR to CheckSen in a private chat to see who it really pays.",
);
pub const LANG_ASK: Text = text(
    "🌐 តើអ្នកចង់ឱ្យខ្ញុំឆ្លើយជាភាសាអ្វី?",
    "🌐 Which language should I reply in?",
);
pub const LANG_SET: Text = text("បាន ខ្ញុំនឹងឆ្លើយជាភាសាខ្មែរ។", "OK, I'll reply in English.");
pub const LANG_FAILED: Text = text(
    "ពេលនេះមិនអាចរក្សាទុកភាសាបានទេ។ សូមសាកម្តងទៀត។",
    "Couldn't save your language right now. Please try again.",
);
pub const UNCHECKABLE: Text = text(
    "ក្នុងនេះគ្មានអ្វីឱ្យខ្ញុំឆែកទេ។ សូម forward សារ link ឬ file ដែលអ្នកសង្ស័យ មកខ្ញុំ។",
    "There's nothing here for me to check. Forward me the message, link or file you're unsure about.",
);
const THANKS: Text = text(
    "រីករាយដែលបានជួយ! ពេលណាអ្នកសង្ស័យសារ link ឬ QR ណាមួយទៀត ផ្ញើមកខ្ញុំបានជានិច្ច។",
    "Happy to help! Whenever you're unsure about a message, link or QR code, send it to me.",
);
const ALREADY_SCAMMED: Text = text(
    "សូមធ្វើតាមនេះភ្លាមៗ៖\n1. តេទៅធនាគាររបស់អ្នកឥឡូវនេះ តាមលេខក្នុង app ឬនៅខាងក្រោយកាត ហើយសុំឱ្យគេបញ្ឈប់ការផ្ទេរ ឬបង្កកគណនី។\n2. បើអ្នកបានប្រាប់លេខកូដ ឬលេខសម្ងាត់ សូមប្តូរលេខសម្ងាត់ភ្លាម។ ក្នុង Telegram ចូល Settings → Devices ហើយបិទឧបករណ៍ផ្សេងទាំងអស់ រួចបើក Two-Step Verification។\n3. កុំបង់លុយឱ្យអ្នកណាដែលសន្យាថាយកលុយមកវិញឱ្យ។ នោះក៏ជាការបោកប្រាស់ដែរ។\n4. ទុក screenshot និងលេខប្រតិបត្តិការ ហើយរាយការណ៍ទៅធនាគារ និងប៉ូលិស (hotline.police.gov.kh)។",
    "Do this now:\n1. Call your bank right away on the number in its app or on the back of your card, and ask them to stop the transfer or freeze your account.\n2. If you shared a code or password, change your password now. In Telegram, go to Settings → Devices, end all other sessions, and turn on Two-Step Verification.\n3. Don't pay anyone who promises to get your money back. That's a scam too.\n4. Keep screenshots and the transaction ID, and report it to your bank and the police (hotline.police.gov.kh).",
);
pub const OPENED_ASK: Text = text(
    "🆘 តើអ្នកបើកវានៅលើឧបករណ៍អ្វី?",
    "🆘 Which device did you open it on?",
);
const ABOUT_CODES: Text = text(
    "ធនាគារ Wing Telegram និងប៉ូលិស មិនដែលសុំលេខកូដ OTP លេខ PIN ឬលេខសម្ងាត់របស់អ្នកទេ មិនថាតាមសារ តាមទូរស័ព្ទ ឬតាម link ឡើយ។ បើមានអ្នកណាសុំ នោះជាការបោកប្រាស់។ លេខកូដ OTP គឺសម្រាប់តែអ្នកវាយចូលក្នុង app ដោយខ្លួនឯងប៉ុណ្ណោះ។",
    "Banks, Wing, Telegram and the police never ask for your OTP code, PIN or password, whether by message, phone call or link. If someone asks, it's a scam. An OTP is only for you to type into the app yourself.",
);
const POLICE_SITE: &str = "hotline.police.gov.kh";
// The police's "Hotline Scam Reporting 24/7" form (2026-11-20).
const HOW_TO_REPORT: Text = text(
    "ដើម្បីរាយការណ៍ការបោកប្រាស់៖\n• បើអ្នកបានបាត់លុយ ឬប្រាប់លេខកូដ សូមតេទៅធនាគាររបស់អ្នកមុនគេ តាមលេខក្នុង app។\n• ក្នុង Telegram សូមបើកគណនី ឬ channel នោះ ចុច ⋮ ហើយជ្រើស Report។\n• ចុច 🚩 នៅក្រោមចម្លើយរបស់ CheckSen ដើម្បីឱ្យ CheckSen ព្រមានអ្នកដទៃអំពីលេខ គណនី ឬគេហទំព័រនោះ។\n• រាយការណ៍ទៅប៉ូលិសតាមអនឡាញ៖ hotline.police.gov.kh",
    "To report a scam:\n• If you lost money or shared a code, call your bank first, on the number in its app.\n• In Telegram, open that account or channel, tap ⋮ and choose Report.\n• Tap 🚩 under a CheckSen reply so it warns others about that number, account or site.\n• Report it to the police online: hotline.police.gov.kh",
);
const PRIVACY_CHECKS: Text = text(
    "🔗 Link និង file\n• ខ្ញុំឆែក link ជាមួយបញ្ជីគេហទំព័រគ្រោះថ្នាក់របស់ Google និង URLhaus។\n• បើ link នាំទៅរក app ខ្ញុំអាចទាញយកមកឆែក រួចលុបចោល។\n• ខ្ញុំឆែក file លើ server របស់ខ្ញុំ រួចលុបចោល។ ផ្ញើតែកូដសម្គាល់ (hash) ទៅ VirusTotal និង MalwareBazaar មិនដែលផ្ញើ file ទេ។\n\n👤 Chat ឯកជន (/guard)\n• ឆែកតែលើ server របស់ខ្ញុំ មិនផ្ញើទៅ AI ឬសេវាខាងក្រៅ ហើយមិនរក្សាទុកទេ។",
    "🔗 Links and files\n• Links are checked against Google's and URLhaus's lists of dangerous sites.\n• If a link leads to an app, I may download it to check, then drop it.\n• Files are checked on my server, then deleted. Only a fingerprint (hash) goes to VirusTotal and MalwareBazaar, never the file.\n\n👤 Private chats (/guard)\n• Checked only on my server: never sent to AI or outside services, and not saved.",
);
/// Only true while AI is on. It belongs to what the bot keeps.
const KEEPS_QUESTIONS: Text = text(
    "• សំណួរ ៣ ចុងក្រោយរបស់អ្នក និងចម្លើយរបស់ខ្ញុំ៖ ៣០ នាទី ក្នុង memory ប៉ុណ្ណោះ។",
    "• Your last 3 questions and my answers: 30 minutes, only in memory.",
);
/// Only true while AI is on. Its first line belongs to the private chats section.
const PRIVACY_AI_CHATS: Text = text(
    "• ទាល់តែមានអ្នក tag @CheckSen_bot ក្នុង chat នោះ ទើបសារដែលគេ tag អាចទៅ AI។\n\n👥 Group (/protect)\n• សារ និងរូបភាពដែលអាចជាការបោកប្រាស់ អាចទៅ AI។ ខ្ញុំប្រាប់ group ពេលបើកមុខងារនេះ។\n• Admin អាចបិទ AI ដោយផ្ញើ /protect noai។",
    "• Only if someone tags @CheckSen_bot there can the tagged message go to AI.\n\n👥 Groups (/protect)\n• Messages and pictures that might be a scam can go to AI. I tell the group when this is on.\n• Admins can turn AI off with /protect noai.",
);
const PRIVACY_FORGET: Text = text(
    "🗑 ចុច /forget ដើម្បីលុបការរាយការណ៍ យោបល់ អ្វីដែលអ្នកបានចែករំលែក ការភ្ជាប់គ្រួសារ និងភាសាដែលបានរក្សាទុក។",
    "🗑 Tap /forget to delete your reports, suggestions, anything you shared, family connections, and your saved language.",
);
const KEEPS: Text = text(
    "🗂 អ្វីដែលខ្ញុំរក្សាទុក\n• ខ្ញុំមិនទុកសារ រូបភាព ឬសំឡេងអ្នកទេ។ បើអ្នកព្រមចែករំលែកក្រោយចុច 👎 ខ្ញុំលុបក្រោយ ៣០ ថ្ងៃ។\n• អ្វីដែលផ្ញើតាម /suggest៖ ៣០ ថ្ងៃ។ ក្រុមការងារអានបាន តែមិនឃើញឈ្មោះអ្នកទេ។\n• ភាសាដែលប្រើ៖ ៣០ ថ្ងៃ ឬយូរជាងនេះពេលប្រើ /family។\n• ការរាយការណ៍ និង 👍/👎៖ រហូតដល់អ្នកផ្ញើ /forget។\n• ពេលរាយការណ៍ការបោកប្រាស់៖ ទុកតែលេខទូរស័ព្ទ ឈ្មោះគណនី គេហទំព័រ ឬគណនី QR នោះ។\n• បើប្រើ /family៖ លេខ Telegram អ្នកទាំងពីរ (ចាក់សោ encrypt) អ្នកដែលអ្នកការពារ (ដូចជា ម៉ាក់) ថ្ងៃចាប់ផ្ដើម និងថ្ងៃ /guard ដំណើរការចុងក្រោយ រហូតដល់ម្នាក់ណាចុចឈប់ ឬផ្ញើ /forget។\n• ក្រៅពីនោះ ខ្ញុំប្ដូរលេខ Telegram អ្នកជាកូដ (hash)។",
    "🗂 What I keep\n• Not your messages, images or voice messages. If you choose to share one after tapping 👎, I delete it after 30 days.\n• What you send with /suggest: 30 days. Our team can read it, but doesn't see your name.\n• The language you use: 30 days, or longer while you use /family.\n• Your reports and 👍/👎: until you send /forget.\n• When you report a scam: only that phone number, username, website or QR account.\n• If you use /family: both people's Telegram IDs, encrypted, who you protect (like Mum), the start date and when the guard last worked, until one of you taps Stop or sends /forget.\n• Otherwise your Telegram ID is turned into a code (hash).",
);
const AI_SHARED: Text = text(
    "🤖 អ្វីដែល AI មើលឃើញ\n• អត្ថបទ រូបភាព (ទាំងរូប QR) សារសំឡេង file សំឡេងខ្លីៗ និងអក្សរលើទំព័រក្នុង link អាចទៅ AI ក្រុមហ៊ុនខាងក្រៅ។\n• គេអាចយកទៅកែលម្អសេវា ហើយមនុស្សនៅក្រុមហ៊ុននោះអាចមើលឃើញ។\n• សូមបាំងលេខគណនី និងព័ត៌មានផ្ទាល់ខ្លួនសិន មុនផ្ញើ។",
    "🤖 What AI sees\n• Text, images (QR codes too), voice messages, short audio files and the text of a page behind a link may go to an outside company's AI.\n• That company may use them to improve its service, and people there may see them.\n• Please hide account numbers and personal details before sending.",
);
const AI_BACKED: Text = text(
    "🤖 អ្វីដែល AI មើលឃើញ\n• អត្ថបទ រូបភាព (ទាំងរូប QR) សារសំឡេង file សំឡេងខ្លីៗ និងអក្សរលើទំព័រក្នុង link អាចទៅ AI ក្រុមហ៊ុនខាងក្រៅ។\n• គេអាចយកទៅកែលម្អសេវា ហើយមនុស្សនៅក្រុមហ៊ុននោះអាចមើលឃើញ។\n• សំណួរដែលអ្នកវាយសួរខ្ញុំ ជាមួយលទ្ធផល និងចម្លើយចុងក្រោយរបស់ខ្ញុំ ក៏ទៅ AI ក្រុមហ៊ុនខាងក្រៅមួយទៀតដែរ។\n• បើ AI ទីមួយរវល់ អត្ថបទ និងរូបភាពអាចទៅទីនោះដែរ។ គេទុករហូតដល់ ៣០ ថ្ងៃ តែមិនយកទៅបង្វឹកទេ។\n• សូមបាំងលេខគណនី និងព័ត៌មានផ្ទាល់ខ្លួនសិន មុនផ្ញើ។",
    "🤖 What AI sees\n• Text, images (QR codes too), voice messages, short audio files and the text of a page behind a link may go to an outside company's AI.\n• That company may use them to improve its service, and people there may see them.\n• Questions you type to me also go to a second outside company's AI, with my last result and answers.\n• If the first one is busy, text and images may go there too. It keeps them for up to 30 days and doesn't train on them.\n• Please hide account numbers and personal details before sending.",
);
const AI_PRIVATE: Text = text(
    "🤖 អ្វីដែល AI មើលឃើញ\n• អត្ថបទ រូបភាព (ទាំងរូប QR) សារសំឡេង file សំឡេងខ្លីៗ និងអក្សរលើទំព័រក្នុង link អាចទៅ AI ក្រុមហ៊ុនខាងក្រៅ។\n• គេមិនយកទៅបង្វឹក AI ទេ។\n• តែសូមបាំងលេខគណនីសិន មុនផ្ញើ។",
    "🤖 What AI sees\n• Text, images (QR codes too), voice messages, short audio files and the text of a page behind a link may go to an outside company's AI.\n• That company doesn't use them to train its AI.\n• Please still hide account numbers before sending.",
);
const AI_OFF: Text = text(
    "🤖 អ្វីដែល AI មើលឃើញ\n• គ្មានទេ។ ខ្ញុំមិនប្រើ AI ដូច្នេះគ្មានសេវា AI ណាមើលឃើញសាររបស់អ្នកទេ។",
    "🤖 What AI sees\n• Nothing. I don't use AI, so no AI service sees your messages.",
);

/// Which AI service, if any, sees messages. What the bot says about privacy follows it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Ai {
    /// A free tier that may use what it's sent to improve its service and have people read it.
    #[default]
    Shared,
    /// The same, and a paid service of a second company when the first one fails.
    Backed,
    /// A paid service that doesn't train on what it's sent.
    Private,
    /// Rules only.
    Off,
}

impl Ai {
    const ALL: [Self; 4] = [Self::Shared, Self::Backed, Self::Private, Self::Off];

    fn notice(self) -> &'static Text {
        match self {
            Self::Shared => &AI_SHARED,
            Self::Backed => &AI_BACKED,
            Self::Private => &AI_PRIVATE,
            Self::Off => &AI_OFF,
        }
    }
}

/// Each text built once for every AI mode and language, so callers still get `&'static str`.
struct PerAi([String; 8]);

impl PerAi {
    fn new(build: impl Fn(Ai, Lang) -> String) -> Self {
        Self(std::array::from_fn(|index| {
            let lang = if index % 2 == 0 { Lang::Km } else { Lang::En };
            build(Ai::ALL[index / 2], lang)
        }))
    }

    fn get(&self, ai: Ai, lang: Lang) -> &str {
        let row = Ai::ALL.iter().position(|mode| *mode == ai).unwrap_or(0);
        &self.0[row * 2 + usize::from(lang == Lang::En)]
    }
}

static HELP: LazyLock<PerAi> = LazyLock::new(|| {
    PerAi::new(|ai, lang| {
        let (voice, ask) = match ai {
            Ai::Off => ("", ""),
            _ => (HELP_VOICE.get(lang), HELP_ASK.get(lang)),
        };
        format!(
            "{}\n{}",
            HELP_BODY
                .get(lang)
                .replace("{voice}", voice)
                .replace("{ask}", ask),
            JOIN_HELP.get(lang)
        )
    })
});
static PRIVACY: LazyLock<PerAi> = LazyLock::new(|| {
    PerAi::new(|ai, lang| {
        let with_ai = |text: &Text| match ai {
            Ai::Off => String::new(),
            _ => format!("\n{}", text.get(lang)),
        };
        let (questions, ai_chats) = (with_ai(&KEEPS_QUESTIONS), with_ai(&PRIVACY_AI_CHATS));
        format!(
            "{}{questions}\n\n{}\n\n{}{ai_chats}\n\n{}",
            KEEPS.get(lang),
            ai.notice().get(lang),
            PRIVACY_CHECKS.get(lang),
            PRIVACY_FORGET.get(lang)
        )
    })
});

pub fn help(ai: Ai, lang: Lang) -> &'static str {
    HELP.get(ai, lang)
}

/// `/start` with a deep link's payload (t.me/CheckSen_bot?start=report) opens that answer.
pub fn start(payload: Option<&str>, ai: Ai, lang: Lang) -> &'static str {
    match payload {
        Some("report") => HOW_TO_REPORT.get(lang),
        Some("codes") => ABOUT_CODES.get(lang),
        Some("privacy") => PRIVACY.get(ai, lang),
        Some("help") => help(ai, lang),
        Some(payload) if opens_guard(payload) => GUARD_HOW.get(lang),
        _ => WELCOME.get(lang),
    }
}

/// A made-up scam message and what a real check of it says.
pub fn example(lang: Lang) -> String {
    let message = EXAMPLE_MESSAGE.get(lang);
    let checks = [crate::analyzers::text::check(message)];
    format!(
        "{}\n<blockquote>{}</blockquote>\n{}\n\n{}",
        EXAMPLE_INTRO.get(lang),
        escape(message),
        EXAMPLE_ANSWER.get(lang),
        reply(None, &checks, About::default(), lang)
    )
}

/// Telegram opens the bot with `bizChat` and an id from the chats someone connected it to.
pub fn opens_guard(payload: &str) -> bool {
    payload == "guard" || payload.starts_with("bizChat")
}

const OTHER_QUESTION: Text = text(
    "ខ្ញុំអាចជួយឆែកបានតែសារ link កូដ QR, screenshot និង file ដែលអ្នកសង្ស័យប៉ុណ្ណោះ។ សូម forward ឬចម្លងសារនោះផ្ញើមកខ្ញុំ ខ្ញុំនឹងប្រាប់ថាមានសញ្ញាបោកប្រាស់ឬអត់។",
    "I can only check messages, links, QR codes, screenshots and files you're unsure about. Forward or paste the message to me and I'll tell you whether it has scam signs.",
);

/// The fixed answer for anything other than a message to check.
pub fn answer(intent: Intent, lang: Lang, ai: Ai) -> Option<&'static str> {
    let text = match intent {
        Intent::Check => return None,
        Intent::Greeting => &GREETING,
        Intent::Thanks => &THANKS,
        Intent::AlreadyScammed => &ALREADY_SCAMMED,
        Intent::OpenedFile => &OPENED_ASK,
        Intent::AsksAboutContact => &ABOUT_CONTACT,
        Intent::AsksAboutCodes => &ABOUT_CODES,
        Intent::AsksHowToReport => &HOW_TO_REPORT,
        Intent::AsksWhatBotDoes => &WELCOME,
        Intent::AsksPrivacy => return Some(PRIVACY.get(ai, lang)),
        Intent::OtherQuestion => &OTHER_QUESTION,
    };
    Some(text.get(lang))
}

pub const FORGET: Text = text(
    "CheckSen មិនបានរក្សាទុកព័ត៌មានអ្វីរបស់អ្នកទេ ដូច្នេះគ្មានអ្វីត្រូវលុបទេ។",
    "CheckSen hasn't stored anything about you, so there's nothing to delete.",
);
pub const INTENDED_BUTTON: Text = text("✅ ត្រូវ", "✅ Yes");
pub const NOT_INTENDED_BUTTON: Text = text("❌ មិនត្រូវ", "❌ No");
pub const INTENDED: Text = text(
    "ល្អណាស់។ សូមឆែកឈ្មោះអ្នកទទួលក្នុង app ធនាគារម្តងទៀត មុនបង់ប្រាក់។",
    "Good. Check the recipient's name in your bank app once more before you pay.",
);
pub const REPORTED: Text = text(
    "អរគុណសម្រាប់ការរាយការណ៍។ កុំបង់ប្រាក់តាម QR នេះ ហើយសូមសួរអ្នកលក់បញ្ជាក់ពីគណនីរបស់គេ។",
    "Thanks for reporting. Don't pay with this QR, and ask the seller to confirm their account.",
);
pub const REPORT_LIMIT: Text = text(
    "ថ្ងៃនេះអ្នករាយការណ៍ច្រើនដងហើយ។ សូមរាយការណ៍ម្តងទៀតនៅថ្ងៃស្អែក ហើយកុំទាន់បង់ប្រាក់ ឬឆ្លើយតប ទាល់តែអ្នកប្រាកដចិត្តសិន។",
    "You've reported a lot today. Please report again tomorrow, and don't pay or reply until you're sure.",
);
pub const REPORT_FAILED: Text = text(
    "ពេលនេះមិនអាចរាយការណ៍បានទេ។ សូមកុំទាន់បង់ប្រាក់ ឬឆ្លើយតប ទាល់តែអ្នកប្រាកដចិត្តសិន។",
    "Reporting isn't working right now. Please don't pay or reply until you're sure.",
);
pub const FORGET_FAILED: Text = text(
    "ពេលនេះមិនអាចលុបការរាយការណ៍របស់អ្នកបានទេ។ សូមសាកម្តងទៀតពេលក្រោយ។",
    "Couldn't delete your reports right now. Please try again later.",
);
pub const REPLY_FAILED: Text = text(
    "ខ្ញុំមិនអាចបង្ហាញលទ្ធផលបានទេ។ សូមប្រយ័ត្ន ហើយកុំទាន់បើក ឬបង់ប្រាក់អ្វីទាំងអស់ ទាល់តែអ្នកប្រាកដចិត្តសិន។",
    "I couldn't show the result. Be careful, and don't open or pay for anything until you're sure.",
);
pub const SCAM_REPORTED: Text = text(
    "អរគុណសម្រាប់ការរាយការណ៍។ បើមានអ្នកផ្សេងទៀតរាយការណ៍ដូចគ្នា CheckSen នឹងព្រមានអ្នកដទៃ។",
    "Thanks for reporting. If others report it too, CheckSen will warn people about it.",
);
pub const REPORT_BUTTON: Text = text("🚩 រាយការណ៍ថាជាការបោកប្រាស់", "🚩 Report as a scam");
pub const HELPFUL_BUTTON: Text = text("👍 ត្រូវ", "👍 Right");
pub const NOT_HELPFUL_BUTTON: Text = text("👎 ខុស", "👎 Wrong");
pub const FEEDBACK_THANKS: Text = text(
    "អរគុណ! មតិរបស់អ្នកជួយឱ្យ CheckSen កាន់តែប្រសើរ។",
    "Thanks! This helps CheckSen get better.",
);
pub const JOIN_BUTTON: Text = text("📢 ចូល CheckSen Community", "📢 Join CheckSen Community");
pub const JOIN_THANKS: Text = text(
    "អរគុណ! ចូល CheckSen Community ដើម្បីដឹងពីល្បិចបោកប្រាស់ថ្មីៗ។",
    "Thanks! Join CheckSen Community to hear about new scams.",
);
const JOIN_HELP: Text = text(
    "📢 ចង់ដឹងពីល្បិចបោកប្រាស់ថ្មីៗ? ចូល channel របស់យើង៖ @CheckSenAlerts",
    "📢 Want to hear about new scams? Join our channel: @CheckSenAlerts",
);
pub const SUGGEST_ASK: Text = text(
    "💡 តើអ្នកមានយោបល់ ឬបញ្ហាអ្វីចង់ប្រាប់ក្រុមការងារយើង?\nសូម reply លើសារនេះ។ ខ្ញុំនឹងបង្ហាញអ្នកមើលសិន មុនផ្ញើទៅគេ។",
    "💡 What's your idea or problem?\nReply to this message with it. I'll show it to you before anything is sent.",
);
/// Telegram takes 64 characters at most.
const SUGGEST_CONFIRM: Text = text(
    "📨 ផ្ញើសារនេះទៅក្រុមការងារ CheckSen ទេ?",
    "📨 Send this to the CheckSen team?",
);
const SUGGEST_NOTE: Text = text(
    "គេមិនឃើញឈ្មោះអ្នកទេ ហើយឆ្លើយតបវិញមិនបានទេ។ សូមកុំដាក់លេខទូរស័ព្ទ។ លុបក្រោយ ៣០ ថ្ងៃ ឬពេលអ្នកផ្ញើ /forget។\n\nចង់ឱ្យខ្ញុំឆែកវិញទេ? ចុច «បោះបង់» រួចផ្ញើម្តងទៀត។",
    "They won't see your name and can't reply. Please leave out phone numbers. Deleted after 30 days, or with /forget.\n\nWant me to check it instead? Tap Cancel and send it again.",
);
pub const SUGGEST_SEND_BUTTON: Text = text("📨 ផ្ញើទៅក្រុមការងារ", "📨 Send to the team");
pub const SUGGEST_CANCEL_BUTTON: Text = text("បោះបង់", "Cancel");
pub const SUGGESTED: Text = text(
    "អរគុណ! ក្រុមការងារបានទទួលយោបល់របស់អ្នកហើយ។",
    "Thanks! The team has your suggestion.",
);
pub const SUGGEST_CANCELLED: Text = text("មិនអីទេ ខ្ញុំមិនបានផ្ញើអ្វីទេ។", "OK, nothing was sent.");
pub const SUGGEST_FAILED: Text = text(
    "ពេលនេះផ្ញើមិនបានទេ។ សូមចុចម្តងទៀតនៅពេលបន្តិចទៀត។",
    "Couldn't send it right now. Please tap again in a moment.",
);
pub const SUGGEST_LIMIT: Text = text(
    "ថ្ងៃនេះខ្ញុំទទួលយោបល់គ្រប់ចំនួនហើយ។ សូមផ្ញើម្តងទៀតនៅថ្ងៃស្អែក។",
    "I can't take more suggestions today. Please try again tomorrow.",
);
pub const SUGGEST_TOO_LONG: Text = text(
    "យោបល់នេះវែងពេក។ សូមសរសេរឱ្យខ្លីជាង ១០០០ តួអក្សរ។",
    "That's too long. Please keep it under 1,000 characters.",
);
pub const SUGGEST_OFF: Text = text(
    "ពេលនេះខ្ញុំមិនទាន់អាចទទួលយោបល់បានទេ។ សូមសាកម្តងទៀតពេលក្រោយ។",
    "I can't take suggestions right now. Please try again later.",
);
pub const SUGGEST_IN_GROUP: Text = text(
    "សូមផ្ញើ /suggest មកខ្ញុំក្នុង chat ផ្ទាល់ (@CheckSen_bot)។",
    "Send /suggest to me in our own chat (@CheckSen_bot).",
);
pub const SUGGEST_BUTTON: Text = text("💡 ផ្ញើយោបល់", "💡 Suggest something");
pub const SUGGEST_THANKS: Text = text(
    "អរគុណ! មានយោបល់អ្វីចង់ឱ្យខ្ញុំធ្វើបានល្អជាងនេះទេ?",
    "Thanks! Any idea that would make me better?",
);
/// Takes the place of a suggestion in the team's group that is too old to delete.
pub const SUGGESTION_REMOVED: &str = "🗑 This suggestion was removed.";

/// Shows what someone wrote without a link, tag or command that works, line by line.
fn quoted(text: &str) -> String {
    let lines: Vec<String> = text.lines().map(|line| escape(&inert(line))).collect();
    format!("<blockquote>{}</blockquote>", lines.join("\n"))
}

/// What the team's group gets, with nothing about who wrote it.
pub fn suggestion(text: &str) -> String {
    format!("💡 <b>Suggestion</b>\n{}", quoted(text))
}

/// Shows someone what the team would get, before it is sent.
pub fn suggestion_preview(text: &str, lang: Lang) -> String {
    let (ask, note) = (SUGGEST_CONFIRM.get(lang), SUGGEST_NOTE.get(lang));
    format!("{ask}\n{}\n{note}", quoted(text))
}

pub const FEEDBACK_EXPIRED: Text = text("ប៊ូតុងនេះផុតកំណត់ហើយ។", "This button has expired.");
pub const FEEDBACK_LIMIT: Text = text(
    "ថ្ងៃនេះអ្នកបានវាយតម្លៃចម្លើយច្រើនដងហើយ។ សូមសាកម្តងទៀតនៅថ្ងៃស្អែក។",
    "You've rated a lot of replies today. Please try again tomorrow.",
);
pub const FEEDBACK_FAILED: Text = text(
    "មិនអាចរក្សាទុកមតិរបស់អ្នកបានទេ។ សូមសាកម្តងទៀតពេលក្រោយ។",
    "Couldn't save your rating. Please try again later.",
);
pub const SHARE_ASK: Text = text(
    "សូមទោសផងដែលខ្ញុំឆែកខុស។ តើអ្នកចង់ចែករំលែកសារនេះជាមួយក្រុមការងារ CheckSen ដើម្បីឱ្យពួកយើងកែតម្រូវទេ?\n\nបើអ្នកចុច «ចែករំលែក» ក្រុមការងារយើងអាចអានសារនេះបាន។ សារនេះនឹងត្រូវលុបចេញពី bot ក្រោយ ៣០ ថ្ងៃ ឬភ្លាមៗពេលអ្នកផ្ញើ /forget។ ក្រុមការងារអាចទុកច្បាប់ចម្លងមួយដើម្បីកែ bot ហើយអត្ថបទក្នុងសារនេះអាចនឹងត្រូវដាក់បញ្ចូលក្នុងសារតេស្តសាធារណៈរបស់ CheckSen ដោយលុបព័ត៌មានផ្ទាល់ខ្លួនចេញ។ /forget មិនលុបច្បាប់ចម្លងទាំងនោះទេ។",
    "Sorry I got this wrong. Would you like to share this message with the CheckSen team so we can fix it?\n\nIf you tap Share, our team can read this message. It's deleted from the bot after 30 days, or as soon as you send /forget. The team may keep a copy to fix the bot, and its text may be added to CheckSen's public test messages with personal details removed. /forget doesn't delete those copies.",
);
pub const SHARE_BUTTON: Text = text("📨 ចែករំលែក", "📨 Share");
pub const NO_SHARE_BUTTON: Text = text("ទេ អរគុណ", "No thanks");
pub const SHARED: Text = text(
    "អរគុណ! ក្រុមការងារនឹងពិនិត្យសារនេះ។",
    "Thanks! The team will look at it.",
);
pub const NOT_SHARED: Text = text(
    "មិនអីទេ មិនបានរក្សាទុកអ្វីទេ។ អរគុណដែលបានប្រាប់ខ្ញុំ!",
    "OK, nothing was kept. Thanks for telling me!",
);
pub const SHARE_FAILED: Text = text(
    "មិនអាចរក្សាទុកសារនេះបានទេ។ សូមសាកម្តងទៀតពេលក្រោយ។",
    "Couldn't save this message. Please try again later.",
);
pub const EXPORT_EMPTY: Text = text(
    "គ្មានសារដែលបានសម្គាល់សម្រាប់នាំចេញទេ។",
    "No labelled messages to export.",
);
pub const EXPORT_CAPTION: Text = text(
    "សារទាំងនេះត្រូវបានលុបចេញពី CheckSen ហើយ។ សូមលុបព័ត៌មានផ្ទាល់ខ្លួនចេញ មុនដាក់វាក្នុង evals/data/v3.jsonl។",
    "These are now deleted from CheckSen. Remove personal details before adding them to evals/data/v3.jsonl.",
);
pub const POST_BUTTON: Text = text("📢 ផ្សាយក្នុង Channel", "📢 Post to the channel");
pub const POSTED: Text = text("បានផ្សាយហើយ។", "Posted.");
pub const POST_FAILED: Text = text(
    "បង្ហោះមិនបានទេ។ សូមប្រាកដថា bot ជា admin របស់ Channel។",
    "Couldn't post. Make sure the bot is an admin of the channel.",
);
pub const WEEKLY_DRAFT: Text = text(
    "តួលេខសប្តាហ៍មុនរួចរាល់ហើយ។ ឆែកមើល រួចចុចបង្ហោះ៖",
    "Last week's numbers are ready. Check them, then post:",
);
pub const STATS_FAILED: Text = text("ទាញយកតួលេខមិនបានទេ។", "Couldn't load the numbers.");
const PROTECT_ON: Text = text(
    "🛡 CheckSen ជួយមើល group នេះ\n⚠️ ខ្ញុំប្រាប់តែពេលឃើញសញ្ញាបោកប្រាស់\n🔒 ខ្ញុំមិនរក្សាទុកសារទេ។ AI ឃើញតែសារណាគេ tag ខ្ញុំ ឬផ្ញើ /check\n🗑 /protect delete – លុបសារបោកប្រាស់ច្បាស់ៗផង\n✖️ /unprotect – បិទ",
    "🛡 CheckSen is watching this group\n⚠️ I only speak up when I see scam signs\n🔒 I don't save messages. AI only sees one if someone tags me or sends /check\n🗑 /protect delete – also delete clear scams\n✖️ /unprotect – turn off",
);
const PROTECT_ON_DELETE: Text = text(
    "🛡 CheckSen ជួយមើល group នេះ\n🗑 ខ្ញុំលុបសារហានិភ័យខ្ពស់ ឯសារគួរឱ្យសង្ស័យ គ្រាន់តែព្រមាន\n🔒 ខ្ញុំមិនរក្សាទុកសារទេ។ AI ឃើញតែសារណាគេ tag ខ្ញុំ ឬផ្ញើ /check\n⚠️ /protect warn – គ្រាន់តែព្រមាន មិនលុប\n✖️ /unprotect – បិទ",
    "🛡 CheckSen is watching this group\n🗑 I delete High risk messages, and only warn about Suspicious ones\n🔒 I don't save messages. AI only sees one if someone tags me or sends /check\n⚠️ /protect warn – only warn, don't delete\n✖️ /unprotect – turn off",
);
pub const PROTECT_NEEDS_DELETE: Text = text(
    "🛡 ការការពារបានបើកហើយ។ ដើម្បីឱ្យខ្ញុំលុបសារបោកប្រាស់បាន សូមដាក់ខ្ញុំជា admin ដែលមានសិទ្ធិ «Delete messages»។ ទម្រាំដល់ពេលនោះ ខ្ញុំគ្រាន់តែព្រមានប៉ុណ្ណោះ។",
    "🛡 Protection is on. To let me delete scams, make me an admin with the \"Delete messages\" right. Until then, I'll only warn.",
);
const PROTECT_WARNS: Text = text(
    "🛡 CheckSen ជួយមើល group នេះ\n⚠️ ខ្ញុំប្រាប់តែពេលឃើញសញ្ញាបោកប្រាស់\n🗑 /protect delete – លុបសារបោកប្រាស់ច្បាស់ៗផង\n✖️ /unprotect – បិទ",
    "🛡 CheckSen is watching this group\n⚠️ I only speak up when I see scam signs\n🗑 /protect delete – also delete clear scams\n✖️ /unprotect – turn off",
);
const PROTECT_DELETES: Text = text(
    "🛡 CheckSen ជួយមើល group នេះ\n🗑 ខ្ញុំលុបសារបោកប្រាស់ច្បាស់ៗ ឯសារមិនសូវច្បាស់ គ្រាន់តែព្រមាន\n⚠️ /protect warn – គ្រាន់តែព្រមាន មិនលុប\n✖️ /unprotect – បិទ",
    "🛡 CheckSen is watching this group\n🗑 I delete clear scams, and only warn about less certain ones\n⚠️ /protect warn – only warn, don't delete\n✖️ /unprotect – turn off",
);
/// For everyone in a group whose quiet checks use AI.
const GROUP_USES_AI: Text = text(
    "🤖 AI ជួយឆែក group នេះ។ សារ និងរូបភាពដែលគេ forward, មាន link, លេខទូរស័ព្ទ ឬចំនួនលុយ ឬដូចជាការបោកប្រាស់ អាចត្រូវផ្ញើទៅ AI របស់ក្រុមហ៊ុនខាងក្រៅ។ គេអាចយកវាទៅកែលម្អសេវារបស់គេ ហើយអាចឱ្យមនុស្សមើលឃើញដែរ។ CheckSen មិនរក្សាទុកវាទេ។\n/protect noai – ឈប់ប្រើ AI",
    "🤖 AI helps here. Messages and pictures that are forwarded, have a link, phone number or amount of money, or look like a scam may go to an outside company's AI. It may use them to improve its service and let people see them. CheckSen doesn't save them.\n/protect noai – stop using AI",
);

/// What a group is told when it is protected, or `missing` when the bot still lacks a right.
pub fn protected(
    delete: bool,
    uses_ai: bool,
    ai: Ai,
    missing: Option<&Text>,
    lang: Lang,
) -> String {
    let uses_ai = uses_ai && ai != Ai::Off;
    let about = missing.unwrap_or(match (delete, uses_ai) {
        (false, false) => &PROTECT_ON,
        (true, false) => &PROTECT_ON_DELETE,
        (false, true) => &PROTECT_WARNS,
        (true, true) => &PROTECT_DELETES,
    });
    match uses_ai {
        true => format!("{}\n\n{}", about.get(lang), GROUP_USES_AI.get(lang)),
        false => about.get(lang).to_owned(),
    }
}

/// Heads a group warning whose message was deleted.
pub const REMOVED: Text = text(
    "🗑 ខ្ញុំបានលុបសារមួយចេញពី group នេះ ព្រោះវាមានហានិភ័យខ្ពស់។",
    "🗑 I removed a message from this group because it's high risk.",
);
pub const PROTECT_NEEDS_ADMIN: Text = text(
    "🛡 ការការពារបានបើកហើយ។ ជំហានមួយទៀត៖ សូមដាក់ខ្ញុំជា admin របស់ group នេះ ដើម្បីឱ្យខ្ញុំមើលឃើញសារ។ ខ្ញុំមិនត្រូវការសិទ្ធិពិសេសអ្វីទេ។",
    "🛡 Protection is on. One more step: make me an admin of this group so I can see its messages. I don't need any special rights.",
);
pub const PROTECT_OFF: Text = text(
    "CheckSen ឈប់ឆែក group នេះហើយ។ អ្នកនៅតែអាចសួរខ្ញុំបាន ដោយឆ្លើយតបនឹងសារណាមួយ រួចផ្ញើ /check។",
    "CheckSen stopped checking this group. You can still ask me by replying to a message with /check.",
);
pub const PROTECT_ADMINS_ONLY: Text = text(
    "មានតែ admin របស់ group ទេ ដែលអាចបើក ឬបិទការការពារបាន។",
    "Only the group's admins can turn protection on or off.",
);
pub const PROTECT_GROUPS_ONLY: Text = text(
    "សូមបញ្ចូលខ្ញុំទៅក្នុង group ហើយផ្ញើ /protect នៅទីនោះ នោះខ្ញុំនឹងឆែកមើលសារក្នុង group។",
    "Add me to a group and send /protect there, and I'll check its messages.",
);
pub const PROTECT_FAILED: Text = text(
    "ពេលនេះមិនអាចផ្លាស់ប្តូរបានទេ។ សូមសាកម្តងទៀត។",
    "Couldn't change that right now. Please try again.",
);
pub const GUARD_HOW: Text = text(
    "🛡 ឱ្យ CheckSen ជួយមើល chat ផ្ទាល់ខ្លួនរបស់អ្នក\n1️⃣ ចុចប៊ូតុងខាងក្រោម៖ copy ឈ្មោះខ្ញុំ រួចបើក Settings\n2️⃣ ចុច Chat Automation (iPhone៖ ចុច Edit សិន)\n3️⃣ Paste CheckSen_bot ចុច Add រួចរើស All Private Chats (មិនបាច់បើកសិទ្ធិទេ)\n🔄 រកមិនឃើញ? សូម update Telegram សិន\n🔔 ខ្ញុំនឹងប្រាប់នៅទីនេះ ពេលបើករួច និងពេលមានសារបោកប្រាស់ច្បាស់ៗ។ អ្នកផ្ញើមិនដឹងទេ\n🔒 ខ្ញុំឆែកតែលើ server CheckSen ផ្ទាល់ ហើយមិនរក្សាទុកអ្វីទេ៖ /privacy",
    "🛡 Let CheckSen watch your private chats\n1️⃣ Tap the buttons below: copy my name, then open Settings\n2️⃣ Tap Chat Automation (iPhone: tap Edit first)\n3️⃣ Paste CheckSen_bot, tap Add and choose All Private Chats. No permissions needed\n🔄 Can't find it? Update Telegram first\n🔔 I'll tell you here when it's on, and if a clear scam comes. The sender won't know\n🔒 My checks stay on CheckSen's own server and save nothing: /privacy",
);
pub const GUARD_COPY_BUTTON: Text = text("📋 Copy ឈ្មោះ CheckSen_bot", "📋 Copy CheckSen_bot");
pub const GUARD_SETTINGS_BUTTON: Text = text("⚙️ បើក Settings", "⚙️ Open Settings");
pub const GUARD_IN_GROUP: Text = text(
    "សូមផ្ញើ /guard មកខ្ញុំក្នុង chat ផ្ទាល់ (@CheckSen_bot) ខ្ញុំនឹងប្រាប់របៀបបើក។",
    "Send me /guard in our own chat (@CheckSen_bot) and I'll show you how to turn it on.",
);
pub const GUARD_ON: Text = text(
    "✅ បើករួចហើយ! ខ្ញុំកំពុងជួយមើល chat ដែលអ្នករើស\n🔔 បើឃើញសញ្ញាបោកប្រាស់ ខ្ញុំប្រាប់អ្នកនៅទីនេះ\n🤫 អ្នកផ្ញើមិនដឹងទេ ហើយខ្ញុំមិនដែលឆ្លើយជំនួសអ្នកទេ\n🔒 ខ្ញុំឆែកតែលើ server CheckSen ផ្ទាល់ ហើយមិនរក្សាទុកអ្វីទេ៖ /privacy\n✖️ ចង់ឈប់? ដកខ្ញុំចេញនៅកន្លែងដដែល",
    "✅ It's on! I'm watching the chats you chose\n🔔 If I see scam signs, I'll tell you here\n🤫 The sender won't know, and I never reply for you\n🔒 My checks stay on CheckSen's own server and save nothing: /privacy\n✖️ Want to stop? Remove me in the same place",
);
pub const GUARD_OFF: Text = text(
    "ខ្ញុំឈប់មើល chat ឯកជនរបស់អ្នកហើយ។ ចុច /guard បើចង់បើកម្តងទៀត។",
    "I've stopped watching your private chats. Tap /guard to turn it on again.",
);

/// Tells someone about a scam in one of their private chats, or about an app that may be one.
/// `verdict` is a rendered reply.
pub fn guard_warning(name: &str, verdict: &str, only_app: bool, lang: Lang) -> String {
    let name = shown_name(name, lang);
    let title = match lang {
        Lang::Km => format!("ប្រយ័ត្នជាមួយ {name}"),
        Lang::En => format!("Careful with {name}"),
    };
    let why = match only_app {
        true => lang.pick(
            "គេទើបផ្ញើ app Android មកអ្នក។ គណនីដែលត្រូវគេលួច ច្រើនតែផ្ញើ file បែបនេះ។ សូមតេសួរគេសិន មុនពេលដំឡើង។",
            "They just sent you an Android app. Stolen accounts often send files like this. Call them before you install it.",
        ),
        false => lang.pick(
            "គេទើបផ្ញើសារដែលមានសញ្ញាបោកប្រាស់មកអ្នក។ បើជាមិត្តភក្តិ ឬសាច់ញាតិ សូមតេសួរគេសិន ព្រោះគណនីគេអាចត្រូវគេលួច។",
            "They just sent you a message with scam signs. If it's a friend or relative, call them first: their account may be stolen.",
        ),
    };
    format!("🛡 <b>{title}</b>\n{why}\n\n{verdict}")
}

pub const REVIEW_DELETE_BUTTON: Text = text("🗑 លុប", "🗑 Delete");
pub const REVIEW_SAVED: Text = text("បានរក្សាទុក។", "Saved.");
pub const REVIEW_SCAM_BUTTON: Text = text("✅ ជាការបោកប្រាស់", "✅ Scam");
pub const REVIEW_CLEAR_BUTTON: Text = text("❎ មិនមែនបោកប្រាស់ទេ", "❎ Not a scam");
pub const REVIEW_SKIP_BUTTON: Text = text("⏭ រំលង", "⏭ Skip");
pub const REVIEW_EMPTY: Text = text("គ្មានអ្វីត្រូវពិនិត្យទៀតទេ។", "Nothing left to review.");
pub const REVIEW_DUE: Text = text(
    "មានការរាយការណ៍ថ្មីដែលត្រូវពិនិត្យ។ ចុច /review",
    "A reported contact is ready to review. Tap /review",
);
pub const REVIEW_FAILED: Text = text(
    "រក្សាទុកអ្វីដែលអ្នកសម្រេចមិនបានទេ។ សូមសាកម្តងទៀត។",
    "Couldn't save that decision. Please try again.",
);
pub const REPORT_EXPIRED: Text = text(
    "ប៊ូតុងនេះផុតកំណត់ហើយ។ សូមផ្ញើសារនោះមកម្តងទៀត ដើម្បីរាយការណ៍។",
    "This button has expired. Send the message again to report it.",
);
pub const RATE_LIMITED: Text = text(
    "អ្នកផ្ញើមកច្រើនពេកក្នុងពេលខ្លី។ សូមរង់ចាំបន្តិច ហើយសាកម្តងទៀត។",
    "You've sent a lot in a short time. Please wait a little and try again.",
);
const BANK_APP_ADVICE: Text = text(
    "⚠️ មុនបង់លុយ សូមឆែកឈ្មោះអ្នកទទួល និងចំនួនលុយក្នុង app ធនាគាររបស់អ្នកជានិច្ច។",
    "⚠️ Before paying, always check the recipient's name and the amount in your bank app.",
);
/// High risk replies say "don't send money", so their reminder is for people who already did.
const ACTED_ADVICE: Text = text(
    "🆘 បើអ្នកបានបង់លុយ ឬប្រាប់លេខកូដរួចហើយ សូមតេទៅធនាគាររបស់អ្នកភ្លាមៗ តាមលេខក្នុង app ធនាគារ។",
    "🆘 Already paid or shared a code? Call your bank right away, on the number in its app.",
);
const NO_PASSWORD_ADVICE: Text = text(
    "កុំបញ្ចូលលេខសម្ងាត់ ឬលេខកូដ OTP លើគេហទំព័រនេះ។",
    "Don't enter a password or OTP code on this site.",
);
/// For a page the AI suspects.
const PAGE_ADVICE: Text = text(
    "កុំផ្ញើអត្តសញ្ញាណប័ណ្ណ លេខកូដ ឬលុយ តាមទំព័រនេះ។",
    "Don't send ID papers, codes or money through this page.",
);
const LINK_ADVICE: Text = text(
    "កុំបញ្ចូលលេខសម្ងាត់ ឬលេខកូដ OTP តាម link ណាឱ្យសោះ។ បើចង់ឆែកគណនី សូមបើក app ធនាគាររបស់អ្នកដោយផ្ទាល់។",
    "Never enter a password or OTP code through a link. To check your account, open your bank app yourself.",
);
/// Added to "no scam signs" for a link whose page wasn't read to its end.
pub const PAGE_UNREAD: Text = text(
    "ខ្ញុំអានទំព័រនេះមិនបានទាំងស្រុងទេ ដូច្នេះខ្ញុំមិនដឹងច្បាស់ថាវាមានអ្វីខ្លះ។ កុំបញ្ចូលលេខកូដ ឬព័ត៌មានធនាគារនៅទីនោះ។",
    "I couldn't fully read this page, so I can't tell what's on it. Don't enter codes or bank details there.",
);
/// Added under a payment QR on a poster that asks for donations and shows no other sign.
pub const DONATION: Text = text(
    "🙏 បើអ្នកចង់បរិច្ចាគ សូមឆែកឈ្មោះលើ QR សិន ថាពិតជារបស់កន្លែងនោះមែនឬអត់។ បើមិនច្បាស់ សូមសួរទៅកន្លែងនោះផ្ទាល់។",
    "🙏 If you want to donate, first check that the name on the QR really belongs to that place. If you're not sure, ask them directly.",
);
pub const OPENED_FILE: Text = text(
    "🆘 បើអ្នកបានបើកវារួចហើយ៖\n1. ក្នុង Telegram ចូល Settings → Devices ហើយបិទឧបករណ៍ដែលអ្នកមិនស្គាល់។\n2. ប្តូរលេខសម្ងាត់ Two-Step Verification។\n3. ស្កេនកុំព្យូទ័រ ឬទូរស័ព្ទរកមេរោគ ហើយចាកចេញពី app ធនាគារ។\n4. បើគណនីរបស់អ្នកត្រូវគេយកទៅបោកអ្នកដទៃ សូមតេទៅប៉ូលិសជាតិ លេខ 117។",
    "🆘 If you already opened it:\n1. In Telegram, go to Settings → Devices and end any session you don't recognise.\n2. Change your Two-Step Verification password.\n3. Scan your computer or phone for viruses, and log out of your bank app.\n4. If your account was used to scam others, call the National Police on 117.",
);
const WINDOWS_ONLY: Text = text(
    "វាបង្កគ្រោះថ្នាក់បានតែលើកុំព្យូទ័រ Windows ទេ។ បើប្រើទូរស័ព្ទ ឬ Mac គ្រាន់តែលុបវាចោលទៅ។",
    "It can only harm a Windows computer. On a phone or Mac, just delete it.",
);
const WINDOWS_STEPS: Text = text(
    "💻 នៅលើ Windows៖\n1. បិទ Wi-Fi។\n2. លុប file ហើយស្កេនពេញលេញ (Full scan) ក្នុង Windows Security។\n3. ប្រើទូរស័ព្ទ ប្តូរលេខសម្ងាត់ ហើយលុបឧបករណ៍ដែលមិនស្គាល់ ក្នុង Telegram → Settings → Devices។\n4. បើលុយបាត់ តេទៅធនាគារភ្លាម។",
    "💻 On Windows:\n1. Turn off Wi-Fi.\n2. Delete the file and run a Full scan in Windows Security.\n3. On your phone, change your passwords and remove unknown devices in Telegram → Settings → Devices.\n4. Money missing? Call your bank now.",
);
const ANDROID_ONLY: Text = text(
    "វាបង្កគ្រោះថ្នាក់បានតែលើទូរស័ព្ទ Android។ នៅលើ iPhone ឬកុំព្យូទ័រ គ្រាន់តែលុបវាចោល។",
    "It can only harm an Android phone. On an iPhone or computer, just delete it.",
);
const ANDROID_STEPS: Text = text(
    "📱 នៅលើ Android៖\n1. បិទ Wi-Fi និង Mobile data។\n2. លុប app ក្នុង Settings → Apps (បើលុបមិនចេញ បិទ «device admin» របស់វាសិន)។\n3. ប្រើឧបករណ៍ផ្សេង ប្តូរលេខសម្ងាត់ ហើយលុបឧបករណ៍ដែលមិនស្គាល់ ក្នុង Telegram → Settings → Devices។\n4. តេទៅធនាគារ តាមលេខនៅលើកាត។\n5. អាប់ដេត Telegram ពី Google Play។",
    "📱 On Android:\n1. Turn off Wi-Fi and mobile data.\n2. Uninstall the app in Settings → Apps (if it won't, turn off its \"device admin\" first).\n3. From another device, change your passwords and remove unknown devices in Telegram → Settings → Devices.\n4. Call your bank on the number on your card.\n5. Update Telegram from Google Play.",
);
const PROFILE_ONLY: Text = text(
    "វាអាចប៉ះពាល់តែ iPhone ប៉ុណ្ណោះ។ នៅលើ Android ឬកុំព្យូទ័រ គ្រាន់តែលុបវាចោល។",
    "It can only affect an iPhone. On Android or a computer, just delete it.",
);
const PROFILE_STEPS: Text = text(
    "🍎 នៅលើ iPhone៖\n1. ចូល Settings → General → VPN & Device Management ហើយលុប Profile ដែលអ្នកមិនស្គាល់។\n2. លុប app ដែលវាបានដំឡើង ហើយកុំដាក់លុយចូលទៀត។\n3. ប្រើឧបករណ៍ផ្សេង ប្តូរលេខសម្ងាត់ ហើយលុបឧបករណ៍ដែលមិនស្គាល់ ក្នុង Telegram → Settings → Devices។",
    "🍎 On iPhone:\n1. Go to Settings → General → VPN & Device Management and remove any profile you don't recognise.\n2. Delete any app it added, and don't put more money into it.\n3. From another device, change your passwords and remove unknown devices in Telegram → Settings → Devices.",
);
const IPHONE_STEPS: Text = text(
    "🍎 នៅលើ iPhone៖\nFile .apk និង .exe មិនអាចដំឡើងលើ iPhone បានទេ។ គ្រាន់តែលុបវាចោល។\n• បើបានវាយលេខសម្ងាត់ក្នុងទំព័រណាមួយ សូមប្តូរវាភ្លាម។\n• បើបានដំឡើង Profile សូមលុបវាក្នុង Settings → General → VPN & Device Management។",
    "🍎 On iPhone:\n.apk and .exe files can't install on an iPhone. Just delete it.\n• Typed a password into a page? Change it now.\n• Installed a profile? Remove it in Settings → General → VPN & Device Management.",
);
const MAC_STEPS: Text = text(
    "💻 នៅលើ Mac៖\nFile .exe និង .apk មិនអាចដំណើរការលើ Mac បានទេ។ គ្រាន់តែលុបវាចោល។\n• បើបានបើក app Mac ឬវាយលេខសម្ងាត់ Mac សូមលុប app នោះ ហើយប្រើទូរស័ព្ទប្តូរលេខសម្ងាត់។",
    "💻 On Mac:\n.exe and .apk files can't run on a Mac. Just delete it.\n• Opened a Mac app or typed your Mac password? Delete the app and change your passwords from your phone.",
);
const SEND_FILE: Text = text(
    "មិនប្រាកដថាវាជាអ្វី? ផ្ញើ file មកខ្ញុំ។",
    "Not sure what it was? Send me the file.",
);
const APP_MISSING: Text = text(
    "ខ្ញុំមិនអាចឆែក app នោះផ្ទាល់បានទេ។ បើអ្នកមាន file នោះរួចហើយ សូមផ្ញើមកខ្ញុំដោយកុំបើកវា។",
    "I couldn't check the app itself. If you already have the file, send it to me without opening it.",
);
pub const OPENED_PAGE: Text = text(
    "🆘 បើអ្នកបានបើកវារួចហើយ៖\nសំខាន់គឺអ្វីដែលអ្នកបានវាយចូល។\n• បើបានវាយលេខសម្ងាត់ សូមប្តូរវាភ្លាម។\n• បើបានវាយលេខកូដធនាគារ ឬលេខកាត សូមតេទៅធនាគារ។",
    "🆘 If you already opened it:\nOnly what you typed into it matters.\n• Typed a password? Change it now.\n• Typed a bank code or card number? Call your bank.",
);
const CONTACT_UNREPORTED: Text = text(
    "មិនទាន់មាននរណារាយការណ៍លេខនេះមក CheckSen នៅឡើយទេ។ លេខទូរស័ព្ទតែមួយ មិនអាចបង្ហាញថាអ្នកណាជាម្ចាស់ពិតប្រាកដបានទេ។",
    "Nobody has reported this number to CheckSen yet. A phone number alone can't show who's really behind it.",
);
const USERNAME_UNREPORTED: Text = text(
    "មិនទាន់មានអ្នករាយការណ៍ username នេះមក CheckSen ទេ។ Username តែមួយ មើលមិនដឹងថាអ្នកណាជាម្ចាស់ពិតទេ។",
    "Nobody has reported this username to CheckSen yet. A username alone can't show who's really behind it.",
);
const NO_TEXT_SIGNALS: Text = text(
    "មិនឃើញពាក្យដែលអ្នកបោកប្រាស់តែងប្រើទេ តែសូមនៅតែប្រយ័ត្ន។",
    "No words that scammers usually use, but stay careful.",
);
const NO_QR_FOUND: Text = text(
    "រកមិនឃើញ QR ក្នុងរូបនេះទេ។ សូមថតឱ្យច្បាស់ ឱ្យឃើញ QR ទាំងមូល ហើយផ្ញើម្តងទៀត។",
    "I couldn't find a QR code in this image. Take a clear photo of the whole QR and send it again.",
);
const SCREENSHOT_UNREAD: Text = text(
    "ពេលនេះខ្ញុំអានអក្សរក្នុងរូបនេះមិនបានទេ។ សូមចាំបន្តិចទៀតសាកម្តងទៀត ឬចម្លងសារនោះផ្ញើមកជាអក្សរ។",
    "I can't read the text in this image right now. Try again a bit later, or copy the message and send it as text.",
);

/// A common scam in the /scams guide: how it goes, how to spot it, and what to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scam {
    Codes,
    MoveMoney,
    Officials,
    Prize,
    Jobs,
    Shopping,
    Apps,
    Family,
    Telegram,
    Sextortion,
    Links,
    Loans,
    Investment,
}

struct Card {
    title: Text,
    how: Text,
    spot: Text,
    act: Text,
}

const SCAMS_INTRO: Text = text(
    "📚 ល្បិចបោកប្រាស់ដែលជួបញឹកញាប់នៅកម្ពុជា\n👇 ចុចរើសមួយ ដើម្បីដឹងរបៀបសម្គាល់ និងត្រូវធ្វើបែបណា",
    "📚 Scams common in Cambodia\n👇 Tap one to see how to spot it and what to do",
);
// The National Police's Kapea Scams app, launched in August 2026.
const SCAMS_REPORT: Text = text(
    "🚩 រាយការណ៍៖ តេទៅធនាគារតាមលេខក្នុង app ឬនៅលើកាត រួចប្រើ app Kapea Scams របស់នគរបាលជាតិ",
    "🚩 Report one: call your bank on the number in its app or on your card, then use the National Police's Kapea Scams app",
);
const SCAMS_QUIZ: Text = text("🎮 សាកល្បងខ្លួនឯង៖ /quiz", "🎮 Test yourself: /quiz");
const SCAMS_POINTER: Text = text(
    "📚 ល្បិចបោកប្រាស់ដែលជួបញឹកញាប់ និងរបៀបសម្គាល់៖ /scams",
    "📚 Common scams and how to spot them: /scams",
);
const HOW_IT_WORKS: Text = text("📖 របៀបដែលគេបោក៖", "📖 How this scam works:");
// A suspicious message may be honest.
const HOW_IT_USUALLY_GOES: Text = text(
    "📖 បើជាការបោកប្រាស់ គេច្រើនធ្វើបែបនេះ៖",
    "📖 If it's a scam, this is how it usually goes:",
);
pub const SCAMS_BACK_BUTTON: Text = text("◀️ ល្បិចទាំងអស់", "◀️ All scams");
pub const BOT_LINK: &str = "https://t.me/CheckSen_bot";
pub const WARN_BUTTON: Text = text("📣 ប្រាប់គ្រួសារឱ្យប្រយ័ត្ន", "📣 Warn my family");
const WARNING_CHECK: Text = text(
    "🔎 សង្ស័យសារណា ផ្ញើទៅឆែកសិន៖ t.me/CheckSen_bot",
    "🔎 Not sure about a message? Check it first: t.me/CheckSen_bot",
);

const CODES_CARD: Card = Card {
    title: text("🔑 លេខកូដ និង OTP", "🔑 Codes and OTPs"),
    how: text(
        "មានគេបន្លំធ្វើជាធនាគារ Wing Telegram ឬមិត្តភក្តិ ប្រាប់ថាច្រឡំផ្ញើលេខកូដមកអ្នក ឬថាអ្នកត្រូវបញ្ជាក់គណនី រួចសុំឱ្យអ្នកប្រាប់លេខកូដនោះទៅគេវិញ។",
        "Someone posing as a bank, Wing, Telegram or a friend says a code was sent to you by mistake, or that you must confirm your account, and asks you to read the code back.",
    ),
    spot: text(
        "អ្នកណាក៏ដោយដែលសុំលេខកូដ OTP លេខ PIN លេខសម្ងាត់ ឬលេខកូដចូល Telegram។ ធនាគារ និង Telegram ពិតប្រាកដ មិនដែលសុំទេ។",
        "Anyone asking for an OTP, PIN, password or Telegram login code. Real banks and Telegram never ask.",
    ),
    act: text(
        "កុំប្រាប់លេខកូដទៅនរណាមួយឡើយ។ បើប្រាប់រួចហើយ សូមតេទៅធនាគារតាមលេខក្នុង app ហើយក្នុង Telegram ចូល Settings → Devices បិទឧបករណ៍ដែលអ្នកមិនស្គាល់។",
        "Never share a code with anyone. If you already did, call your bank on the number in its app, and in Telegram end unknown sessions in Settings → Devices.",
    ),
};
const MOVE_MONEY_CARD: Card = Card {
    title: text("🏦 តេមកឱ្យ «ផ្ទេរលុយ»", "🏦 \"Move your money\" calls"),
    how: text(
        "មានគេតេមកប្រាប់ថា មកពីធនាគាររបស់អ្នក ធនាគារជាតិ ឬប៉ូលិស។ គេថាគណនីរបស់អ្នកកំពុងត្រូវគេវាយប្រហារ ឬជាប់ពាក់ព័ន្ធនឹងបទល្មើស ដូច្នេះអ្នកត្រូវផ្ទេរលុយទៅគណនីផ្សេងដែលគេឱ្យ ដើម្បីការពារលុយ។",
        "A caller says they're from your bank, the National Bank or the police. Your account is under attack or tied to a crime, so you must move your money to another account they give you, to protect it.",
    ),
    spot: text(
        "គ្មានធនាគារ ឬមន្ត្រីពិតប្រាកដណា ឱ្យអ្នកផ្ទេរលុយទៅគណនីផ្សេងទេ។ ពួកគេច្រើនតែឱ្យអ្នកនៅនិយាយទូរស័ព្ទជាប់ ហើយហាមមិនឱ្យប្រាប់នរណាម្នាក់ឡើយ។",
        "No real bank or official ever asks you to move money to another account. They often keep you on the phone and tell you not to tell anyone.",
    ),
    act: text(
        "បិទទូរស័ព្ទ។ តេទៅធនាគាររបស់អ្នកដោយខ្លួនឯង តាមលេខក្នុង app ឬនៅលើកាត។ កុំផ្ទេរលុយដើម្បី «ការពារ» ឡើយ។",
        "Hang up. Call your bank yourself, on the number in its app or on your card. Never transfer money to \"protect\" it.",
    ),
};
const OFFICIALS_CARD: Card = Card {
    title: text("👮 ប៉ូលិស និងមន្ត្រីក្លែងក្លាយ", "👮 Fake police and officials"),
    how: text(
        "មាននរណាម្នាក់តេ ឬ video call មក ដោយស្លៀកពាក់ជាប៉ូលិស មន្ត្រីតុលាការ ពន្ធដារ ឬគយ។ គេថាឈ្មោះអ្នកជាប់ពាក់ព័ន្ធករណីលាងលុយ ឬគ្រឿងញៀន ឬថាកញ្ចប់ឥវ៉ាន់ដាក់ឈ្មោះអ្នកត្រូវគេរឹបអូស ហើយទារឱ្យបង់លុយពិន័យ ឬ «ប្រាក់កក់» ដើម្បីរួចខ្លួន។",
        "Someone calls or video-calls dressed as police, a court, tax or customs officer. They say your name came up in a money laundering or drug case, or a parcel in your name was seized, and demand a fine or a \"deposit\" to clear you.",
    ),
    spot: text(
        "គំរាមចាប់ខ្លួន ហាមមិនឱ្យប្រាប់អ្នកណា ឱ្យបង់ពិន័យដោយផ្ទេរលុយ ឬ QR និង «មន្ត្រី» ដែលទាក់ទងមកតាម Telegram WhatsApp ឬ video call។",
        "Threats of arrest, demands for secrecy, fines paid by transfer or QR, and \"officers\" who reach you on Telegram, WhatsApp or video calls.",
    ),
    act: text(
        "ប៉ូលិសពិតមិនទារប្រាក់ពិន័យតាមទូរស័ព្ទ ឬ QR ទេ។ ចុចបិទទូរស័ព្ទ ហើយកុំបង់លុយ។ បើមិនប្រាកដ សូមទៅប៉ុស្តិ៍ប៉ូលិសក្បែរផ្ទះដោយផ្ទាល់។",
        "Real police don't collect fines by phone or QR. Hang up and don't pay. If you're unsure, go to your local police post in person.",
    ),
};
const PRIZE_CARD: Card = Card {
    title: text("🎁 រង្វាន់ដែលត្រូវបង់លុយ", "🎁 Prizes that need a fee"),
    how: text(
        "មានសារប្រាប់ថាអ្នកឈ្នះទូរស័ព្ទ ឡាន ឬលុយពីការចាប់រង្វាន់ ដោយច្រើនតែយកឈ្មោះធនាគារ ឬក្រុមហ៊ុនទូរស័ព្ទមកប្រើ។ ដើម្បីទទួលបាន អ្នកត្រូវបង់ថ្លៃសេវា ពន្ធ ឬថ្លៃដឹកជញ្ជូនសិន ឬចូលគណនីតាម link មួយ។",
        "A message says you won a phone, a car or cash in a lucky draw, often in a bank's or a phone company's name. To get it, you must first pay a fee, tax or delivery cost, or log in through a link.",
    ),
    spot: text(
        "អ្នកមិនដែលចូលរួមសោះ ត្រូវបង់លុយមុនទទួលរង្វាន់ ហើយ link នោះមិនមែនជាគេហទំព័ររបស់ក្រុមហ៊ុនផ្ទាល់ទេ។",
        "You never entered, you must pay before you get the prize, and the link isn't the company's own site.",
    ),
    act: text(
        "រង្វាន់ពិត មិនដែលឱ្យបង់លុយ ឬប្រាប់លេខកូដទេ។ កុំបង់លុយ ហើយកុំចុច link។ សូមឆែកមើលលើទំព័រ ឬ app ផ្លូវការរបស់ក្រុមហ៊ុននោះ។",
        "Real prizes never need a fee or a code. Don't pay or click. Check on the company's official page or app.",
    ),
};
const JOBS_CARD: Card = Card {
    title: text(
        "💼 ការងារងាយៗ និងការងារបរទេស",
        "💼 Easy jobs and jobs abroad",
    ),
    how: text(
        "គេថាឱ្យលុយងាយៗ ដោយចុច like វីដេអូ ដាក់ពិន្ទុសណ្ឋាគារ ឬ «ជួយបង្កើនការកម្ម៉ង់»។ ការងារដំបូងៗបានលុយបន្តិច បន្ទាប់មកអ្នកត្រូវដាក់លុយបន្ថែម ដើម្បីបើកការងារធំជាងមុន ហើយដកលុយមិនចេញទេ។ ខ្លះទៀតផ្តល់ការងារប្រាក់ខែខ្ពស់នៅបរទេស ឥតគិតថ្លៃធ្វើដំណើរ តែចុងក្រោយអ្នកដែលទៅធ្វើការត្រូវជាប់ក្នុងទីតាំងបោកប្រាស់ (compound) ហើយត្រូវគេបង្ខំឱ្យធ្វើការ។ ថ្មីៗនេះ ជនឆបោកក្លែងធ្វើជាក្រុមហ៊ុនល្បីៗ ឱ្យសម្ភាសន៍តាម bot ក្នុង Telegram រួចសុំអត្តសញ្ញាណប័ណ្ណ និងឱ្យស្កេន QR បង់លុយ «ផ្ទៀងផ្ទាត់គណនី»។",
        "You're offered easy money for liking videos, rating hotels or \"boosting orders\". The first tasks pay a little, then you must deposit more to unlock bigger ones, and you can't withdraw. Others offer well-paid jobs abroad with free travel, and people end up trapped in scam compounds, forced to work. Lately, scammers pose as well-known companies, hold the interview through a Telegram bot, then ask for your ID and a QR payment to \"verify your account\".",
    ),
    spot: text(
        "ត្រូវបង់លុយដើម្បីធ្វើការ កម្រៃជើងសាដែលត្រូវដាក់លុយសិន អ្នករើសបុគ្គលិកដែលទាក់ទងតែតាម Telegram និងការងារបរទេសដែលគ្មានកិច្ចសន្យាត្រឹមត្រូវ តែចង់បានលិខិតឆ្លងដែនរបស់អ្នក។",
        "Paying to work, commissions that need a deposit first, recruiters who only use Telegram, and jobs abroad with no proper contract that want your passport.",
    ),
    act: text(
        "កុំបង់លុយដើម្បីបានការងារឱ្យសោះ។ ឆែកមើលក្រុមហ៊ុនដោយខ្លួនឯង ប្រាប់គ្រួសារថាអ្នកទៅណា ហើយកុំប្រគល់លិខិតឆ្លងដែនឱ្យអ្នកណា។",
        "Never pay to get a job. Check the company yourself, tell your family where you're going, and never hand over your passport.",
    ),
};
const SHOPPING_CARD: Card = Card {
    title: text(
        "🛍 លក់ Live ហាងក្លែងក្លាយ និង «ផ្ទេរខុសគណនី»",
        "🛍 Live sales, fake shops and \"wrong transfers\"",
    ),
    how: text(
        "ហាងលើ Facebook Live ឬ Page ដែលលក់ថោកៗ យកលុយកក់ហើយបាត់ខ្លួន ឬផ្ញើទំនិញផ្សេងមកឱ្យ។ ឬមានគេប្រាប់ថា ផ្ទេរលុយចូលគណនីអ្នកខុស ហើយសុំឱ្យផ្ទេរឱ្យគេវិញ ពេលខ្លះឱ្យផ្ទេរទៅគណនីផ្សេង ឬផ្ញើវិក្កយបត្រក្លែងក្លាយមក។",
        "A shop on Facebook Live or a page with cheap prices takes a deposit, then disappears or sends something else. Or someone says they paid into your account by mistake and asks you to send it back, sometimes to a different account, or with a fake receipt.",
    ),
    spot: text(
        "តម្លៃថោកជ្រុល Page ទើបបង្កើតថ្មី ទាល់តែបង់មុន ហើយបង្ខំឱ្យបង់ពេលកំពុង Live។ ចំពោះ «ផ្ទេរខុស» តាមពិតលុយនោះមិនមានក្នុង app ធនាគាររបស់អ្នកទេ ឬគេចង់ឱ្យផ្ទេរទៅគណនីផ្សេង។",
        "Prices far too low, new pages, pay-first only, and pressure to pay during the live. For a \"wrong transfer\", the money isn't really in your bank app, or they want it sent to another account.",
    ),
    act: text(
        "បើអាច សូមបង់លុយពេលទទួលទំនិញ ហើយឆែកឈ្មោះក្នុង app ធនាគារមុននឹងបង់។ បើមានគេថាផ្ទេរលុយខុស សូមឆែកក្នុង app ធនាគាររបស់អ្នកផ្ទាល់ ហើយទុកឱ្យធនាគារជាអ្នកដោះស្រាយផ្ទេរលុយសងវិញ។",
        "Pay on delivery when you can, and check the name in your bank app before you pay. If someone says they paid you by mistake, check your own bank app, and let your bank handle any refund.",
    ),
};
const APPS_CARD: Card = Card {
    title: text("📲 App និង file ពី link", "📲 Apps and files from a link"),
    how: text(
        "គេផ្ញើ file .apk, file ផ្សេង ឬ link ឱ្យ «update» app ធនាគារ ពន្ធ អគ្គិសនី ឬដឹកជញ្ជូន។ ពេលដំឡើងរួច វាអានលេខកូដ SMS ហើយបញ្ជាទូរស័ព្ទអ្នក ដើម្បីដកលុយអស់ពីគណនី។",
        "You're sent an .apk or another file, or a link to \"update\" a bank, tax, electricity or delivery app. Once installed, it reads your SMS codes and controls your phone to empty your account.",
    ),
    spot: text(
        "App ដែលផ្ញើតាម chat ឬពីគេហទំព័រក្រៅពី Google Play ឬ App Store និង app ដែលសុំសិទ្ធិ Accessibility ឬ SMS។",
        "Apps sent in a chat or from sites other than Google Play or the App Store, and apps that ask for Accessibility or SMS access.",
    ),
    act: text(
        "ដំឡើង app តែពី Google Play ឬ App Store ប៉ុណ្ណោះ។ ផ្ញើ file ឱ្យ CheckSen ឆែកសិន មុនបើក។ បើបានដំឡើងរួចហើយ សូមបិទអ៊ីនធឺណិត ហើយតេទៅធនាគារ។",
        "Only install apps from Google Play or the App Store. Send the file to CheckSen before you open it. If you installed one, turn off the internet and call your bank.",
    ),
};
const FAMILY_CARD: Card = Card {
    title: text(
        "👪 សាច់ញាតិ ឬមិត្តភក្តិសុំខ្ចីលុយ",
        "👪 Family or friends asking to borrow",
    ),
    how: text(
        "សារពី «លេខថ្មី» ប្រាប់ថាជាកូន សាច់ញាតិ ឬមិត្តភក្តិរបស់អ្នក។ ឬគណនី Telegram ឬ Facebook របស់មិត្តភក្តិដែលត្រូវគេលួច សុំខ្ចីលុយបន្ទាន់ ហើយច្រើនតែផ្ញើ KHQR ឈ្មោះអ្នកផ្សេង។",
        "A message from a \"new number\" says it's your child, relative or friend. Or a friend's hacked Telegram or Facebook asks to borrow money urgently, often with a KHQR in someone else's name.",
    ),
    spot: text(
        "លេខថ្មី មូលហេតុបន្ទាន់ គ្មានពេលនិយាយទូរស័ព្ទ ហើយ QR បង់ទៅឈ្មោះដែលមិនមែនជាឈ្មោះគេ។",
        "A new number, an urgent reason, no time to talk on the phone, and a QR that pays a name that isn't theirs.",
    ),
    act: text(
        "តេទៅគេតាមលេខចាស់ដែលអ្នកមាន ឬសួររឿងដែលមានតែគេទេដែលដឹង។ កុំបង់ ទាល់តែបាននិយាយជាមួយគេផ្ទាល់។",
        "Call them on the old number you already have, or ask something only they would know. Don't pay until you've spoken to them.",
    ),
};
const TELEGRAM_CARD: Card = Card {
    title: text("✈️ ការលួចគណនី Telegram", "✈️ Telegram account theft"),
    how: text(
        "គណនីមិត្តភក្តិដែលត្រូវគេលួច ផ្ញើ link មកឱ្យជួយបោះឆ្នោតឱ្យក្មួយ ឬបើកយកកាដូ។ ទំព័រនោះសុំលេខទូរស័ព្ទ និងលេខកូដ ឱ្យស្កេន QR ឬឱ្យចុចយល់ព្រមចូលគណនី។ បើធ្វើតាម គេនឹងចូលគណនីរបស់អ្នកបាន ហើយដើរសុំលុយពីមិត្តភក្តិរបស់អ្នក។",
        "A friend whose account was stolen sends a link to vote for their niece or claim a gift. The page asks for your phone number and a code, a QR scan, or a tap to approve a login. That lets them into your account, and they ask your friends for money.",
    ),
    spot: text(
        "រាល់ការបោះឆ្នោត កាដូ ឬ «ការផ្ទៀងផ្ទាត់» ណាដែលសុំលេខកូដ Telegram ឱ្យស្កេន QR ឬឱ្យចុចយល់ព្រមចូលគណនី។",
        "Any vote, gift or \"verification\" that needs a Telegram code, a QR scan or a login approval.",
    ),
    act: text(
        "កុំស្កេន ឬចុចយល់ព្រមឱ្យសោះ។ បើជ្រុលជាធ្វើហើយ សូមចូល Settings → Devices រួចផ្តាច់ឧបករណ៍ដែលអ្នកមិនស្គាល់ចោល បើក Two-Step Verification ហើយប្រាប់មិត្តភក្តិថា គណនីរបស់អ្នកត្រូវគេលួចហើយ។",
        "Don't scan or approve. If you already did, end unknown sessions in Settings → Devices, turn on Two-Step Verification, and tell your friends your account was stolen.",
    ),
};
const SEXTORTION_CARD: Card = Card {
    title: text(
        "🔒 ការគំរាមចែកចាយរូបឯកជន",
        "🔒 Threats to share private photos",
    ),
    how: text(
        "នរណាម្នាក់ដែលអ្នកស្គាល់តាមអនឡាញ បបួលអ្នកឱ្យ video call ឬផ្ញើរូបឯកជន រួចគំរាមផ្ញើវាទៅគ្រួសារ និងមិត្តភក្តិរបស់អ្នក បើអ្នកមិនបង់លុយ។",
        "Someone you met online gets you to video-chat or send private photos, then threatens to send them to your family and friends unless you pay.",
    ),
    spot: text(
        "មិត្តអនឡាញថ្មី ដែលប្រញាប់ចង់ video call ឬសុំរូបឯកជន រួចទាមទារលុយ។",
        "A new online friend who rushes to video calls or private photos, then demands money.",
    ),
    act: text(
        "កុំបង់លុយ ព្រោះបង់ហើយគេនឹងទាមទារថែមទៀត។ ឈប់ឆ្លើយតប ទុក screenshot បិទ (block) គណនីនោះ ហើយរាយការណ៍ក្នុង app នោះ និងទៅប៉ូលិស។ នេះមិនមែនជាកំហុសរបស់អ្នកទេ។",
        "Don't pay: paying only brings more demands. Stop replying, keep screenshots, block them, and report the account in that app and to the police. It's not your fault.",
    ),
};
const LINKS_CARD: Card = Card {
    title: text("🔗 Link និងគេហទំព័រក្លែងក្លាយ", "🔗 Fake links and websites"),
    how: text(
        "គេផ្ញើ link ដែលមើលទៅដូចគេហទំព័រធនាគារ ក្រុមហ៊ុន ឬស្ថាប័នរដ្ឋ។ បើអ្នកវាយលេខសម្ងាត់ ឬលេខកាតចូលក្នុងនោះ គេនឹងយកទៅដកលុយ ឬយកគណនីរបស់អ្នក។",
        "You're sent a link that looks like a bank, company or government site. If you type a password or card number there, the scammer uses it to take your money or your account.",
    ),
    spot: text(
        "អាសយដ្ឋានខុសអក្សរបន្តិច ឬមានពាក្យបន្ថែម ហើយសារជំរុញឱ្យអ្នកចុចភ្លាមៗ។",
        "The address has a letter changed or an extra word, and the message pushes you to tap right away.",
    ),
    act: text(
        "កុំចុច link ក្នុងសារ។ បើក app ឬវាយអាសយដ្ឋានផ្លូវការដោយខ្លួនឯង។ បើបានវាយលេខសម្ងាត់រួចហើយ ប្តូរភ្លាម ហើយតេទៅធនាគារ។",
        "Don't tap links in messages. Open the app, or type the official address yourself. If you already typed a password, change it now and call your bank.",
    ),
};
const LOANS_CARD: Card = Card {
    title: text("💸 កម្ចីអនឡាញ", "💸 Online loans"),
    how: text(
        "គេផ្តល់កម្ចីលឿន មិនបាច់មានអ្នកធានា រួចឱ្យបង់ថ្លៃសេវា ឬប្រាក់កក់មុន។ បង់ហើយ គេសុំថែមទៀត ឬបាត់ខ្លួន។ ខ្លះយករូបអត្តសញ្ញាណប័ណ្ណ ឬរូបផ្ទាល់ខ្លួនទៅគំរាម។",
        "You're offered a fast loan with no guarantor, then told to pay a fee or deposit first. Once you pay, they ask for more or disappear. Some use your ID card or private photos to threaten you.",
    ),
    spot: text(
        "សុំលុយមុនពេលឱ្យខ្ចី ឬសុំរូបផ្ទាល់ខ្លួន ហើយនិយាយគ្នាតែតាម Telegram ឬ Facebook។",
        "They want money before the loan, or private photos, and only talk on Telegram or Facebook.",
    ),
    act: text(
        "កុំបង់លុយមុន ហើយកុំផ្ញើអត្តសញ្ញាណប័ណ្ណ ឬរូបផ្ទាល់ខ្លួន។ ចង់ខ្ចីលុយ សូមទៅសាខាធនាគារ ឬគ្រឹះស្ថានមីក្រូហិរញ្ញវត្ថុដោយផ្ទាល់។",
        "Don't pay first, and don't send your ID card or private photos. To borrow, go to a bank or microfinance branch yourself.",
    ),
};
const INVESTMENT_CARD: Card = Card {
    title: text("📈 វិនិយោគចំណេញខ្ពស់", "📈 High-return investments"),
    how: text(
        "គេសន្យាថាចំណេញច្រើនក្នុងពេលខ្លី តាម crypto ឬការជួញដូរ។ ដំបូងគេឱ្យដកលុយបានបន្តិច ដើម្បីឱ្យអ្នកជឿ។ ពេលដាក់លុយច្រើន ដកមិនបានវិញទេ។",
        "You're promised big, quick profits from crypto or trading. At first you can take out a little, so you trust them. Once you put in more, you can't get it back.",
    ),
    spot: text(
        "ធានាថាចំណេញ ជំរុញឱ្យដាក់លុយថែម ហើយសុំឱ្យបង់ពន្ធ ឬថ្លៃសេវា មុនឱ្យដកលុយ។",
        "Guaranteed profit, pressure to add more, and a tax or fee before you can withdraw.",
    ),
    act: text(
        "កុំផ្ទេរលុយថែម ទោះគេថាត្រូវបង់ដើម្បីដកលុយក៏ដោយ។ ទុក screenshot ហើយប្រាប់ធនាគារ និងប៉ូលិស។",
        "Don't send more, even if they say it unlocks your money. Keep screenshots, and tell your bank and the police.",
    ),
};

impl Scam {
    pub const ALL: [Self; 13] = [
        Self::Codes,
        Self::MoveMoney,
        Self::Officials,
        Self::Prize,
        Self::Jobs,
        Self::Shopping,
        Self::Apps,
        Self::Family,
        Self::Telegram,
        Self::Sextortion,
        Self::Links,
        Self::Loans,
        Self::Investment,
    ];

    fn card(self) -> &'static Card {
        match self {
            Self::Codes => &CODES_CARD,
            Self::MoveMoney => &MOVE_MONEY_CARD,
            Self::Officials => &OFFICIALS_CARD,
            Self::Prize => &PRIZE_CARD,
            Self::Jobs => &JOBS_CARD,
            Self::Shopping => &SHOPPING_CARD,
            Self::Apps => &APPS_CARD,
            Self::Family => &FAMILY_CARD,
            Self::Telegram => &TELEGRAM_CARD,
            Self::Sextortion => &SEXTORTION_CARD,
            Self::Links => &LINKS_CARD,
            Self::Loans => &LOANS_CARD,
            Self::Investment => &INVESTMENT_CARD,
        }
    }

    pub fn button(self, lang: Lang) -> &'static str {
        self.card().title.get(lang)
    }

    /// The card that tells the same story as the check's warning.
    fn matching(check: &Check, all: &[Check]) -> Option<Self> {
        let category = scam_category(check)?;
        let headline = top_signal(check, decide(check));
        if headline == Some(Signal::FaceScan) {
            return None;
        }
        let rule = headline
            .filter(|signal| rule_category(*signal).is_some())
            .or_else(|| leading_rule(check).map(|(signal, _)| signal));
        // The headline is about a fee then, and the official's story isn't.
        if rule == Some(Signal::AuthorityThreat) && check.signals.contains(&Signal::UpfrontFee) {
            return None;
        }
        let card = match (rule, headline) {
            (Some(rule), Some(Signal::Model { category, .. })) => {
                Self::told_by_rule(rule).filter(|card| Self::told_by_model(category) == Some(*card))
            }
            (Some(rule), _) => Self::told_by_rule(rule),
            (None, _) => Self::told_by_model(category),
        };
        // Its story is about a link, so one must be there.
        card.filter(|card| *card != Self::Links || all.iter().any(is_flagged_link))
    }

    fn told_by_rule(rule: Signal) -> Option<Self> {
        match rule {
            // Their category's card tells a different story.
            Signal::PayToVerify
            | Signal::RemoteAccess
            | Signal::AccountRental
            | Signal::FakeDocument
            | Signal::WrongTransfer
            | Signal::PasteCommand
            | Signal::Extortion => None,
            Signal::ReturnTransfer => Some(Self::Shopping),
            _ => rule_category(rule).and_then(Self::of),
        }
    }

    fn told_by_model(category: ScamCategory) -> Option<Self> {
        match category {
            ScamCategory::Mule | ScamCategory::Extortion => None,
            _ => Self::of(category),
        }
    }

    /// The card to warn others with after one of the checks in `all`, when the guide has one that fits.
    pub fn for_check(check: &Check, all: &[Check]) -> Option<Self> {
        Self::matching(check, all).or_else(|| match check.subject {
            Subject::File(_) => Some(Self::Apps),
            Subject::Link(_) if check.signals.iter().any(spreads_malware) => Some(Self::Apps),
            Subject::Link(_) => Some(Self::Links),
            _ => None,
        })
    }

    /// The guide's card for a kind of scam, when it has one.
    pub fn of(category: ScamCategory) -> Option<Self> {
        Some(match category {
            ScamCategory::Otp => Self::Codes,
            ScamCategory::Account => Self::Links,
            ScamCategory::Mule => Self::MoveMoney,
            ScamCategory::Authority => Self::Officials,
            ScamCategory::Prize => Self::Prize,
            ScamCategory::Job | ScamCategory::Recruitment => Self::Jobs,
            ScamCategory::Shop => Self::Shopping,
            ScamCategory::Malware => Self::Apps,
            ScamCategory::Family => Self::Family,
            ScamCategory::Telegram => Self::Telegram,
            ScamCategory::Extortion => Self::Sextortion,
            ScamCategory::Loan => Self::Loans,
            ScamCategory::Investment => Self::Investment,
            ScamCategory::Charity
            | ScamCategory::Gambling
            | ScamCategory::OtherScam
            | ScamCategory::None => return None,
        })
    }

    /// The name AI cites the card by.
    fn id(self) -> &'static str {
        match self {
            Self::Codes => "codes",
            Self::MoveMoney => "move_money",
            Self::Officials => "officials",
            Self::Prize => "prize",
            Self::Jobs => "jobs",
            Self::Shopping => "shopping",
            Self::Apps => "apps",
            Self::Family => "family",
            Self::Telegram => "telegram",
            Self::Sextortion => "sextortion",
            Self::Links => "links",
            Self::Loans => "loans",
            Self::Investment => "investment",
        }
    }

    /// What the card says to do.
    pub fn advice(self, lang: Lang) -> &'static str {
        self.card().act.get(lang)
    }

    /// The card as plain text, ending with where to report.
    pub fn steps(self, lang: Lang) -> String {
        self.page(&SCAMS_REPORT, lang)
    }

    /// The card as plain text to send to someone else, ending with where to check a message.
    pub fn warning(self, lang: Lang) -> String {
        self.page(&WARNING_CHECK, lang)
    }

    /// What "Warn my family" writes for someone to send in their own name.
    pub fn alert(self, lang: Lang) -> String {
        let card = self.card();
        let careful = lang.pick("⚠️ ប្រយ័ត្នល្បិចបោកនេះ៖", "⚠️ Watch out for this scam:");
        format!(
            "{careful} {}\n\n👉 {}",
            card.title.get(lang),
            card.act.get(lang)
        )
    }

    fn page(self, last: &Text, lang: Lang) -> String {
        let card = self.card();
        let (how, spot, act) = match lang {
            Lang::Km => ("🎭 របៀបដែលគេបោក", "🔎 សញ្ញាសម្គាល់", "👉 អ្វីដែលត្រូវធ្វើ"),
            Lang::En => ("🎭 How it goes", "🔎 How to spot it", "👉 What to do"),
        };
        format!(
            "{}\n\n{how}\n{}\n\n{spot}\n{}\n\n{act}\n{}\n\n{}",
            card.title.get(lang),
            card.how.get(lang),
            card.spot.get(lang),
            card.act.get(lang),
            last.get(lang)
        )
    }
}

fn is_flagged_link(check: &Check) -> bool {
    matches!(check.subject, Subject::Link(_))
        && check.signals.iter().any(|signal| signal.weight() > 0.0)
}

/// A link that downloads a program or is listed for malware.
fn spreads_malware(signal: &Signal) -> bool {
    matches!(
        signal,
        Signal::DownloadsProgram(_)
            | Signal::KnownMalwareLink
            | Signal::KnownBadSite(Threat::Malware | Threat::UnwantedSoftware)
    )
}

pub const OWN_PAGE: Text = text(
    "📣 នេះជាសាររបស់ CheckSen ផ្ទាល់ សម្រាប់ចែកឱ្យគ្រួសារ និងមិត្តភក្តិ។ បើមានសារ link ឬ file ណាដែលអ្នកសង្ស័យ ផ្ញើមកខ្ញុំឆែកបាន។",
    "📣 This is CheckSen's own message, made to share with family and friends. If you're not sure about a message, link or file, send it to me to check.",
);

pub const OWN_ANSWER: Text = text(
    "នេះជាចម្លើយរបស់ខ្ញុំ។ ចង់ឱ្យខ្ញុំឆែកសារណាមួយ សូមឆ្លើយតបទៅសារនោះ ហើយវាយ @CheckSen_bot។",
    "That's my own answer. To have a message checked, reply to that message with @CheckSen_bot.",
);

/// For words typed under the bot's answer that have no signs. They may be a stranger's.
pub const NEW_WORDS_UNKNOWN: Text = text(
    "បើមើលតែពាក្យទាំងនេះ ខ្ញុំមិនអាចប្រាប់អ្វីបានទេ។ បើមានគេផ្ញើមកអ្នក សូមផ្ញើសារទាំងមូលរបស់គេបន្តមកខ្ញុំ។",
    "I can't tell anything from these words alone. If someone sent them to you, forward me their whole message.",
);
pub const AI_IS_DOWN: Text = text(
    "ពេលនេះ AI មិនអាចឆែកបានទេ។ សូមសាកម្តងទៀតពេលក្រោយ។",
    "The AI can't check right now. Please try again later.",
);

pub fn new_words_unknown(ai_is_down: bool, lang: Lang) -> String {
    let words = NEW_WORDS_UNKNOWN.get(lang);
    match ai_is_down {
        true => format!("{words}\n\n{}", AI_IS_DOWN.get(lang)),
        false => words.to_owned(),
    }
}

/// What the bot writes that people pass on; a new shared text belongs here too.
fn own_pages() -> impl Iterator<Item = String> {
    [Lang::Km, Lang::En].into_iter().flat_map(|lang| {
        Scam::ALL
            .into_iter()
            .flat_map(move |scam| {
                let alert = scam.alert(lang);
                // Telegram puts the link above the words.
                let sent = format!("{BOT_LINK}\n{alert}");
                [scam.warning(lang), scam.steps(lang), alert, sent]
            })
            .chain(quiz::pages(lang))
    })
}

/// Built once, since every group message is looked up.
static OWN_PAGES: LazyLock<HashSet<String>> = LazyLock::new(|| own_pages().collect());

/// Only an unchanged page counts, so nobody can hide a scam by adding to one.
pub fn is_own_page(text: &str) -> bool {
    OWN_PAGES.contains(text.trim())
}

/// The /scams list, as plain text; its buttons open each card.
pub fn scams_guide(lang: Lang) -> String {
    format!(
        "{}\n{}\n{}",
        SCAMS_INTRO.get(lang),
        SCAMS_QUIZ.get(lang),
        SCAMS_REPORT.get(lang)
    )
}

pub fn forgotten(removed: u64, lang: Lang) -> String {
    match lang {
        Lang::Km => {
            format!(
                "ខ្ញុំបានលុបរបាយការណ៍របស់អ្នកចំនួន {removed} យោបល់ ឬសារដែលអ្នកបានចែករំលែក ការភ្ជាប់គ្រួសារ និងភាសាដែលរក្សាទុកហើយ។"
            )
        }
        Lang::En => format!(
            "Deleted {removed} of your reports, any suggestion or message you shared, your family links, and your saved language."
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    HighRisk,
    Suspicious,
    NoKnownSignals,
    CantTell,
}

impl Level {
    /// The name stored with feedback.
    pub fn name(self) -> &'static str {
        match self {
            Self::HighRisk => "high_risk",
            Self::Suspicious => "suspicious",
            Self::NoKnownSignals => "no_known_signals",
            Self::CantTell => "cant_tell",
        }
    }

    fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::HighRisk => lang.pick("🔴 ហានិភ័យខ្ពស់", "🔴 High risk"),
            Self::Suspicious => lang.pick("🟠 គួរឱ្យសង្ស័យ", "🟠 Suspicious"),
            Self::NoKnownSignals => {
                lang.pick("⚪ មិនទាន់រកឃើញសញ្ញាបោកប្រាស់ទេ", "⚪ No scam signs found yet")
            }
            Self::CantTell => lang.pick("❔ មិនអាចពិនិត្យបាន", "❔ Can't check"),
        }
    }

    /// Files are checked for viruses and dangerous content, not for a scammer's words.
    fn label_for(self, subject: &Subject, lang: Lang) -> &'static str {
        match (self, subject) {
            (Self::NoKnownSignals, Subject::File(_)) => lang.pick(
                "⚪ មិនទាន់រកឃើញសញ្ញាគ្រោះថ្នាក់ទេ",
                "⚪ No signs of danger found yet",
            ),
            (Self::CantTell, Subject::File(_)) => lang.pick(
                "❔ មើលខាងក្នុង file នេះមិនបានទេ",
                "❔ Couldn't look inside this file",
            ),
            _ => self.label(lang),
        }
    }
}

/// Why nothing inside a file was seen, if so.
fn unread(subject: &Subject) -> Option<Unread> {
    match subject {
        Subject::File(file) => file.unread.filter(|why| why.hides_all()),
        _ => None,
    }
}

pub fn decide(check: &Check) -> Level {
    let total = |guesses: bool| -> f32 {
        let guess = |signal: &Signal| matches!(signal, Signal::Model { cited: false, .. });
        let counted = check.signals.iter().filter(|&s| guesses || !guess(s));
        counted.map(|signal| signal.weight()).sum()
    };
    if check.signals.iter().any(|signal| signal.is_hard()) || total(false) > 0.8 {
        Level::HighRisk
    } else if total(true) >= 0.4 {
        Level::Suspicious
    } else if matches!(check.subject, Subject::Unreadable) || unread(&check.subject).is_some() {
        Level::CantTell
    } else {
        Level::NoKnownSignals
    }
}

pub fn screenshot_unread(lang: Lang) -> String {
    format!(
        "{}\n{}\n\n{}",
        Level::CantTell.label(lang),
        SCREENSHOT_UNREAD.get(lang),
        BANK_APP_ADVICE.get(lang)
    )
}

pub fn no_qr_found(lang: Lang) -> String {
    format!(
        "{}\n{}\n\n{}",
        Level::CantTell.label(lang),
        NO_QR_FOUND.get(lang),
        BANK_APP_ADVICE.get(lang)
    )
}

/// A step of a slow check, listed in the status message while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Download,
    Scan,
    FindQr,
    ReadText,
    Listen,
    CheckLinks,
}

impl Step {
    fn name(self, lang: Lang) -> &'static str {
        match self {
            Self::Download => lang.pick("ទាញយក file", "Download the file"),
            Self::Scan => lang.pick("ស្កេនរកមេរោគ", "Scan for viruses"),
            Self::FindQr => lang.pick("រក QR ក្នុងរូប", "Look for a QR code"),
            Self::ReadText => lang.pick("អានអក្សរក្នុងរូប", "Read the text in the image"),
            Self::Listen => lang.pick("ស្តាប់សារសំឡេង", "Listen to the voice message"),
            Self::CheckLinks => lang.pick("ឆែក link ក្នុង file", "Check the links inside"),
        }
    }
}

/// Telegram HTML: the steps done so far, and the one running now.
pub fn progress(done: &[Step], current: Step, lang: Lang) -> String {
    let mut lines = vec![format!(
        "<b>{}</b>",
        lang.pick("🔍 កំពុងពិនិត្យ…", "🔍 Checking…")
    )];
    lines.extend(done.iter().map(|step| format!("✅ {}", step.name(lang))));
    lines.push(format!("⏳ {}…", current.name(lang)));
    lines.join("\n")
}

/// Who a forwarded message came from and what kind of message it is.
#[derive(Debug, Default, Clone, Copy)]
pub struct About<'a> {
    pub forwarded_from: Option<&'a str>,
    pub kind: Option<MessageKind>,
    /// The owner of the official channel it was forwarded from.
    pub official: Option<&'static str>,
    /// An institution the message names, whose official contact is known.
    pub names: Option<&'static Official>,
    /// The institution whose official number the message gives.
    pub number_of: Option<&'static Official>,
    /// What a voice message said, so a mishearing can be spotted.
    pub heard: Option<&'a str>,
    /// A payment QR on a poster that only asks for donations.
    pub donation: bool,
    /// Someone asked for this check, so its details may explain the scam.
    pub asked: bool,
    /// The app a page offers couldn't be had.
    pub app_missing: bool,
}

/// The kind of scam a flagged check looks like, for the weekly numbers. Rules win over the
/// model, since they are reviewed.
pub fn scam_category(check: &Check) -> Option<ScamCategory> {
    if !matches!(decide(check), Level::HighRisk | Level::Suspicious) {
        return None;
    }
    let model = check.signals.iter().find_map(|signal| match signal {
        Signal::Model { category, .. } => Some(*category),
        _ => None,
    });
    leading_rule(check)
        .map(|(_, category)| category)
        .or(model)
        .filter(|category| *category != ScamCategory::None)
}

/// The heaviest signal that says what kind of scam it is.
fn leading_rule(check: &Check) -> Option<(Signal, ScamCategory)> {
    check
        .signals
        .iter()
        .filter(|signal| !is_only_the_tax(check, **signal))
        .filter_map(|signal| Some((*signal, rule_category(*signal)?)))
        .max_by(|a, b| a.0.weight().total_cmp(&b.0.weight()))
}

/// "Pay the tax first" also sounds like an official, but the bait says which scam it is.
fn is_only_the_tax(check: &Check, signal: Signal) -> bool {
    let is_bait = |signal: &Signal| {
        matches!(
            signal,
            Signal::PrizeBait
                | Signal::LoanBait
                | Signal::JobBait
                | Signal::PayToVerifyForWork
                | Signal::FakeHiring
                | Signal::HiringFee
                | Signal::InvestmentBait
        )
    };
    signal == Signal::AuthorityThreat && check.signals.iter().any(is_bait)
}

fn rule_category(signal: Signal) -> Option<ScamCategory> {
    Some(match signal {
        Signal::OtpRequest | Signal::EverydayCode | Signal::ForwardsCalls => ScamCategory::Otp,
        Signal::LoanBait => ScamCategory::Loan,
        Signal::JobBait | Signal::PayToVerifyForWork | Signal::FakeHiring | Signal::HiringFee => {
            ScamCategory::Job
        }
        Signal::PrizeBait | Signal::FakeAid => ScamCategory::Prize,
        Signal::AccountThreat => ScamCategory::Account,
        Signal::AuthorityThreat | Signal::HandOverCash => ScamCategory::Authority,
        Signal::InvestmentBait => ScamCategory::Investment,
        Signal::AccountRental | Signal::MoveMoneyOut | Signal::ReturnTransfer => ScamCategory::Mule,
        Signal::FamilyImpersonation => ScamCategory::Family,
        Signal::TelegramTakeover
        | Signal::TelegramLogin
        | Signal::VoteLure
        | Signal::GroupMovedBait
        | Signal::BotAccess => ScamCategory::Telegram,
        Signal::IdPhotoRequest => ScamCategory::Loan,
        Signal::RemoteAccess
        | Signal::PayToVerify
        | Signal::CardOnPhone
        | Signal::PaidProtection
        | Signal::LinksDevice => ScamCategory::Account,
        Signal::MalwareFile
        | Signal::PasteCommand
        | Signal::InstallFromLink
        | Signal::PastTheWarning
        | Signal::FakeTelegramUpdate => ScamCategory::Malware,
        Signal::DonationRequest => ScamCategory::Charity,
        Signal::GamblingBait => ScamCategory::Gambling,
        Signal::Extortion => ScamCategory::Extortion,
        Signal::RecruitmentBait => ScamCategory::Recruitment,
        Signal::ShopBait | Signal::WrongTransfer | Signal::SupplierOrder => ScamCategory::Shop,
        Signal::FakeDocument => ScamCategory::Authority,
        Signal::RecoveryScam
        | Signal::BankNewsBait
        | Signal::ScanToReceive
        | Signal::RomanceBait => ScamCategory::OtherScam,
        _ => return None,
    })
}

/// A week (or any span) of checks, counted without any message.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub checks: i64,
    pub high_risk: i64,
    pub suspicious: i64,
    /// The most common kinds of scam, most first.
    pub top: Vec<(ScamCategory, i64)>,
}

pub const WEEKLY_TITLE: Text = text("ប្រចាំសប្តាហ៍", "last week");
pub const STATS_TITLE: Text = text("ក្នុងរយៈពេល ៧ ថ្ងៃចុងក្រោយ", "in the last 7 days");

/// The numbers as plain text, for the alert channel (`WEEKLY_TITLE`) and `/stats` (`STATS_TITLE`).
pub fn weekly_post(
    title: &Text,
    from: &str,
    to: &str,
    totals: &Totals,
    bot: &str,
    lang: Lang,
) -> String {
    let title = title.get(lang);
    let n = |count: i64| match lang {
        Lang::Km => khmer_digits(count),
        Lang::En => count.to_string(),
    };
    let top: Vec<String> = totals
        .top
        .iter()
        .map(|(category, count)| format!("{} ({})", category_name(*category, lang), n(*count)))
        .collect();
    let mut post = match lang {
        Lang::Km => format!(
            "📊 CheckSen {title} ({from} ដល់ {to})\n• បានឆែក {} ដង\n• 🔴 ហានិភ័យខ្ពស់ {} · 🟠 គួរឱ្យសង្ស័យ {}",
            n(totals.checks),
            n(totals.high_risk),
            n(totals.suspicious)
        ),
        Lang::En => format!(
            "📊 CheckSen {title} ({from} to {to})\n• {} checks\n• 🔴 {} high risk · 🟠 {} suspicious",
            n(totals.checks),
            n(totals.high_risk),
            n(totals.suspicious)
        ),
    };
    if !top.is_empty() {
        post.push_str(&match lang {
            Lang::Km => format!("\n\nការបោកប្រាស់ដែលឃើញច្រើនជាងគេ៖ {}", top.join(" · ")),
            Lang::En => format!("\n\nSeen most: {}", top.join(" · ")),
        });
    }
    post.push_str(&match lang {
        Lang::Km => format!("\n\n👉 មុនចុច link ឬបង់ប្រាក់ ផ្ញើវាមក @{bot} ឆែកសិន។"),
        Lang::En => format!("\n\n👉 Before you click or pay, send it to @{bot} to check first."),
    });
    post
}

/// The check a reply leads with: the most severe one.
pub fn lead(checks: &[Check]) -> Option<&Check> {
    checks
        .iter()
        .min_by_key(|check| std::cmp::Reverse(severity(decide(check))))
}

const HEARD_CHARS: usize = 300;

/// Telegram HTML: the verdict, one line on what it is, one action, then the details folded away.
/// What the bot couldn't check in a file stays outside the fold.
pub fn render(checks: &[Check], about: About, lang: Lang) -> String {
    let Some(lead) = lead(checks) else {
        return escape(&no_qr_found(lang));
    };
    let level = decide(lead);
    let top = top_signal(lead, level);
    let summary = summary(lead, level, top, lang);
    let action = action(lead, level, about.kind, lang).filter(|action| {
        !summary
            .as_deref()
            .is_some_and(|summary| summary.contains(action.as_str()))
    });
    let contact = contact_line(about, level, lang);
    let heard = about.heard;
    let asked = about.asked;
    let app_missing = about.app_missing;
    let donation = about.donation && level == Level::NoKnownSignals;
    let about = about_line(about, lang);

    let mut lines = vec![format!(
        "<b>{}</b>",
        escape(level.label_for(&lead.subject, lang))
    )];
    let lead_file = match &lead.subject {
        Subject::File(file) => Some(file),
        _ => None,
    };
    if lead_file.is_none()
        && let Some(about) = &about
    {
        lines.push(escape(about));
    }
    // A link found inside a file isn't one the person can see, so say which it is.
    if let Subject::Link(link) = &lead.subject
        && link.in_file
    {
        lines.push(format!(
            "🔗 {} {}",
            escape(lang.pick("Link ក្នុង file៖", "Link inside the file:")),
            escape(&defang(&link.host))
        ));
    }
    let files = checks
        .iter()
        .filter(|check| matches!(check.subject, Subject::File(_)))
        .count();
    if let Some(file) = lead_file
        && files > 1
    {
        lines.push(format!("📎 {}", escape(&file_name(&file.name))));
    }
    if let Some(summary) = &summary {
        lines.push(escape(summary));
    }
    if let Some(file) = lead_file {
        lines.extend(
            file_notes(file, summary.as_deref(), lang)
                .iter()
                .map(|note| escape(note)),
        );
    }
    if let Some(action) = &action {
        lines.push(format!("👉 {}", escape(action)));
    }
    if app_missing && level != Level::HighRisk {
        lines.push(escape(APP_MISSING.get(lang)));
    }
    if let Some(contact) = &contact {
        lines.push(escape(contact));
    }
    if let Some(note) = page_note(checks, level, lang) {
        lines.push(escape(note));
    }
    if donation {
        lines.push(escape(DONATION.get(lang)));
    }
    // Inline only where paying is still the decision; under "don't send money" it would read
    // as if paying were still an option.
    let paying_decision = level == Level::Suspicious && !matches!(lead.subject, Subject::File(_))
        || checks.iter().any(about_qr);
    if paying_decision {
        lines.push(String::new());
        lines.push(escape(BANK_APP_ADVICE.get(lang)));
    }

    let mut details: Vec<String> = Vec::new();
    let lead_first =
        std::iter::once(lead).chain(checks.iter().filter(|check| !std::ptr::eq(*check, lead)));
    for check in lead_first {
        let is_lead = std::ptr::eq(check, lead);
        let section = detail_section(
            check,
            checks.len() > 1,
            is_lead.then_some(top).flatten(),
            is_lead.then_some((summary.as_deref(), about.as_deref())),
            lang,
        );
        if !section.is_empty() && !details.contains(&section) {
            details.push(section);
        }
    }
    let link_advice = LINK_ADVICE.get(lang);
    let has_links = checks
        .iter()
        .any(|check| matches!(check.subject, Subject::Link(_)));
    if has_links && action.as_deref() != Some(link_advice) {
        details.push(link_advice.to_owned());
    }
    // Files have nothing to do with paying, so they get no bank-app reminder.
    let only_files = checks
        .iter()
        .all(|check| matches!(check.subject, Subject::File(_)));
    if !paying_decision && !only_files {
        let reminder = match level {
            Level::HighRisk => ACTED_ADVICE.get(lang),
            _ => BANK_APP_ADVICE.get(lang),
        };
        // A fold holding only the reminder isn't worth a tap, so it is shown inline instead.
        if details.is_empty() {
            lines.push(String::new());
            lines.push(escape(reminder));
        } else {
            details.push(reminder.to_owned());
        }
    }
    if asked
        && !only_files
        && let Some(scam) = Scam::matching(lead, checks)
    {
        let prefix = match level {
            Level::HighRisk => HOW_IT_WORKS,
            _ => HOW_IT_USUALLY_GOES,
        };
        details.push(format!(
            "{} {}",
            prefix.get(lang),
            scam.card().how.get(lang)
        ));
    }
    // Only in a fold that is there anyway, so the reply's first lines stay as they are.
    if !details.is_empty() && !only_files && matches!(level, Level::HighRisk | Level::Suspicious) {
        details.push(SCAMS_POINTER.get(lang).to_owned());
    }
    if let Some(heard) = heard {
        let excerpt: String = heard.chars().take(HEARD_CHARS).collect();
        let more = if heard.chars().count() > HEARD_CHARS {
            "…"
        } else {
            ""
        };
        let heading = lang.pick("🎙 ខ្ញុំបានឮ៖", "🎙 What I heard:");
        details.insert(0, format!("{heading}\n{}{more}", inert(&excerpt)));
    }
    let mut fold = Vec::new();
    let risky_file = checks.iter().find_map(|check| match &check.subject {
        Subject::File(info) if matches!(decide(check), Level::HighRisk | Level::Suspicious) => {
            Some(info)
        }
        _ => None,
    });
    if let Some(info) = risky_file {
        fold.push(opened_steps(info, lang));
    }
    if !details.is_empty() {
        let heading = lang.pick("ℹ️ ព័ត៌មានលម្អិត", "ℹ️ Details");
        fold.push(format!("{heading}\n{}", details.join("\n\n")));
    }
    if !fold.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "{}{}{}",
            FOLD.0,
            escape(&fold.join("\n\n")),
            FOLD.1
        ));
    }
    lines.join("\n")
}

/// `render` under its preface, without the explanation if that wouldn't fit one message.
pub fn reply(preface: Option<&str>, checks: &[Check], about: About, lang: Lang) -> String {
    let whole = |about| {
        let verdict = render(checks, about, lang);
        match preface {
            Some(preface) => format!("{}\n\n{verdict}", escape(preface)),
            None => verdict,
        }
    };
    let reply = whole(about);
    if about.asked && shown_utf16(&reply) > MAX_MESSAGE_UTF16 {
        return whole(About {
            asked: false,
            ..about
        });
    }
    reply
}

/// A verdict for inline mode: the level, one line on why, one action and the reminder.
pub struct Short {
    pub title: String,
    pub description: String,
    /// Telegram HTML.
    pub text: String,
}

/// Inline results are posted into other chats, so they never show a QR's payee or amount.
pub fn short(checks: &[Check], lang: Lang) -> Option<Short> {
    let lead = lead(checks)?;
    let level = decide(lead);
    let line = match (top_signal(lead, level), &lead.subject) {
        (Some(signal), _) => reason_for(lead, signal, lang),
        (None, Subject::Khqr(_)) => QR_IN_CHAT.get(lang).to_owned(),
        (None, _) => summary(lead, level, None, lang).unwrap_or_default(),
    };
    let action = match (&lead.subject, level) {
        (Subject::Khqr(_), Level::NoKnownSignals) => None,
        _ => action(lead, level, None, lang),
    };
    let reminder = match level {
        Level::HighRisk => ACTED_ADVICE.get(lang),
        _ => BANK_APP_ADVICE.get(lang),
    };
    let title = level.label_for(&lead.subject, lang).to_owned();
    let mut lines = vec![format!("<b>{}</b>", escape(&title)), escape(&line)];
    if let Some(action) = action {
        lines.push(format!("👉 {}", escape(&action)));
    }
    lines.push(String::new());
    lines.push(escape(reminder));
    Some(Short {
        title,
        description: line,
        text: lines.join("\n"),
    })
}

/// A reported contact shown to a reviewer, as Telegram HTML.
pub fn review_item(indicator: &Indicator, reporters: i64, lang: Lang) -> String {
    let (km, en) = indicator_name(indicator.kind);
    let value = escape(&inert(&indicator.value));
    match lang {
        Lang::Km => format!(
            "មានមនុស្ស {} នាក់ បានរាយការណ៍ថា{km}នេះជាការបោកប្រាស់៖\n<code>{value}</code>\n\nនេះជាការបោកប្រាស់មែនទេ?",
            khmer_digits(reporters)
        ),
        Lang::En => format!(
            "{reporters} people reported this {en} as a scam:\n<code>{value}</code>\n\nIs it a scam?"
        ),
    }
}

/// A shared message shown to a reviewer, as Telegram HTML, with what CheckSen said about it.
/// Leaves room for the header in Telegram's 4,096-character limit, which counts UTF-16 units.
const MAX_SHARED_UTF16: usize = 3_500;

fn shorten_utf16(text: &str, max: usize) -> String {
    if text.encode_utf16().count() <= max {
        return text.to_owned();
    }
    let mut used = 1;
    let mut out: String = text
        .chars()
        .take_while(|c| {
            used += c.len_utf16();
            used <= max
        })
        .collect();
    out.push('…');
    out
}

pub fn shared_item(text: Option<&str>, level: &str, signals: &[String], lang: Lang) -> String {
    let said = match signals {
        [] => escape(level),
        _ => format!("{} · {}", escape(level), escape(&signals.join(", "))),
    };
    let header = match lang {
        Lang::Km => format!("សារដែលមានគេចែករំលែក។ CheckSen បានឆ្លើយ៖ <code>{said}</code>"),
        Lang::En => format!("A message someone shared. CheckSen said: <code>{said}</code>"),
    };
    match text {
        Some(text) => format!(
            "{header}\n\n<blockquote expandable>{}</blockquote>\n\n{}",
            escape(&shorten_utf16(&inert(text), MAX_SHARED_UTF16)),
            lang.pick("នេះជាការបោកប្រាស់មែនទេ?", "Is it a scam?")
        ),
        None => header,
    }
}

/// What a reviewer decided, as Telegram HTML.
pub fn reviewed(indicator: &Indicator, scam: bool, lang: Lang) -> String {
    let value = escape(&inert(&indicator.value));
    let decision = match (scam, lang) {
        (true, Lang::Km) => "✅ បានបញ្ជាក់ថាជាការបោកប្រាស់៖",
        (true, Lang::En) => "✅ Confirmed as a scam:",
        (false, Lang::Km) => "❎ បានសម្គាល់ថាមិនមែនជាការបោកប្រាស់៖",
        (false, Lang::En) => "❎ Marked as not a scam:",
    };
    format!("{decision} <code>{value}</code>")
}

const FOLD: (&str, &str) = ("<blockquote expandable>", "</blockquote>");
/// Telegram's limit for one message, after its tags and entities are read.
const MAX_MESSAGE_UTF16: usize = 4_096;

/// Drops the longest details of a rendered reply, never its verdict or reminder, until it fits
/// one message. None when even that is too long.
pub fn fit(html: &str) -> Option<String> {
    let mut fitted = html.to_owned();
    if let Some((verdict, fold)) = html.split_once(FOLD.0) {
        let mut details: Vec<&str> = fold.trim_end_matches(FOLD.1).split("\n\n").collect();
        while !fits(&fitted)
            && let Some(longest) = (0..details.len())
                .filter(|&at| !is_reminder(details[at]))
                .max_by_key(|&at| details[at].len())
        {
            details.remove(longest);
            fitted = format!("{verdict}{}{}{}", FOLD.0, details.join("\n\n"), FOLD.1);
        }
    }
    fits(&fitted).then_some(fitted)
}

pub fn fits(html: &str) -> bool {
    shown_utf16(html) <= MAX_MESSAGE_UTF16
}

fn is_reminder(html: &str) -> bool {
    [ACTED_ADVICE, BANK_APP_ADVICE].iter().any(|advice| {
        [advice.km, advice.en]
            .map(escape)
            .contains(&html.to_owned())
    })
}

/// Text is escaped, so every `<` starts a tag.
fn shown_utf16(html: &str) -> usize {
    let mut tag = false;
    let text: String = html
        .chars()
        .filter(|c| {
            let shown = !tag && *c != '<';
            tag = !shown && *c != '>';
            shown
        })
        .collect();
    let text = text.replace("&lt;", "<").replace("&gt;", ">");
    text.replace("&amp;", "&").encode_utf16().count()
}

pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn severity(level: Level) -> u8 {
    match level {
        Level::HighRisk => 3,
        Level::Suspicious => 2,
        Level::CantTell => 1,
        Level::NoKnownSignals => 0,
    }
}

/// Urgency alone is common in honest promotions, so it is only explained next to other signs.
fn shown_signals(check: &Check, level: Level) -> Vec<Signal> {
    check
        .signals
        .iter()
        .copied()
        .filter(|&signal| !(signal == Signal::Urgency && level == Level::NoKnownSignals))
        .collect()
}

fn top_signal(check: &Check, level: Level) -> Option<Signal> {
    let shown = shown_signals(check, level);
    let strongest = shown
        .iter()
        .copied()
        .filter(|signal| signal.weight() > 0.0 && !is_only_the_tax(check, *signal))
        .reduce(|best, signal| {
            if signal.weight() > best.weight() {
                signal
            } else {
                best
            }
        });
    match level {
        Level::NoKnownSignals => None,
        Level::CantTell => strongest.or(shown.first().copied()),
        _ => strongest,
    }
}

/// The program inside an archive that a lookup is about, when the archive itself wasn't flagged.
fn flagged_inside(file: &FileInfo, signal: Signal) -> Option<&str> {
    let packed = file.scans.packed.as_ref()?;
    let count = |seen: Option<VirusTotal>| match seen {
        Some(VirusTotal::Seen { malicious, .. }) => Some(malicious),
        _ => None,
    };
    let inside_only = match signal {
        Signal::KnownMalware(Detector::VirusTotal(engines)) => {
            count(packed.virustotal) == Some(engines)
                && count(file.scans.virustotal) != Some(engines)
        }
        Signal::KnownMalware(Detector::MalwareBazaar) => {
            packed.malwarebazaar == Some(true) && file.scans.malwarebazaar != Some(true)
        }
        _ => false,
    };
    inside_only.then(|| packed.name.rsplit(['/', '\\']).next().unwrap_or_default())
}

fn inside_reason(signal: Signal, name: &str, lang: Lang) -> String {
    let name = file_name(name);
    match (signal, lang) {
        (Signal::KnownMalware(Detector::VirusTotal(engines)), Lang::Km) => format!(
            "Antivirus ចំនួន {} បានសម្គាល់ app មួយក្នុង file នេះថាជាមេរោគ៖ {name}",
            khmer_digits(engines.into())
        ),
        (Signal::KnownMalware(Detector::VirusTotal(engines)), Lang::En) => {
            format!("{engines} antivirus programs flag a program inside this file: {name}")
        }
        (_, Lang::Km) => {
            format!("MalwareBazaar ដែលជាបញ្ជីមេរោគសាធារណៈ បានកត់ត្រា app មួយក្នុង file នេះថាជាមេរោគ៖ {name}")
        }
        (_, Lang::En) => {
            format!(
                "MalwareBazaar, a public list of malware, lists a program inside this file: {name}"
            )
        }
    }
}

/// `None` for a file with nothing found, since the level says it all.
fn summary(check: &Check, level: Level, top: Option<Signal>, lang: Lang) -> Option<String> {
    if let Some(signal) = top {
        let inside = match &check.subject {
            Subject::File(file) => flagged_inside(file, signal),
            _ => None,
        };
        return Some(match inside {
            Some(name) => inside_reason(signal, name, lang),
            None => reason_for(check, signal, lang),
        });
    }
    Some(match &check.subject {
        Subject::Khqr(payee) => {
            let mut line = format!(
                "{} {}",
                lang.pick("QR នេះបង់ទៅ៖", "This QR pays:"),
                inert(&payee.merchant_name)
            );
            if let Some(amount) = amount(payee) {
                line.push_str(&format!(" · {amount}"));
            }
            line
        }
        Subject::Link(link) => link_summary(link, lang),
        Subject::File(_) => return None,
        Subject::Text if level == Level::NoKnownSignals => NO_TEXT_SIGNALS.get(lang).to_owned(),
        Subject::Text | Subject::Unreadable => Level::CantTell.label(lang).to_owned(),
        Subject::Contact(IndicatorKind::TelegramUsername) => {
            USERNAME_UNREPORTED.get(lang).to_owned()
        }
        Subject::Contact(_) => CONTACT_UNREPORTED.get(lang).to_owned(),
    })
}

fn page_note(checks: &[Check], level: Level, lang: Lang) -> Option<&'static str> {
    let unread = |check: &Check| matches!(&check.subject, Subject::Link(link) if link.unread);
    (level == Level::NoKnownSignals && checks.iter().any(unread)).then(|| PAGE_UNREAD.get(lang))
}

fn link_summary(link: &LinkInfo, lang: Lang) -> String {
    let host = defang(link.redirected_to.as_deref().unwrap_or(&link.host));
    let mut parts = match link.site {
        Some(site) if site.kind == Kind::Hosting => vec![
            host,
            format!("{} {}", lang.pick("បង្កើតលើ", "built on"), site.name),
        ],
        Some(site) if site.kind == Kind::Shortener => {
            vec![site.name.to_owned(), kind_name(site.kind, lang).to_owned()]
        }
        Some(site) if site.kind == Kind::Government => vec![
            host,
            lang.pick("គេហទំព័ររដ្ឋាភិបាលកម្ពុជា", "Cambodian government site")
                .to_owned(),
        ],
        Some(site) => vec![
            site_name(site, lang).to_owned(),
            lang.pick("គេហទំព័រផ្លូវការ", "official site").to_owned(),
        ],
        None => vec![
            host,
            lang.pick("មិនមែនជាគេហទំព័រល្បី", "not a well-known site")
                .to_owned(),
        ],
    };
    if let Some(age) = link.age_days.map(|days| age(days, lang)) {
        parts.push(age);
    }
    parts.join(" · ")
}

fn action(check: &Check, level: Level, kind: Option<MessageKind>, lang: Lang) -> Option<String> {
    let text = match (&check.subject, level) {
        (Subject::File(file), Level::CantTell) if file.unread == Some(Unread::Locked) => lang
            .pick(
                "កុំបើកវា បើគេផ្ញើលេខសម្ងាត់មកក្នុងសារជាមួយគ្នា។ សូមទូរស័ព្ទទៅសួរអ្នកផ្ញើសិន តាមលេខដែលអ្នកស្គាល់។",
                "Don't open it if the password came in the same message. Call the sender on a number you know first.",
            ),
        (Subject::File(_), Level::CantTell | Level::NoKnownSignals) => lang.pick(
            "ទោះមកពីអ្នកស្គាល់ក៏ដោយ សូមតេសួរគេសិន មុនបើក ព្រោះគណនីរបស់គេអាចត្រូវគេលួច។",
            "Even from someone you know, call them to check before opening it. Their account may be hacked.",
        ),
        (_, Level::CantTell) => return None,
        (Subject::File(_), Level::HighRisk) => lang.pick(
            "កុំបើក ឬដំឡើង file នេះ ហើយលុបវាចោល។",
            "Don't open or install this file. Delete it.",
        ),
        (Subject::File(_), Level::Suspicious) => lang.pick(
            "កុំបើក file នេះ បើអ្នកមិនស្គាល់អ្នកផ្ញើ ឬមិនទាន់បានសួរគេផ្ទាល់។",
            "Don't open it unless you know the sender and have asked them directly.",
        ),
        (Subject::Unreadable, Level::HighRisk)
            if check.signals.contains(&Signal::TelegramLogin) =>
        {
            lang.pick(
                "កុំស្កេនវាក្នុង Telegram ឱ្យសោះ។ បើជ្រុលជាស្កេនហើយ សូមចូល Settings → Devices ហើយផ្តាច់ឧបករណ៍ណាដែលអ្នកមិនស្គាល់ចោល។",
                "Don't scan it in Telegram. If you already did, open Settings → Devices and end any session you don't know.",
            )
        }
        (Subject::Khqr(_) | Subject::Unreadable, Level::HighRisk) => {
            lang.pick("កុំបង់ប្រាក់តាម QR នេះ។", "Don't pay with this QR.")
        }
        (Subject::Link(_), Level::HighRisk) => lang.pick(
            "កុំបើក link នេះ ហើយកុំបញ្ចូលព័ត៌មានអ្វីទាំងអស់។",
            "Don't open this link or enter anything on it.",
        ),
        (_, Level::HighRisk) => lang.pick(
            "កុំឆ្លើយតប កុំប្រាប់លេខកូដ ហើយកុំផ្ទេរលុយ។",
            "Don't reply, don't share any code, and don't send money.",
        ),
        (Subject::Khqr(_) | Subject::Unreadable, Level::Suspicious) => lang.pick(
            "សូមសួរអ្នកលក់បញ្ជាក់ពីគណនីរបស់គេសិន មុនពេលបង់ប្រាក់។",
            "Ask the seller to confirm their account before you pay.",
        ),
        (Subject::Link(_), Level::Suspicious) => {
            let suspected = |signal: &Signal| matches!(signal, Signal::Model { .. });
            if !check.signals.iter().any(suspected) {
                NO_PASSWORD_ADVICE.get(lang)
            } else if check.signals.contains(&Signal::PasswordPage) {
                return Some(format!(
                    "{} {}",
                    PAGE_ADVICE.get(lang),
                    NO_PASSWORD_ADVICE.get(lang)
                ));
            } else {
                PAGE_ADVICE.get(lang)
            }
        }
        (_, Level::Suspicious) => lang.pick(
            "សូមឆែកតាមលេខ ឬ app ផ្លូវការសិន មុនពេលធ្វើតាមសារនេះ។",
            "Check through an official number or app before you do what it asks.",
        ),
        (Subject::Khqr(_), Level::NoKnownSignals) => lang.pick(
            "ឈ្មោះលើ QR អាចក្លែងបាន។ ពេលស្កេន សូមមើលឈ្មោះម្ចាស់គណនីក្នុង app ធនាគារ។ បើ QR ដាក់ឈ្មោះអ្នកផ្ទាល់ តែគេឱ្យអ្នកបង់លុយ នោះជាការបោកប្រាស់ហើយ។",
            "The name in a QR can be faked. When you scan it, check the account owner's name in your bank app. If the QR has your own name but someone tells you to pay, it's a scam.",
        ),
        (Subject::Link(link), Level::NoKnownSignals) => {
            return link
                .site
                .and_then(|site| site_note(site, lang))
                .or_else(|| kind_tip(kind, lang).map(str::to_owned))
                .or_else(|| Some(LINK_ADVICE.get(lang).to_owned()));
        }
        (Subject::Text | Subject::Unreadable, Level::NoKnownSignals) => {
            return kind_tip(kind, lang).map(str::to_owned);
        }
        (Subject::Contact(_), Level::NoKnownSignals) => lang.pick(
            "បើគេប្រាប់ថាមកពីធនាគារ ឬក្រុមហ៊ុន សូមតេទៅលេខដែលមានក្នុង app ឬគេហទំព័រផ្លូវការរបស់គេវិញ។",
            "If they say they're from a bank or company, call the number in its official app or website instead.",
        ),
    };
    Some(text.to_owned())
}

/// The one thing to remember for a kind of message that scammers often copy.
fn kind_tip(kind: Option<MessageKind>, lang: Lang) -> Option<&'static str> {
    let (km, en) = match kind? {
        MessageKind::JobAd => (
            "ការងារពិត មិនដែលឱ្យបង់ថ្លៃមុនទេ។ បើគេសុំលុយ ឬលិខិតឆ្លងដែនរបស់អ្នក សូមកុំធ្វើតាម។",
            "Real jobs never ask you to pay first. If they ask for money or your passport, don't go ahead.",
        ),
        MessageKind::LoanOffer => (
            "កម្ចីពិត មិនដែលឱ្យបង់ថ្លៃមុន ទើបបើកលុយឱ្យទេ។",
            "Real lenders never ask for a fee before they pay out the loan.",
        ),
        MessageKind::Prize => (
            "រង្វាន់ពិត មិនដែលឱ្យបង់ថ្លៃ ឬប្រាប់លេខកូដ ដើម្បីទទួលទេ។",
            "Real prizes never need a fee or a code to claim.",
        ),
        MessageKind::Investment => (
            "គ្មានការវិនិយោគណា អាចធានាថាចំណេញបានទេ។ សូមប្រយ័ត្ន មុនពេលដាក់លុយ។",
            "No real investment can promise a profit. Be careful before you put money in.",
        ),
        MessageKind::MoneyRequest => (
            "សូមតេទៅម្ចាស់ផ្ទាល់ ដើម្បីបញ្ជាក់ មុនពេលផ្ទេរលុយ។",
            "Call the person directly to confirm before you send any money.",
        ),
        MessageKind::ForSale => (
            "កុំទាន់បង់ប្រាក់កក់ បើអ្នកមិនទាន់ច្បាស់ថាគេជាអ្នកលក់ពិតប្រាកដទេ។",
            "Don't pay a deposit until you're sure the seller is real.",
        ),
        MessageKind::Promotion
        | MessageKind::News
        | MessageKind::Notice
        | MessageKind::Personal
        | MessageKind::Other => return None,
    };
    Some(lang.pick(km, en))
}

/// Whom to contact to check, from the institution's own website; or, when the message gives that
/// number, whose it is. Never that a number is unofficial: the list is too short to know.
fn contact_line(about: About, level: Level, lang: Lang) -> Option<String> {
    if let Some(owner) = about.number_of {
        let (km, en) = owner.reach;
        return Some(match lang {
            Lang::Km => format!("📞 នេះជា{km} របស់ {} ដែលមាននៅលើគេហទំព័ររបស់គេផ្ទាល់។", owner.name),
            Lang::En => format!(
                "📞 This is {}'s {en}, as listed on its own website.",
                owner.name
            ),
        });
    }
    let named = about
        .names
        .filter(|_| matches!(level, Level::HighRisk | Level::Suspicious))?;
    Some(how_to_reach(named, lang))
}

fn how_to_reach(official: &Official, lang: Lang) -> String {
    let (km, en) = official.reach;
    let name = official.name;
    match lang {
        Lang::Km => format!("📞 បើចង់ឆែក សូមទាក់ទង {name}៖ {km} (ពីគេហទំព័ររបស់ {name} ផ្ទាល់)។"),
        Lang::En => format!("📞 To check, contact {name}: {en} (from {name}'s own website)."),
    }
}

fn about_line(about: About, lang: Lang) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(kind) = about.kind.and_then(|kind| kind_label(kind, lang)) {
        parts.push(kind.to_owned());
    }
    if let Some(owner) = about.official {
        parts.push(match lang {
            Lang::Km => format!("forward ពី channel ផ្លូវការរបស់ {owner}"),
            Lang::En => format!("forwarded from {owner}'s official channel"),
        });
    } else if let Some(name) = about
        .forwarded_from
        .map(|name| match about.asked {
            true => inert(name),
            false => inert(&without_number(name)),
        })
        .filter(|name| !name.trim().is_empty())
    {
        parts.push(format!(
            "{} {name}",
            lang.pick("forward ពី", "forwarded from")
        ));
    }
    if parts.is_empty() {
        return None;
    }
    let line = parts.join(" · ");
    let mut chars = line.chars();
    Some(match (lang, chars.next()) {
        (Lang::En, Some(first)) => first.to_uppercase().chain(chars).collect(),
        _ => line,
    })
}

fn kind_label(kind: MessageKind, lang: Lang) -> Option<&'static str> {
    let (km, en) = match kind {
        MessageKind::Promotion => (
            "ការផ្សព្វផ្សាយ ឬប្រូម៉ូសិនរបស់ហាង",
            "a promotion or ad from a business",
        ),
        MessageKind::News => ("ព័ត៌មាន ឬការព្រមាន", "news or a public warning"),
        MessageKind::Notice => ("សេចក្តីជូនដំណឹងពីធនាគារ ឬក្រុមហ៊ុន", "a notice from a bank or company"),
        MessageKind::Personal => ("សារធម្មតារវាងមនុស្ស", "a personal message"),
        MessageKind::JobAd => ("ការផ្សាយជ្រើសរើសការងារ", "a job ad"),
        MessageKind::LoanOffer => ("ការផ្តល់កម្ចី", "a loan offer"),
        MessageKind::ForSale => ("ការលក់ទំនិញ ឬសេវា", "something for sale"),
        MessageKind::Prize => ("ការប្រកាសរង្វាន់ ឬការចាប់រង្វាន់", "a prize or giveaway"),
        MessageKind::Investment => ("ការអញ្ជើញឱ្យវិនិយោគ", "an investment offer"),
        MessageKind::MoneyRequest => ("ការសុំឱ្យផ្ទេរប្រាក់", "a request for money"),
        MessageKind::Other => return None,
    };
    Some(lang.pick(km, en))
}

fn detail_section(
    check: &Check,
    labeled: bool,
    skip: Option<Signal>,
    // For the check the reply is about: its summary, and where the message came from.
    lead: Option<(Option<&str>, Option<&str>)>,
    lang: Lang,
) -> String {
    let is_lead = lead.is_some();
    let level = decide(check);
    let mut lines = Vec::new();
    // Sections are named by what they are; a second level is shown only for another check that
    // found something, so a plain link inside a warning doesn't read like the bot changed its mind.
    if labeled {
        let name = subject_name(&check.subject, lang);
        lines.push(match level {
            Level::HighRisk | Level::Suspicious if !is_lead => {
                format!("{name} · {}", level.label_for(&check.subject, lang))
            }
            _ => name.to_owned(),
        });
    }
    // A file's card already shows its scan results and an app's powers, and its real type when it leads.
    let on_card = |signal: &Signal| match (&check.subject, signal) {
        (
            Subject::File(_),
            Signal::KnownMalware(_) | Signal::FlaggedByFewEngines(_) | Signal::AppPower(_),
        ) => true,
        (Subject::File(file), Signal::DangerousFile(kind)) => is_lead && file.real == Some(*kind),
        (Subject::File(file), Signal::ProgramInArchive) => {
            is_lead && skip.is_some_and(|top| flagged_inside(file, top).is_some())
        }
        _ => false,
    };
    lines.extend(
        shown_signals(check, level)
            .into_iter()
            .filter(|&signal| Some(signal) != skip)
            .filter(|signal| !on_card(signal))
            .map(|signal| reason_for(check, signal, lang)),
    );
    match &check.subject {
        Subject::Khqr(payee) => lines.push(render_payee(payee, lang)),
        Subject::Link(link) => {
            let rendered = render_link(link, lang);
            // The link inside a file is already named at the top of the reply.
            match rendered.split_once('\n') {
                Some((_, rest)) if is_lead && link.in_file => lines.push(rest.to_owned()),
                None if is_lead && link.in_file => {}
                _ => lines.push(rendered),
            }
            if !is_lead && let Some(note) = link.site.and_then(|site| site_note(site, lang)) {
                lines.push(note);
            }
        }
        Subject::File(file) => {
            let (summary, about) = lead.unwrap_or_default();
            lines.push(file_card(file, summary, about, lang));
            if !is_lead {
                lines.extend(file_notes(file, None, lang));
            }
        }
        Subject::Text | Subject::Contact(_) | Subject::Unreadable => {}
    }
    if lines.len() == usize::from(labeled) {
        return String::new();
    }
    lines.join("\n")
}

/// What a page says counts on its link's check, so the reason must not blame the message.
fn reason_for(check: &Check, signal: Signal, lang: Lang) -> String {
    if !matches!(check.subject, Subject::Link(_)) {
        return reason(signal, lang);
    }
    match signal {
        Signal::Model { category, .. } => {
            let category = category_name(category, lang);
            match lang {
                Lang::Km => format!("AI គិតថាទំព័រនេះមើលទៅដូចជា{category}។"),
                Lang::En => format!("The AI thinks this page looks like {category}."),
            }
        }
        _ if ASKS.contains(&signal) || signal == Signal::TelegramTakeover => reason(signal, lang)
            .replace("សារនេះ", "ទំព័រនេះ")
            .replace("This message", "This page"),
        _ => reason(signal, lang),
    }
}

fn reason(signal: Signal, lang: Lang) -> String {
    let (km, en) = match signal {
        Signal::NotKhqr => (
            "QR នេះមិនមែនជា KHQR ឬ link ទេ។ ពេលនេះ CheckSen ឆែកបានតែ KHQR និង link ប៉ុណ្ណោះ។",
            "This QR isn't a KHQR or a link. For now CheckSen can only check KHQR codes and links.",
        ),
        Signal::TelegramLogin => (
            "QR នេះសម្រាប់ចូលគណនី Telegram មិនមែនសម្រាប់បង់ប្រាក់ ឬផ្ទៀងផ្ទាត់អ្វីទេ។ បើអ្នកស្កេនវាក្នុង Telegram អ្នកដែលបង្កើត QR នេះអាចចូលគណនីរបស់អ្នកបាន។",
            "This QR is for logging in to Telegram, not for paying or verifying anything. If you scan it in Telegram, whoever made it can get into your account.",
        ),
        Signal::IdPhotoRequest => (
            "សារនេះសុំរូបថតអត្តសញ្ញាណប័ណ្ណ ឬរូបអ្នកកាន់អត្តសញ្ញាណប័ណ្ណ ដើម្បីខ្ចីលុយ។ អ្នកឱ្យខ្ចីលុយក្លែងក្លាយ យករូបទាំងនេះទៅគំរាមគេ។ សូមផ្តល់ឯកសារនៅសាខាផ្ទាល់ ឬក្នុង app ផ្លូវការរបស់អ្នកឱ្យខ្ចីប៉ុណ្ណោះ។",
            "This message asks for photos of your ID, or of you holding it, to get a loan. Fake lenders use these photos to threaten people. Only give documents at a branch or in the lender's official app.",
        ),
        Signal::VoteLure => (
            "សារនេះប្រាប់ឱ្យអ្នកចុច link ដើម្បីបោះឆ្នោត។ ទំព័របោះឆ្នោតក្លែងក្លាយ សុំលេខទូរស័ព្ទ និងលេខកូដ Telegram ដើម្បីលួចគណនីរបស់អ្នក។ កុំបញ្ចូលលេខកូដឱ្យសោះ ហើយសូមទូរស័ព្ទទៅសួរអ្នកផ្ញើសិន។",
            "This message asks you to vote through a link. Fake voting pages ask for your phone number and Telegram code to steal your account. Don't enter a code, and call the sender first.",
        ),
        Signal::PasteCommand => (
            "គេប្រាប់ឱ្យអ្នកចម្លងពាក្យបញ្ជាទៅដាក់ក្នុងកុំព្យូទ័រ។ មេរោគមួយចំនួនប្រើវិធីនេះ ដើម្បីបញ្ឆោតឱ្យអ្នកដំឡើងវាដោយខ្លួនឯង។ គ្មានការផ្ទៀងផ្ទាត់ពិតប្រាកដណាធ្វើបែបនេះទេ។",
            "This tells you to paste a command into your computer. That's how some viruses get you to install them yourself. No real verification works this way.",
        ),
        Signal::RemoteAccess => (
            "សារនេះប្រាប់ឱ្យអ្នកដំឡើង app បញ្ជាពីចម្ងាយ ឬ share screen ហើយនិយាយពីរឿងធនាគារ ឬលុយកាក់។ គេអាចមើលឃើញលេខកូដ ហើយផ្ទេរលុយរបស់អ្នកបាន។ ធនាគារពិតប្រាកដ មិនដែលសុំបែបនេះទេ។",
            "This message asks you to install a remote-control app or share your screen, and mentions your bank or money. They could see your codes and move your money. Real banks never ask for this.",
        ),
        Signal::ChecksumInvalid => (
            "QR នេះអាចត្រូវគេកែ ឬខូច (លេខផ្ទៀងផ្ទាត់មិនត្រូវ)។ កុំបង់ប្រាក់តាម QR នេះ។",
            "This QR may have been edited or damaged (its check digits don't match). Don't pay with this QR.",
        ),
        Signal::DuplicateTag => (
            "QR នេះមានព័ត៌មានជាន់គ្នា ដែលអាចមកពីការកែបន្លំ។ កុំបង់ប្រាក់តាម QR នេះ។",
            "This QR has overlapping details, which can come from tampering. Don't pay with this QR.",
        ),
        Signal::Malformed => (
            "QR នេះមើលទៅដូច KHQR តែទម្រង់មិនត្រឹមត្រូវ។",
            "This QR looks like a KHQR, but its format is wrong.",
        ),
        Signal::Expired => (
            "QR នេះប្រើបានតែម្តង ហើយផុតកំណត់ហើយ។ សូមសុំ QR ថ្មីពីអ្នកលក់។",
            "This QR could only be used once and has expired. Ask the seller for a new one.",
        ),
        Signal::Lookalike(brand) => {
            let brand = brand_name(brand, lang);
            return match lang {
                Lang::Km => format!("ឈ្មោះគេហទំព័រនេះស្រដៀង {brand} តែមិនមែនគេហទំព័រផ្លូវការទេ។"),
                Lang::En => {
                    format!("This site's name looks like {brand}, but it isn't the official site.")
                }
            };
        }
        Signal::BrandClaim(brand) => {
            return match lang {
                Lang::Km => format!("ទំព័រនេះដាក់ឈ្មោះថា {brand} តែវាមិនមែនជាគេហទំព័រផ្លូវការរបស់ {brand} ទេ។"),
                Lang::En => {
                    format!("This page calls itself {brand}, but it isn't {brand}'s official site.")
                }
            };
        }
        Signal::PasswordPage => (
            "ទំព័រនេះសុំលេខសម្ងាត់។ កុំបញ្ចូលលេខសម្ងាត់ លើគេហទំព័រដែលអ្នកមិនស្គាល់ច្បាស់។",
            "This page asks for a password. Don't enter a password on a site you don't know well.",
        ),
        Signal::BankSecretPage => (
            "ទំព័រនេះប្រើឈ្មោះធនាគារ ហើយសុំលេខ PIN លេខកូដ OTP ឬលេខកាត។ កុំបញ្ចូលអ្វីទាំងអស់។ សូមបើក app ធនាគាររបស់អ្នកដោយផ្ទាល់វិញ។",
            "This page uses a bank's name and asks for a PIN, an OTP code or a card number. Don't type anything into it. Open your bank's own app instead.",
        ),
        Signal::ImpersonatedAccount(brand) => {
            return match lang {
                Lang::Km => format!(
                    "គណនី Telegram នៅក្នុងសារនេះប្រើឈ្មោះ {brand}។ អ្នកណាក៏អាចបង្កើតគណនីដាក់ឈ្មោះធនាគារបានដែរ ដូច្នេះសូមទុកចិត្តតែគណនីដែលមាន link ពី app ឬគេហទំព័រផ្លូវការរបស់ {brand} ប៉ុណ្ណោះ។"
                ),
                Lang::En => format!(
                    "The Telegram account in this message uses the name {brand}. Anyone can make an account with a bank's name, so only trust accounts linked from {brand}'s official app or website."
                ),
            };
        }
        Signal::Punycode => (
            "ឈ្មោះគេហទំព័រនេះប្រើអក្សរចម្លែក ដើម្បីឱ្យមើលទៅដូចគេហទំព័រផ្សេង។",
            "This site's name uses unusual letters to look like a different site.",
        ),
        Signal::DisguisedLink => (
            "Link នេះធ្វើឱ្យមើលទៅដូចគេហទំព័រមួយ តែពេលចុចទៅ វាបែរជាបើកគេហទំព័រផ្សេង។",
            "This link is made to look like one site, but it opens a different one.",
        ),
        Signal::BareAddress => (
            "Link នេះប្រើតែលេខសុទ្ធ គ្មានឈ្មោះគេហទំព័រទេ។ ធនាគារ និងក្រុមហ៊ុនពិតប្រាកដ មិនផ្ញើ link បែបនេះទេ។",
            "This link uses a bare number address instead of a website name. Real banks and companies don't send links like this.",
        ),
        Signal::TemporarySite => (
            "Link នេះបើកទៅគេហទំព័របណ្តោះអាសន្ន ដែលដំណើរការលើកុំព្យូទ័រផ្ទាល់ខ្លួនរបស់នរណាម្នាក់។ ក្រុមហ៊ុនពិតប្រាកដ មិនផ្ញើ link បែបនេះទេ។",
            "This link opens a temporary site running on someone's own computer. Real companies don't send links like this.",
        ),
        Signal::TelegramProxy => (
            "Link នេះធ្វើឱ្យ Telegram ភ្ជាប់តាម server របស់អ្នកដទៃ។ គេអាចមើលឃើញអាសយដ្ឋាន IP របស់អ្នក ដូច្នេះសូមប្រើតែ proxy ពីមនុស្សដែលអ្នកទុកចិត្តប៉ុណ្ណោះ។",
            "This link makes Telegram connect through someone else's server. They can see your internet address, so only use a proxy from someone you trust.",
        ),
        Signal::NewDomain => (
            "គេហទំព័រនេះទើបបង្កើតថ្មី មិនទាន់បាន ៣០ ថ្ងៃផង។",
            "This site was created less than 30 days ago.",
        ),
        Signal::OtpRequest | Signal::EverydayCode => (
            "សារនេះសុំលេខកូដ OTP ឬលេខសម្ងាត់។ ធនាគារ និងក្រុមហ៊ុនពិតប្រាកដ មិនដែលសុំលេខទាំងនេះទេ។ សូមកុំប្រាប់នរណាម្នាក់ឱ្យសោះ។",
            "This message asks for an OTP code or password. Real banks and companies never ask for these. Don't tell anyone.",
        ),
        Signal::UpfrontFee | Signal::HiringFee => (
            "សារនេះឱ្យបង់លុយមុន ទើបទទួលបានកម្ចី ការងារ ឬរង្វាន់។",
            "This message asks you to pay first to get a loan, a job or a prize.",
        ),
        Signal::MoveMoneyOut => (
            "សារនេះប្រាប់ឱ្យផ្ទេរលុយចេញពីគណនីរបស់អ្នក ទៅគណនីផ្សេង។",
            "This message tells you to move money out of your account into another one.",
        ),
        Signal::AccountRental => (
            "សារនេះសុំជួល ទិញ ឬខ្ចីគណនីធនាគារ ឬ KHQR របស់អ្នក។ គណនីបែបនេះគេយកទៅលាងលុយ ហើយអ្នកអាចជាប់ទោសតាមច្បាប់។",
            "This message wants to rent, buy or borrow your bank account or KHQR. Accounts like this are used to launder money, and you could be charged by law.",
        ),
        Signal::AuthorityThreat => (
            "សារនេះអះអាងថាមកពីប៉ូលិស តុលាការ ឬស្ថាប័នរដ្ឋ ហើយគំរាម ឬសុំលុយ។ ស្ថាប័នពិតមិនសុំឱ្យផ្ទេរលុយតាមសារទេ។",
            "This message claims to be from the police, a court or a government office, and threatens you or asks for money. Real offices don't ask you to transfer money by message.",
        ),
        Signal::FamilyImpersonation => (
            "សារនេះធ្វើជាសាច់ញាតិ ឬមិត្តភក្តិមកសុំលុយ ដោយប្រាប់ថាដូរលេខថ្មី មានការបន្ទាន់ ឬមានបញ្ហាធនាគារ។ គណនីរបស់គេអាចត្រូវគេលួចហើយ។ សូមតេទៅលេខដែលអ្នកធ្លាប់ស្គាល់ ដើម្បីសួរបញ្ជាក់សិន។",
            "This message asks for money as a relative or friend, because of a new number, an emergency or a problem with their bank. Their account may be hacked. Call the number you already know to check first.",
        ),
        Signal::AccountThreat => (
            "សារនេះគំរាមថានឹងបិទ ឬផ្អាកគណនីរបស់អ្នក ហើយឱ្យចុច link ឬផ្ទៀងផ្ទាត់។",
            "This message threatens to close or freeze your account and asks you to click a link or verify.",
        ),
        Signal::LoanBait => (
            "សារនេះសន្យាឱ្យខ្ចីលុយងាយៗ មិនបាច់មានអ្នកធានា ឬទ្រព្យធានា។",
            "This message promises an easy loan with no guarantor or collateral.",
        ),
        Signal::JobBait => (
            "សារនេះសន្យាថាមានការងារស្រួលៗ តែបានលុយច្រើនពេក ដូចជាចុចឡាយ ឬវាយអក្សរ។",
            "This message promises easy work for too much money, like clicking likes or typing.",
        ),
        Signal::PrizeBait => (
            "សារនេះប្រាប់ថាអ្នកឈ្នះរង្វាន់ ឬបានលុយជំនួយ។",
            "This message says you won a prize or are getting aid money.",
        ),
        Signal::InvestmentBait => (
            "សារនេះធានាថាចំណេញខ្ពស់ ឬមិនខាត។ គ្មានការវិនិយោគណាអាចធានាបែបនេះបានទេ។",
            "This message promises high profits or no losses. No investment can promise that.",
        ),
        Signal::TelegramTakeover => (
            "សារនេះប្រាប់ឱ្យអ្នកផ្ទៀងផ្ទាត់ ឬការពារគណនី Telegram តាម link ស្កេន QR ឬចុចយល់ព្រម។ Telegram មិនដែលផ្ញើសារបែបនេះទេ ហើយបើធ្វើតាម គេអាចនឹងលួចយកគណនីរបស់អ្នកបាន។",
            "This message asks you to verify or protect your Telegram account with a link, a QR code or a tap to approve. Telegram doesn't send messages like this, and doing it can give your account away.",
        ),
        Signal::DonationRequest => (
            "សារនេះសុំឱ្យបរិច្ចាគលុយចូលគណនីមួយ។ ជនបោកប្រាស់ច្រើនតែយករឿងទាហាន ឬកុមារឈឺមកបញ្ឆោត។ សូមបរិច្ចាគតែតាមអង្គការដែលអ្នកស្គាល់ច្បាស់។",
            "This message asks you to donate money to an account. Scammers often use stories about soldiers or sick children. Only donate through organisations you know well.",
        ),
        Signal::Extortion => (
            "សារនេះគំរាមថានឹងផុសរូប ឬប្រាប់អ្នកដទៃ បើអ្នកមិនផ្ញើលុយ។ កុំផ្ញើលុយ ហើយទុកសារនេះជាភស្តុតាង។",
            "This message threatens to post photos or tell other people unless you send money. Don't send money, and keep this message as evidence.",
        ),
        Signal::PaymentRedirect => (
            "សារនេះឱ្យបង់ថ្លៃភ្លើង ថ្លៃសេវា ឬពន្ធ តាមភ្នាក់ងារ ឬគណនីផ្សេង មិនមែនតាមវិធីផ្លូវការទេ។ សូមបង់តាម app ផ្លូវការ ឬតេទៅស្ថាប័ននោះផ្ទាល់។",
            "This message asks you to pay a power bill, fee or tax through an agent or another account, not the official way. Pay through the official app or call the organisation directly.",
        ),
        Signal::FaceScan => (
            "សារនេះសុំឱ្យអ្នកស្កេនមុខតាម link ឬ app។ ជនបោកប្រាស់យករូបស្កេនមុខរបស់អ្នក ដើម្បីចូលគណនីធនាគារ។ ធ្វើតែក្នុង app ធនាគារផ្លូវការរបស់អ្នកប៉ុណ្ណោះ។",
            "This message asks you to scan your face through a link or app. Scammers use face scans to get into bank accounts. Only do this inside your bank's official app.",
        ),
        Signal::RecruitmentBait => (
            "សារនេះផ្សាយការងារវាយអក្សរ chat ឬ call center ប្រាក់ខែខ្ពស់ ដែលច្រើនតែបោកមនុស្សឱ្យទៅធ្វើការក្នុងទីតាំងបោកប្រាស់។ គេអាចដកលិខិតឆ្លងដែនរបស់អ្នក ហើយបង្ខំឱ្យធ្វើការ។",
            "This message advertises high-paid typing, chat or call-centre work, a common way of luring people into scam compounds. They may take your passport and force you to work.",
        ),
        Signal::MalwareFile => (
            "File នេះជា app (ដូចជា .apk ឬ .exe) មិនមែន file ធម្មតាទេ។ កុំបើក ឬដំឡើងវា ព្រោះវាអាចចូលគ្រប់គ្រងទូរស័ព្ទរបស់អ្នក។",
            "This file is a program (like .apk or .exe), not a normal document. Don't open or install it, because it can take control of your phone.",
        ),
        Signal::InstallFromLink | Signal::PastTheWarning => (
            "សារនេះឱ្យអ្នកដំឡើង app តាម link ឬប្រាប់កុំឱ្យខ្វល់ពីការព្រមានរបស់ទូរស័ព្ទ។ ស្ថាប័នរដ្ឋ និងធនាគារដាក់ app របស់គេនៅលើ Google Play ឬ App Store។ App ដែលដំឡើងតាម link អាចចូលគ្រប់គ្រងទូរស័ព្ទ និងគណនីធនាគាររបស់អ្នក។",
            "This message asks you to install an app from a link, or to ignore your phone's warning. Government offices and banks put their apps on Google Play or the App Store. An app from a link can take over your phone and your bank account.",
        ),
        Signal::PayBeforeMeeting => (
            "សារនេះសុំឱ្យផ្ញើលុយមុនពេលខល ឬជួបគ្នា។ អ្នកបោកប្រាស់រឿងស្នេហា ឬសេវាផ្លូវភេទ តែងបាត់ខ្លួនក្រោយពេលទទួលបានលុយ។",
            "This message asks for money before a call or a meeting. Romance and escort scammers disappear once they're paid.",
        ),
        Signal::GamblingBait => (
            "សារនេះផ្សាយល្បែងភ្នាល់ ឬកាស៊ីណូអនឡាញ។ ល្បែងស៊ីសងអនឡាញខុសច្បាប់នៅកម្ពុជា ហើយគេហទំព័របែបនេះច្រើនតែមិនឱ្យដកលុយវិញទេ។",
            "This message advertises online betting or a casino. Online gambling is illegal in Cambodia, and sites like this often won't let you withdraw your money.",
        ),
        Signal::ShopBait => (
            "សារនេះលក់ឥវ៉ាន់ថោកពេក ឬបញ្ចុះតម្លៃខ្លាំង ហើយឱ្យផ្ទេរលុយមុន ឬទៅ chat តាម Telegram។ ហាងក្លែងក្លាយតែងបាត់ខ្លួនក្រោយទទួលបានលុយ។ សូមទិញពីហាងដែលអ្នកស្គាល់ ឬបង់លុយពេលទទួលឥវ៉ាន់។",
            "This message offers goods too cheap or at a huge discount, and asks you to pay first or move to Telegram. Fake shops disappear once they're paid. Buy from shops you know, or pay on delivery.",
        ),
        Signal::WrongTransfer => (
            "សារនេះប្រាប់ថាអ្នកផ្ទេរលុយខុសគណនី ឬគណនីហាងត្រូវបិទ ហើយឱ្យអ្នកបង់ម្តងទៀតដើម្បីដោះស្រាយ។ ហាងពិតមិនឱ្យអ្នកបង់ពីរដងទេ។ សូមតេទៅហាងតាមលេខដែលអ្នកស្គាល់ ឬសួរធនាគាររបស់អ្នក។",
            "This message says your payment went to the wrong account or the shop's account is blocked, and asks you to pay again to fix it. Real shops don't make you pay twice. Call the shop on a number you know, or ask your bank.",
        ),
        Signal::BankNewsBait => (
            "សារនេះថាជួយដោះកម្រិតផ្ទេរលុយ ឬសងលុយវិញក្រោយធនាគារត្រូវគេ hack។ កុំផ្ញើព័ត៌មាន ឬលុយ។ សូមតេទៅធនាគាររបស់អ្នក តាមលេខក្នុង app។",
            "This message offers to lift your bank's transfer limit, or to pay you back after a bank was hacked. Don't send any details or money. Call your bank on the number in its app.",
        ),
        Signal::GroupMovedBait => (
            "សារនេះថា group ប្តូរទៅកន្លែងថ្មី រួចឱ្យអ្នកចូលគេហទំព័រ ឬ login។ វាអាចលួចគណនី Telegram របស់អ្នក។ សូមសួរ admin តាមវិធីផ្សេងសិន។",
            "This message says a group has moved, then sends you to a website or asks you to log in. This can steal your Telegram account. Ask the admin another way first.",
        ),
        Signal::FakeTelegramUpdate => (
            "សារនេះប្រាប់ឱ្យអ្នក update Telegram តាម link ឬ file។ វាអាចជា app គ្រោះថ្នាក់។ សូម update តែតាម Google Play, App Store ឬ telegram.org ប៉ុណ្ណោះ។",
            "This message tells you to update Telegram from a link or file. It could be a harmful app. Update only from Google Play, the App Store or telegram.org.",
        ),
        Signal::FakeAid => (
            "សារនេះប្រាប់ថាអ្នកអាចបានជំនួយពីរដ្ឋ រួចសុំព័ត៌មានផ្ទាល់ខ្លួន ឬឱ្យចុច link។ កុំបំពេញអ្វី ហើយកុំផ្ញើលេខកូដ។ សូមសួរសាលាឃុំ ឬសង្កាត់សិន។",
            "This message says you can get government aid, then asks for your details or sends you to a link. Don't fill anything in, and don't send a code. Ask your commune office first.",
        ),
        Signal::PaidProtection => (
            "សារនេះលក់សេវាការពារគណនី ឬថាជួយយកគណនីដែលគេ hack មកវិញ។ ក្រៅពី Facebook ឬ Telegram គ្មានអ្នកណាធានាបានទេ។ កុំផ្ញើលុយ ឬ password។",
            "This message sells protection for your account, or offers to get a hacked one back. Nobody outside Facebook or Telegram can promise that. Don't send money or your password.",
        ),
        Signal::HandOverCash => (
            "សារនេះឱ្យអ្នកយកលុយសុទ្ធ ឬមាសទៅឱ្យមន្ត្រី។ ប៉ូលិស និងធនាគារពិតប្រាកដ មិនធ្វើបែបនេះទេ។ កុំឱ្យអ្វីទាំងអស់ ហើយប្រាប់គ្រួសារភ្លាម។",
            "This message asks you to hand cash or gold to an officer. Real police and banks don't do this. Don't give them anything, and tell your family right away.",
        ),
        Signal::ForwardsCalls => (
            "បើចុចលេខនេះ ការហៅចូលនឹងទៅទូរស័ព្ទអ្នកផ្សេង។ គេអាចបានលេខកូដធនាគារជំនួសអ្នក។ កុំចុច។ បើចុចហើយ ចុច ##002# រួចហៅដើម្បីបិទ។",
            "Dialling this number sends your calls to someone else's phone. They could get your bank codes instead of you. Don't dial it. If you already did, dial ##002# to stop it.",
        ),
        Signal::BotAccess => (
            "សារនេះឱ្យអ្នកភ្ជាប់ bot ជាមួយគណនី Telegram ដើម្បីបានកាដូ។ Bot នោះអាចអានសារអ្នកបាន។ កុំភ្ជាប់ bot ដែលអ្នកមិនស្គាល់។",
            "This message asks you to connect a bot to your Telegram account for a gift. That bot could read your messages. Don't connect a bot you don't know.",
        ),
        Signal::SupplierOrder => (
            "ក្នុងសារនេះ គេកម្មង់ទំនិញ រួចឱ្យអ្នកបង់លុយឱ្យអ្នកផ្គត់ផ្គង់គេសិន។ បង់លុយហើយ អ្នកបោកប្រាស់នឹងបាត់ខ្លួន។ កុំបង់ជំនួសអ្នកទិញ។",
            "This message places an order with you, then asks you to pay their supplier first. Scammers disappear once you've paid. Don't pay for a buyer.",
        ),
        Signal::LinksDevice => (
            "សារនេះឱ្យអ្នកវាយលេខកូដក្នុង WhatsApp ដើម្បីភ្ជាប់ទូរស័ព្ទ ឬកុំព្យូទ័រអ្នកផ្សេង។ គេអាចអាន និងផ្ញើសារជំនួសអ្នក។ កុំវាយលេខកូដនោះ។",
            "This message asks you to type a code in WhatsApp that connects someone else's phone or computer. They could read your messages and write as you. Don't type that code.",
        ),
        Signal::ScanToReceive => (
            "សារនេះឱ្យអ្នកស្កេន QR ដើម្បីទទួលលុយ។ ស្កេន QR គឺសម្រាប់បង់លុយ មិនមែនទទួលលុយទេ។ កុំស្កេន ហើយកុំបញ្ចូល PIN។",
            "This message asks you to scan a QR code to receive money. Scanning a QR code is for paying, not for receiving. Don't scan it, and don't enter your PIN.",
        ),
        Signal::RomanceBait => (
            "អ្នកផ្ញើសារប្រាប់ថាធ្វើការនៅឆ្ងាយ ហើយសុំលុយអ្នក។ អ្នកបោកប្រាស់ច្រើនធ្វើជាស្រឡាញ់ ឬរាប់អាន ដើម្បីយកលុយ។ កុំផ្ញើលុយឱ្យមនុស្សមិនធ្លាប់ជួប។",
            "The sender says they work far away and asks you for money. Scammers often pretend to be in love or a friend to get money. Don't send money to someone you've never met.",
        ),
        Signal::CardOnPhone => (
            "សារនេះឱ្យអ្នកដាក់កាតធនាគារជាប់នឹងទូរស័ព្ទ។ អ្នកបោកប្រាស់អាចប្រើវិធីនេះដើម្បីយកលុយរបស់អ្នក។ កុំធ្វើតាម ហើយកុំបញ្ចូល PIN។ សូមតេទៅធនាគាររបស់អ្នក។",
            "This message asks you to hold your bank card against a phone. Scammers can use this to take your money. Don't do it, and don't enter your PIN. Call your bank.",
        ),
        Signal::ReturnTransfer => (
            "សារនេះប្រាប់ថាគេផ្ទេរលុយច្រឡំមកអ្នក ហើយសុំឱ្យអ្នកផ្ទេរត្រឡប់ទៅវិញ។ លុយនោះអាចជាលុយដែលគេលួចពីអ្នកដទៃ។ កុំផ្ទេរទៅវិញដោយខ្លួនឯង។ សូមតេទៅធនាគារ ហើយឱ្យខាងធនាគារជាអ្នកផ្ទេរទៅវិញ។",
            "This message says money was sent to you by mistake and asks you to send it back. It may be money stolen from someone else. Don't send it back yourself. Call your bank and let them return it.",
        ),
        Signal::PayToVerify | Signal::PayToVerifyForWork => (
            "សារនេះឱ្យអ្នកបង់លុយ ដើម្បីផ្ទៀងផ្ទាត់គណនី ឬទទួលប្រាក់ខែ។ ធនាគារ និងក្រុមហ៊ុនពិតប្រាកដ មិនឱ្យបង់លុយដើម្បីផ្ទៀងផ្ទាត់ទេ។ ឈ្មោះលើ QR អាចជាឈ្មោះអ្នក តែលុយចូលគណនីអ្នកផ្សេង។",
            "This asks you to pay to verify an account or get your salary. Real banks and employers don't charge you to verify. The QR may show your own name, but the money goes to someone else.",
        ),
        Signal::FakeHiring => (
            "សារនេះនិយាយពីការងារ តែឱ្យអ្នកសម្ភាសន៍ជាមួយ bot ឬបំពេញឯកសារលើគេហទំព័រឥតគិតថ្លៃ។ គេអាចយកអត្តសញ្ញាណប័ណ្ណ និងលុយរបស់អ្នក។ សូមទូរស័ព្ទសួរក្រុមហ៊ុនតាមលេខដែលអ្នករកឃើញដោយខ្លួនឯង។",
            "This is about a job, but it sends you to a bot for the interview or to a free website for your documents. Your ID and money could be taken. Call the company on a number you find yourself.",
        ),
        Signal::FakeDocument => (
            "សារនេះទទួលធ្វើបណ្ណបើកបរ លិខិតឆ្លងដែន ឬឯកសាររដ្ឋផ្សេងទៀត ដោយមិនបាច់ប្រឡង ឬមិនបាច់ទៅស្ថាប័នផ្ទាល់។ ឯកសារបែបនេះជាឯកសារក្លែងក្លាយ ឬគេយកលុយហើយបាត់ខ្លួន។ សូមធ្វើតែនៅស្ថាប័នរដ្ឋ ឬតាម app ផ្លូវការប៉ុណ្ណោះ។",
            "This message offers a driving licence, passport or other official document without the usual test or office visit. Documents like this are fake, or the money just disappears. Only apply at the government office or through its official app.",
        ),
        Signal::RecoveryScam => (
            "សារនេះសន្យាថានឹងជួយយកលុយដែលអ្នកត្រូវគេបោកមកវិញ បើអ្នកបង់ថ្លៃសេវាជាមុន។ នេះជាការបោកប្រាស់ជាន់ទីពីរ។ សូមរាយការណ៍ទៅប៉ូលិស ឬធនាគាររបស់អ្នកដោយផ្ទាល់ គេមិនគិតថ្លៃទេ។",
            "This message promises to get back money you lost to a scam if you pay a fee first. That's a second scam. Report it to the police or your bank directly; they don't charge for that.",
        ),
        Signal::DisguisedFile { shown, real } => {
            let (shown, real) = (file_kind_name(shown, lang), file_kind_name(real, lang));
            return match lang {
                Lang::Km => format!("File នេះបន្លំធ្វើជា{} តែតាមពិតជា{}។", spaced(shown), spaced(real)),
                Lang::En => format!("This file pretends to be {shown}, but it's really {real}."),
            };
        }
        Signal::KnownBadSite(Threat::Phishing) => (
            "Google កត់សម្គាល់ថាគេហទំព័រនេះជាគេហទំព័របោកប្រាស់ ដែលលួចលេខសម្ងាត់ ឬព័ត៌មានផ្ទាល់ខ្លួនរបស់អ្នក។",
            "Google lists this as a phishing site that steals passwords or personal details.",
        ),
        Signal::KnownBadSite(Threat::Malware) => (
            "Google កត់សម្គាល់ថាគេហទំព័រនេះចែកចាយមេរោគ។ កុំទាញយកអ្វីពីគេហទំព័រនេះ។",
            "Google lists this site for spreading malware. Don't download anything from it.",
        ),
        Signal::KnownBadSite(Threat::UnwantedSoftware) => (
            "Google កត់សម្គាល់ថាគេហទំព័រនេះឱ្យដំឡើង app ដែលមិនចង់បាន ឬបង្កគ្រោះថ្នាក់។ កុំទាញយកអ្វីពីគេហទំព័រនេះ។",
            "Google lists this site for pushing unwanted or harmful apps. Don't download anything from it.",
        ),
        Signal::DangerousFile(kind) => {
            let kind = file_kind_name(kind, lang);
            return match lang {
                Lang::Km => format!("File នេះជា{}។", spaced(kind)),
                Lang::En => format!("This file is {kind}."),
            };
        }
        Signal::FakeBankApp(brand) => {
            return match lang {
                Lang::Km => format!(
                    "App នេះប្រើឈ្មោះ {brand}។ ធនាគារ កាបូបលុយអេឡិចត្រូនិក និងក្រុមហ៊ុនទូរស័ព្ទ មិនដែលផ្ញើ app តាម Telegram ទេ។ សូមដំឡើង app តែពី Play Store ឬ App Store ប៉ុណ្ណោះ។"
                ),
                Lang::En => format!(
                    "This app uses the name {brand}. Banks, wallets and phone companies never send apps over Telegram. Only install apps from the Play Store or App Store."
                ),
            };
        }
        Signal::ImpersonatedSender(brand) => {
            return match lang {
                Lang::Km => format!(
                    "សារនេះត្រូវបាន forward ពីគណនីផ្ទាល់ខ្លួន ដែលដាក់ឈ្មោះដូច {brand}។ {brand} មិនដែលផ្ញើសារទៅអ្នកណាពីគណនីផ្ទាល់ខ្លួនទេ។"
                ),
                Lang::En => format!(
                    "This was forwarded from a personal account named like {brand}. {brand} never messages people from personal accounts."
                ),
            };
        }
        Signal::ImpersonatedWriter(brand) => {
            return match lang {
                Lang::Km => format!("គណនីនេះដាក់ឈ្មោះដូច {brand} តែ {brand} មិនដែលផ្ញើសារមកអ្នកពីគណនីផ្ទាល់ខ្លួនទេ។"),
                Lang::En => format!(
                    "This account is named like {brand}, but {brand} never messages people from personal accounts."
                ),
            };
        }
        Signal::HiddenFileName => (
            "ឈ្មោះ file នេះមានតួអក្សរលាក់ ដែលបង្វិលអក្សរ ដើម្បីលាក់ប្រភេទពិតរបស់វា។",
            "This file's name has a hidden character that flips the text to hide its real type.",
        ),
        Signal::ProgramInArchive => (
            "File នេះមាន app នៅខាងក្នុង។",
            "This file has a program inside it.",
        ),
        Signal::DisguisedInArchive { shown, real } => {
            let (shown, real) = (file_kind_name(shown, lang), file_kind_name(real, lang));
            return match lang {
                Lang::Km => format!(
                    "ខាងក្នុងមាន file មួយ ដែលបន្លំធ្វើជា{} តែតាមពិតជា{}។",
                    spaced(shown),
                    spaced(real)
                ),
                Lang::En => {
                    format!("A file inside pretends to be {shown}, but it's really {real}.")
                }
            };
        }
        Signal::EscapingArchive => (
            "File បង្ហាប់នេះព្យាយាមដាក់ file មួយទៅក្រៅ folder ដែលអ្នកពន្លា។ មេរោគប្រើល្បិចនេះ ដើម្បីដំណើរការដោយខ្លួនឯងពេលបើកកុំព្យូទ័រ។",
            "This archive tries to put a file outside the folder you unpack it to. Viruses use this trick to run by themselves when the computer starts.",
        ),
        Signal::AppPower(Power::ReadsNotifications) => (
            "App នេះអាចអាន notification របស់អ្នក រួមទាំងលេខកូដពីធនាគារ ឬ Telegram។",
            "This app can read your notifications, including codes from your bank or Telegram.",
        ),
        Signal::AppPower(Power::ReadsCards) => (
            "App នេះអាចប្រើ NFC ដើម្បីអានកាតធនាគារ ពេលយកកាតមកដាក់ជិតទូរស័ព្ទ។",
            "This app can use NFC to read a bank card held near the phone.",
        ),
        Signal::AppPower(Power::ReadsSms) => (
            "App នេះអាចអានសារ SMS របស់អ្នក រួមទាំងលេខកូដ OTP ពីធនាគារ។",
            "This app can read your text messages, including OTP codes from your bank.",
        ),
        Signal::AppPower(Power::ControlsScreen) => (
            "App នេះសុំសិទ្ធិ Accessibility ដែលអាចឱ្យវាមើលអេក្រង់ និងចុចជំនួសអ្នកបាន។",
            "This app asks for Accessibility access, which lets it see your screen and tap for you.",
        ),
        Signal::AppPower(Power::DrawsOverApps) => (
            "App នេះអាចបង្ហាញផ្ទាំងពីលើ app ផ្សេងទៀត ដូចជាផ្ទាំងចូលគណនីធនាគារក្លែងក្លាយ។",
            "This app can draw over other apps, for example a fake bank login screen.",
        ),
        Signal::AppPower(Power::DeviceAdmin) => (
            "App នេះសុំសិទ្ធិគ្រប់គ្រងឧបករណ៍ ដែលធ្វើឱ្យពិបាកលុបវាចោល។",
            "This app asks to be a device admin, which makes it hard to remove.",
        ),
        Signal::AppPower(Power::InstallsApps) => (
            "App នេះអាចដំឡើង app ផ្សេងទៀតដោយខ្លួនឯង។",
            "This app can install other apps by itself.",
        ),
        Signal::StealsCodes => (
            "App នេះអាចអានសារ SMS និងគ្រប់គ្រងអេក្រង់របស់អ្នក ដូច app លួចលុយពីគណនីធនាគារដែរ។",
            "This app can read your text messages and take over your screen, the way apps that steal from bank accounts work.",
        ),
        Signal::VirusMaker => (
            "អ្នកដែលបង្កើត app នេះ ក៏បានបង្កើត app មួយទៀតដែល antivirus ច្រើនប្រាប់ថាជាមេរោគដែរ។ កុំដំឡើងវា។",
            "Whoever made this app also made one that many antivirus programs call a virus. Don't install it.",
        ),
        Signal::TamperedApp => (
            "App នេះត្រូវគេខ្ចប់ខុសពីធម្មតា ធ្វើឱ្យប្រព័ន្ធស្កេនអានវាមិនបាន។ App ធម្មតាមិនធ្វើបែបនេះទេ។",
            "This app is packed in an unusual way that stops scanners from reading it. Normal apps don't do this.",
        ),
        Signal::LoadsOnOpen => (
            "File នេះព្យាយាមទាញយកអ្វីផ្សេងទៀតភ្លាមៗ នៅពេលអ្នកបើកវា។ មេរោគច្រើនតែឆ្លងចូលតាមវិធីនេះ។",
            "This document tries to load something else as soon as you open it. Viruses are often delivered this way.",
        ),
        Signal::DropsFile => (
            "គេហទំព័រនេះមានលាក់ file មួយនៅខាងក្នុង ហើយរក្សាទុកវាក្នុងឧបករណ៍របស់អ្នក។",
            "This web page has a file hidden inside it that it saves to your device.",
        ),
        Signal::MacroDocument => (
            "File នេះមាន macro ដែលអាចដំណើរការកូដ បើអ្នកចុច Enable Content។",
            "This document has macros, which can run code if you click Enable Content.",
        ),
        Signal::PdfLaunch => (
            "PDF នេះព្យាយាមបើក app ផ្សេង ពេលអ្នកបើកវា។",
            "This PDF tries to start a program when you open it.",
        ),
        Signal::PdfScript => (
            "PDF នេះមានកូដ JavaScript។ ទម្រង់បំពេញខ្លះប្រើវា តែគេក៏អាចយកវាទៅប្រើផ្លូវអាក្រក់បានដែរ។",
            "This PDF contains JavaScript. Some forms use it, but it can also be misused.",
        ),
        Signal::SendsToAttacker => (
            "គេហទំព័រនេះលួចផ្ញើអ្វីដែលអ្នកវាយបញ្ចូល ដូចជាលេខសម្ងាត់ ទៅឱ្យអ្នកផ្សេង។",
            "This page secretly sends what you type, like your password, to someone else.",
        ),
        Signal::DownloadsProgram(kind) => {
            let kind = file_kind_name(kind, lang);
            return match lang {
                Lang::Km => format!("Link នេះទាញយក{} មិនមែនបើកគេហទំព័រទេ។", spaced(kind)),
                Lang::En => format!("This link downloads {kind} instead of opening a page."),
            };
        }
        Signal::LockedDocument => (
            "File នេះជាប់សោ ទើបខ្ញុំមើលខាងក្នុងមិនបាន។ ធនាគារក៏មានផ្ញើរបាយការណ៍ជាប់សោដែរ តែអ្នកបោកប្រាស់ក៏ចាក់សោ file ដើម្បីលាក់អ្វីនៅខាងក្នុងដូចគ្នា។",
            "This document is locked, so I couldn't look inside. Banks do send locked statements, but scammers also lock files to hide what's in them.",
        ),
        Signal::LockedArchive => (
            "File បង្ហាប់នេះជាប់លេខសម្ងាត់ ទើបទាំងខ្ញុំ ទាំង antivirus មើលខាងក្នុងមិនបាន។ អ្នកបោកប្រាស់ច្រើនតែធ្វើបែបនេះ។",
            "This archive is locked with a password, so neither I nor antivirus can look inside. Scammers often do this.",
        ),
        Signal::KnownMalware(Detector::MalwareBazaar) => (
            "MalwareBazaar ដែលជាបញ្ជីមេរោគសាធារណៈ បានកត់ត្រា file នេះថាជាមេរោគ។",
            "MalwareBazaar, a public list of malware, knows this file as malware.",
        ),
        Signal::KnownMalwareLink => (
            "URLhaus ដែលជាបញ្ជី link ចែកចាយមេរោគ មាន link នេះក្នុងបញ្ជីដែរ។ កុំទាញយកអ្វីពី link នេះឱ្យសោះ។",
            "URLhaus, a public list of links that spread malware, lists this link. Don't download anything from it.",
        ),
        Signal::KnownMalware(Detector::ClamAv) => (
            "Antivirus ClamAV បានរកឃើញមេរោគក្នុង file នេះ។",
            "ClamAV antivirus found a virus in this file.",
        ),
        Signal::KnownMalware(Detector::VirusTotal(engines)) => {
            return match lang {
                Lang::Km => format!(
                    "Antivirus ចំនួន {} បានរកឃើញថា file នេះជាមេរោគ។",
                    khmer_digits(engines.into())
                ),
                Lang::En => {
                    format!("{engines} antivirus programs know this file as malware.")
                }
            };
        }
        Signal::FlaggedByFewEngines(engines) => {
            return match lang {
                Lang::Km => format!(
                    "Antivirus ចំនួន {} សង្ស័យលើ file នេះ។",
                    khmer_digits(engines.into())
                ),
                Lang::En => {
                    format!(
                        "{engines} antivirus {} this file.",
                        if engines == 1 {
                            "program suspects"
                        } else {
                            "programs suspect"
                        }
                    )
                }
            };
        }
        Signal::Urgency => (
            "សារនេះចង់បង្ខំឱ្យអ្នកប្រញាប់ធ្វើតាមភ្លាមៗ។",
            "This message pushes you to act right away.",
        ),
        Signal::Reported(reporters) => {
            return match lang {
                Lang::Km => {
                    format!(
                        "មានមនុស្ស {} នាក់បានរាយការណ៍ថា គណនីនេះមិនមែនជាអ្នកដែលពួកគេចង់ផ្ទេរលុយឱ្យទេ។",
                        khmer_digits(reporters.into())
                    )
                }
                Lang::En => format!(
                    "{reporters} people reported that this account wasn't who they meant to pay."
                ),
            };
        }
        Signal::ReportedScam(kind, reporters) => {
            let (km, en) = indicator_name(kind);
            return match lang {
                Lang::Km => format!(
                    "មានមនុស្ស {} នាក់បានរាយការណ៍ថា{km}ក្នុងសារនេះជាការបោកប្រាស់។",
                    khmer_digits(reporters.into())
                ),
                Lang::En => {
                    format!("{reporters} people reported the {en} in this message as a scam.")
                }
            };
        }
        Signal::ConfirmedScam(kind) => {
            let (km, en) = indicator_name(kind);
            return match lang {
                Lang::Km => {
                    format!("ក្រុមការងារ CheckSen បានឆែក និងបញ្ជាក់ថា{km}នេះត្រូវបានគេយកទៅបោកប្រាស់។")
                }
                Lang::En => format!("CheckSen's reviewers confirmed this {en} is used in scams."),
            };
        }
        Signal::Model { category, .. } => {
            return match lang {
                Lang::Km => format!("AI យល់ថាសារនេះស្រដៀងទៅនឹង{}។", category_name(category, lang)),
                Lang::En => format!(
                    "The AI thinks this message looks like {}.",
                    category_name(category, lang)
                ),
            };
        }
        Signal::ModelUnavailable => (
            "ពេលនេះ AI មិនអាចឆែកបានទេ ដូច្នេះលទ្ធផលនេះបានមកពីការឆែកស្វ័យប្រវត្តិតែប៉ុណ្ណោះ។",
            "The AI can't check right now, so this result comes from the automatic checks only.",
        ),
    };
    lang.pick(km, en).to_owned()
}

fn brand_name(brand: &str, lang: Lang) -> &str {
    if brand == link::GOVERNMENT {
        lang.pick(
            "គេហទំព័ររដ្ឋាភិបាល (gov.kh)",
            "a Cambodian government site (gov.kh)",
        )
    } else {
        brand
    }
}

fn category_name(category: ScamCategory, lang: Lang) -> &'static str {
    let (km, en) = match category {
        ScamCategory::Loan => ("កម្ចីក្លែងក្លាយ", "a fake loan"),
        ScamCategory::Job => ("ការងារក្លែងក្លាយ", "a fake job"),
        ScamCategory::Otp => ("ការសុំលេខកូដសម្ងាត់", "a request for a secret code"),
        ScamCategory::Prize => ("រង្វាន់ក្លែងក្លាយ", "a fake prize"),
        ScamCategory::Account => ("ការគំរាមបិទគណនី", "a threat to close your account"),
        ScamCategory::Authority => ("ការក្លែងខ្លួនជាអាជ្ញាធរ", "someone posing as the authorities"),
        ScamCategory::Investment => ("ការវិនិយោគក្លែងក្លាយ", "a fake investment"),
        ScamCategory::Mule => ("ការជួល ឬទិញគណនីធនាគារ", "renting or buying bank accounts"),
        ScamCategory::Family => (
            "ការក្លែងខ្លួនជាសាច់ញាតិ ឬមិត្តភក្តិ",
            "someone posing as family or a friend",
        ),
        ScamCategory::Telegram => ("ការលួចគណនី Telegram", "a Telegram account takeover"),
        ScamCategory::Malware => ("មេរោគ", "harmful software"),
        ScamCategory::Charity => ("ការសុំបរិច្ចាគក្លែងក្លាយ", "a fake donation request"),
        ScamCategory::Shop => ("ការលក់ទំនិញក្លែងក្លាយ", "a fake seller"),
        ScamCategory::Gambling => ("ល្បែងស៊ីសង ឬឆ្នោតខុសច្បាប់", "illegal gambling or a lottery"),
        ScamCategory::Extortion => ("ការគំរាមយកលុយ", "extortion"),
        ScamCategory::Recruitment => ("ការជ្រើសរើសបុគ្គលិកក្លែងក្លាយ", "fake recruitment"),
        ScamCategory::OtherScam | ScamCategory::None => ("ការបោកប្រាស់", "a scam"),
    };
    lang.pick(km, en)
}

fn amount(payee: &DecodedKhqr) -> Option<String> {
    let amount = payee.transaction_amount.as_ref()?;
    let currency = match payee.currency() {
        Some(Currency::Khr) => "KHR",
        Some(Currency::Usd) => "USD",
        _ => payee.transaction_currency.as_str(),
    };
    // The QR's maker can write anything there, like a link.
    let is_number = |text: &str| text.chars().all(|c| c.is_ascii_digit() || c == '.');
    let amount = match is_number(amount) {
        true => visible(amount),
        false => inert(amount),
    };
    Some(format!("{amount} {}", inert(currency)))
}

fn render_payee(payee: &DecodedKhqr, lang: Lang) -> String {
    let mut lines = vec![
        format!(
            "{} {}",
            lang.pick("• ឈ្មោះអ្នកទទួល៖", "• Recipient:"),
            inert(&payee.merchant_name)
        ),
        format!(
            "{} {}",
            lang.pick("• គណនី៖", "• Account:"),
            inert(&payee.bakong_account_id)
        ),
    ];
    if let Some(bank) = &payee.acquiring_bank {
        lines.push(format!(
            "{} {}",
            lang.pick("• ធនាគារ៖", "• Bank:"),
            inert(bank)
        ));
    }
    if let Some(amount) = amount(payee) {
        lines.push(format!(
            "{} {amount}",
            lang.pick("• ចំនួនទឹកប្រាក់៖", "• Amount:")
        ));
    }
    lines.push(format!(
        "{} {}",
        lang.pick("• ទីក្រុង៖", "• City:"),
        inert(&payee.merchant_city)
    ));
    lines.join("\n")
}

fn age(days: i64, lang: Lang) -> String {
    match (lang, days / 365) {
        (Lang::Km, 0) => format!("{}ថ្ងៃ", khmer_digits(days)),
        (Lang::Km, years) => format!("{}ឆ្នាំ", khmer_digits(years)),
        (Lang::En, 0) if days == 1 => "1 day".to_owned(),
        (Lang::En, 0) => format!("{days} days"),
        (Lang::En, 1) => "1 year".to_owned(),
        (Lang::En, years) => format!("{years} years"),
    }
}

fn render_link(link: &LinkInfo, lang: Lang) -> String {
    let label = match link.in_file {
        true => lang.pick("• Link ក្នុង file៖", "• Link inside the file:"),
        false => lang.pick("• គេហទំព័រ៖", "• Site:"),
    };
    let mut lines = vec![format!("{label} {}", defang(&link.host))];
    if let Some(destination) = &link.redirected_to {
        lines.push(format!(
            "{} {}",
            lang.pick("• នាំបន្តទៅ៖", "• Redirects to:"),
            defang(destination)
        ));
    }
    if let Some(title) = &link.title {
        lines.push(format!(
            "{} {}",
            lang.pick("• ចំណងជើងទំព័រ៖", "• Page title:"),
            inert(title)
        ));
    }
    let owner = lang.pick("• ម្ចាស់គេហទំព័រ៖", "• Owner:");
    lines.push(match link.site {
        Some(site) if site.kind == Kind::Hosting => {
            format!("{} {}", lang.pick("• បង្កើតលើ៖", "• Built on:"), site.name)
        }
        Some(site) if site.kind == Kind::Government => {
            format!("{owner} {}", site_name(site, lang))
        }
        Some(site) => format!("{owner} {} ({})", site.name, kind_name(site.kind, lang)),
        None => format!(
            "{owner} {}",
            lang.pick(
                "មិនមែនជាគេហទំព័រល្បី ដែល CheckSen ស្គាល់ទេ",
                "not a well-known site that CheckSen knows"
            )
        ),
    });
    if let Some(days) = link.age_days {
        lines.push(format!(
            "{} {}",
            lang.pick("• អាយុគេហទំព័រ៖", "• Site age:"),
            age(days, lang)
        ));
    }
    lines.join("\n")
}

/// Steps for someone who already opened it, for the devices the file can actually run on.
fn opened_steps(info: &FileInfo, lang: Lang) -> String {
    let kinds = match info.real {
        Some(real) if real.is_dangerous() => vec![real],
        _ => info.inside.clone(),
    };
    let only =
        |wanted: &[FileKind]| !kinds.is_empty() && kinds.iter().all(|kind| wanted.contains(kind));
    let heading = OPENED_FILE.get(lang).lines().next().unwrap_or_default();
    if only(&[FileKind::WindowsProgram, FileKind::Shortcut]) {
        format!(
            "{heading}\n{}\n{}",
            WINDOWS_ONLY.get(lang),
            WINDOWS_STEPS.get(lang)
        )
    } else if only(&[FileKind::AndroidApp]) {
        format!(
            "{heading}\n{}\n{}",
            ANDROID_ONLY.get(lang),
            ANDROID_STEPS.get(lang)
        )
    } else if only(&[FileKind::IosProfile]) {
        format!(
            "{heading}\n{}\n{}",
            PROFILE_ONLY.get(lang),
            PROFILE_STEPS.get(lang)
        )
    } else if only(&[FileKind::WebPage]) {
        OPENED_PAGE.get(lang).to_owned()
    } else {
        OPENED_FILE.get(lang).to_owned()
    }
}

/// What a verdict said, kept briefly so a follow-up question can be answered. Only the bot's own words.
#[derive(Debug)]
pub struct Context {
    warns: bool,
    /// The result with its reasons, for the AI that explains it.
    told: String,
    km: Recall,
    en: Recall,
}

#[derive(Debug)]
struct Recall {
    recap: String,
    opened: Option<String>,
}

impl Context {
    /// Whether it was a warning rather than a result without signs.
    pub fn warns(&self) -> bool {
        self.warns
    }

    /// The result again, for "is it real?" or "what should I do?".
    pub fn recap(&self, lang: Lang) -> &str {
        &self.recall(lang).recap
    }

    pub fn told(&self) -> &str {
        &self.told
    }

    /// Steps for someone who opened the flagged file or link.
    pub fn opened(&self, lang: Lang) -> Option<&str> {
        self.recall(lang).opened.as_deref()
    }

    fn recall(&self, lang: Lang) -> &Recall {
        match lang {
            Lang::Km => &self.km,
            Lang::En => &self.en,
        }
    }
}

/// `asked` is false for a warning about something the person didn't send.
pub fn context(checks: &[Check], kind: Option<MessageKind>, asked: bool) -> Option<Context> {
    let lead = lead(checks)?;
    let level = decide(lead);
    let recall = |lang: Lang| {
        let mut recap = format!(
            "{}\n{}",
            match asked {
                true => lang.pick("↩️ ចំពោះអ្វីដែលអ្នកទើបផ្ញើមក៖", "↩️ About what you just sent:"),
                false => lang.pick(
                    "↩️ ចំពោះសារដែលខ្ញុំបានព្រមានអ្នក៖",
                    "↩️ About the message I warned you about:",
                ),
            },
            level.label_for(&lead.subject, lang)
        );
        if let Some(action) = action(lead, level, kind, lang) {
            recap.push_str(&format!("\n👉 {action}"));
        }
        if let Some(note) = page_note(checks, level, lang) {
            recap.push_str(&format!("\n{note}"));
        }
        let opened = match (&lead.subject, level) {
            (_, Level::NoKnownSignals | Level::CantTell) => None,
            (Subject::File(info), _) => Some(opened_steps(info, lang)),
            (Subject::Link(_), _) => Some(OPENED_PAGE.get(lang).to_owned()),
            _ => None,
        };
        Recall { recap, opened }
    };
    Some(Context {
        warns: !asked || matches!(level, Level::HighRisk | Level::Suspicious),
        told: told(lead, level, kind),
        km: recall(Lang::Km),
        en: recall(Lang::En),
    })
}

fn told(lead: &Check, level: Level, kind: Option<MessageKind>) -> String {
    let label = level.label_for(&lead.subject, Lang::En);
    let label = label.trim_start_matches(|c: char| !c.is_alphabetic());
    let reasons = shown_signals(lead, level).into_iter();
    let reasons = reasons.map(|signal| reason_for(lead, signal, Lang::En));
    let advice = action(lead, level, kind, Lang::En);
    let lines: Vec<String> = std::iter::once(format!("Result: {label}"))
        .chain(reasons.map(|reason| format!("Reason: {reason}")))
        .chain(advice.map(|advice| format!("Advice given: {advice}")))
        .collect();
    lines.join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    Android,
    Iphone,
    Windows,
    Mac,
}

impl Device {
    pub const ALL: [Self; 4] = [Self::Android, Self::Iphone, Self::Windows, Self::Mac];

    pub fn button(self) -> &'static str {
        match self {
            Self::Android => "📱 Android",
            Self::Iphone => "🍎 iPhone",
            Self::Windows => "💻 Windows",
            Self::Mac => "💻 Mac",
        }
    }

    /// What to do after opening something untrusted on this device.
    pub fn steps(self, lang: Lang) -> String {
        let steps = match self {
            Self::Android => ANDROID_STEPS,
            Self::Iphone => IPHONE_STEPS,
            Self::Windows => WINDOWS_STEPS,
            Self::Mac => MAC_STEPS,
        };
        format!("{}\n\n{}", steps.get(lang), SEND_FILE.get(lang))
    }
}

fn file_kind_name(kind: FileKind, lang: Lang) -> &'static str {
    let (km, en) = match kind {
        FileKind::Pdf => ("file PDF", "a PDF"),
        FileKind::Image => ("រូបភាព", "a photo"),
        FileKind::Video => ("វីដេអូ", "a video"),
        FileKind::Audio => ("សំឡេង", "an audio file"),
        FileKind::Text => ("file អក្សរ", "a text file"),
        FileKind::Document => ("file Word ឬ Excel", "a Word or Excel document"),
        FileKind::Archive => (
            "file បង្ហាប់ (ដូចជា zip, rar ឬ 7z)",
            "an archive (like zip, rar or 7z)",
        ),
        FileKind::WindowsProgram => ("app កុំព្យូទ័រ Windows", "a Windows program"),
        FileKind::AndroidApp => ("app ទូរស័ព្ទ Android (.apk)", "an Android app (.apk)"),
        FileKind::OtherProgram => ("app", "a program"),
        FileKind::Script => ("ស្គ្រីប ដែលអាចដំណើរការកូដ", "a script that runs code"),
        FileKind::WebPage => (
            "ទំព័រវេប ដែលអាចបង្ហាញទំព័រចូលគណនីក្លែងក្លាយ",
            "a web page that can show a fake login",
        ),
        FileKind::Shortcut => ("ផ្លូវកាត់ ដែលអាចបើក app", "a shortcut that can run programs"),
        FileKind::IosProfile => (
            "Profile របស់ iPhone ដែលអាចដំឡើង app ក្លែងក្លាយ",
            "an iPhone profile that can install fake apps",
        ),
        FileKind::DiskImage => (
            "file disk image ដែលអាចមាន app",
            "a disk image that can hold programs",
        ),
        FileKind::RemoteDesktop => (
            "file remote desktop ដែលភ្ជាប់កុំព្យូទ័ររបស់អ្នកទៅកុំព្យូទ័រអ្នកដទៃ",
            "a remote desktop file that connects your computer to someone else's",
        ),
    };
    lang.pick(km, en)
}

/// Khmer words run together, but an English one needs a space before it.
fn spaced(name: &str) -> String {
    let space = if name.starts_with(|c: char| c.is_ascii()) {
        " "
    } else {
        ""
    };
    format!("{space}{name}")
}

/// File endings like .zip are also web domains, so the dot is swapped for a look-alike that Telegram won't link.
fn file_name(name: &str) -> String {
    inert(name).replace("[.]", "\u{2024}")
}

/// What an app can do and what the bot couldn't check, which people should see without tapping.
fn file_notes(file: &FileInfo, summary: Option<&str>, lang: Lang) -> Vec<String> {
    let mut lines = Vec::new();
    if !file.powers.is_empty() {
        let powers: Vec<&str> = file
            .powers
            .iter()
            .map(|&power| power_name(power, lang))
            .collect();
        lines.push(format!(
            "🔓 {} {}",
            lang.pick("អាច៖", "Can:"),
            powers.join(" · ")
        ));
    }
    match file.unread {
        Some(Unread::TooBig(limit)) => lines.push(match lang {
            Lang::Km => format!("⚠️ មើលខាងក្នុងមិនបានទេ ព្រោះ file ធំជាង {limit} MB"),
            Lang::En => format!("⚠️ Couldn't look inside: the file is over {limit} MB"),
        }),
        Some(Unread::DownloadFailed) => lines.push(
            lang.pick(
                "⚠️ មើលខាងក្នុងមិនបានទេ ព្រោះទាញយកមិនបាន",
                "⚠️ Couldn't look inside: the download failed",
            )
            .to_owned(),
        ),
        Some(Unread::Archive) => lines.push(
            lang.pick(
                "⚠️ ខ្ញុំបើក file បង្ហាប់ប្រភេទនេះមិនបានទេ ឬវាខូចហើយ",
                "⚠️ I can't open this kind of archive, or it's damaged",
            )
            .to_owned(),
        ),
        Some(Unread::Locked) => {
            // Skipped when the summary already says so.
            let said = [Signal::LockedArchive, Signal::LockedDocument]
                .iter()
                .any(|&signal| summary == Some(reason(signal, lang).as_str()));
            if !said {
                lines.push(
                    lang.pick(
                        "🔒 ជាប់លេខសម្ងាត់ ទើបខ្ញុំមើលខាងក្នុងមិនបាន",
                        "🔒 Locked with a password, so I couldn't look inside",
                    )
                    .to_owned(),
                );
            }
        }
        // The label says it, or something worse.
        Some(Unread::Picture) => {}
        Some(Unread::Part) => lines.push(
            lang.pick(
                "⚠️ ឆែកខាងក្នុង file នេះមិនបានទាំងអស់ទេ",
                "⚠️ Couldn't check everything inside this file",
            )
            .to_owned(),
        ),
        Some(Unread::UnknownType) => lines.push(
            lang.pick(
                "⚠️ ខ្ញុំមិនស្គាល់ប្រភេទ file នេះទេ ទើបមើលខាងក្នុងមិនបាន",
                "⚠️ I don't know this type of file, so I couldn't look inside",
            )
            .to_owned(),
        ),
        None => {}
    }
    if file.scans.unfinished {
        lines.push(
            lang.pick(
                "⚠️ ការស្កេនមេរោគមិនចប់ទេ។ សូមផ្ញើ file នេះមកសាកម្តងទៀត",
                "⚠️ The virus scan didn't finish. Send this file again to retry",
            )
            .to_owned(),
        );
    }
    if file.pictures == Pictures::Unread {
        lines.push(
            lang.pick(
                "🖼 PDF នេះមានរូបភាពដែលខ្ញុំអានមិនបាន។ បើមាន QR នៅក្នុងនោះ សូមផ្ញើរូបថត QR មកខ្ញុំ",
                "🖼 This PDF has pictures I can't read. If there's a QR code in it, send me a photo of the QR",
            )
            .to_owned(),
        );
    }
    lines
}

/// The file's name and type (unless the summary already gave it), where it came from, and the scan results.
fn file_card(file: &FileInfo, summary: Option<&str>, about: Option<&str>, lang: Lang) -> String {
    let mut name = format!("📎 {}", file_name(&file.name));
    if let Some(real) = file
        .real
        .map(|real| file_kind_name(real, lang))
        .filter(|real| !summary.is_some_and(|summary| summary.contains(real)))
    {
        name.push_str(&format!(" · {real}"));
    }
    let mut lines = vec![name];
    if let Some(package) = &file.package {
        lines.push(format!("📦 {}", file_name(package)));
    }
    if let Some(about) = about {
        lines.push(format!("↪️ {about}"));
    }
    if file.pictures == Pictures::Searched {
        lines.push(
            lang.pick(
                "🖼 ខ្ញុំឆែករូបភាពក្នុង PDF នេះដើម្បីរក QR ហើយ តែខ្ញុំអានអក្សរនៅក្នុងនោះមិនបានទេ",
                "🖼 I checked the pictures in this PDF for QR codes, but I can't read the words in them",
            )
            .to_owned(),
        );
    }
    let mut scans = Vec::new();
    if let Some(clean) = file.scans.clamav_clean {
        let result = match clean {
            true => lang.pick("មិនរកឃើញមេរោគ", "no virus found"),
            false => lang.pick("រកឃើញមេរោគ", "virus found"),
        };
        scans.push(format!("ClamAV: {result}"));
    }
    if let Some(known) = file.scans.malwarebazaar {
        let result = match known {
            true => lang.pick("ស្គាល់ថាជាមេរោគ", "known malware"),
            false => lang.pick("មិនមានក្នុងបញ្ជីមេរោគ", "not on its malware list"),
        };
        scans.push(format!("MalwareBazaar: {result}"));
    }
    match file.scans.virustotal {
        Some(VirusTotal::Unknown) => scans.push(format!(
            "VirusTotal: {}",
            lang.pick(
                "មិនទាន់មានអ្នកណាស្កេន file នេះទេ",
                "nobody has scanned this file yet"
            )
        )),
        Some(VirusTotal::Seen { malicious, engines }) => scans.push(match lang {
            Lang::Km => format!(
                "VirusTotal: {}/{} រកឃើញមេរោគ",
                khmer_digits(malicious.into()),
                khmer_digits(engines.into())
            ),
            Lang::En => format!("VirusTotal: {malicious}/{engines} engines found malware"),
        }),
        None => {}
    }
    if let Some(packed) = &file.scans.packed {
        let name = file_name(&packed.name);
        if let Some(VirusTotal::Seen { malicious, engines }) = packed.virustotal {
            scans.push(match lang {
                Lang::Km => format!(
                    "{name}៖ VirusTotal {}/{} រកឃើញមេរោគ",
                    khmer_digits(malicious.into()),
                    khmer_digits(engines.into())
                ),
                Lang::En => {
                    format!("{name}: VirusTotal {malicious}/{engines} engines found malware")
                }
            });
        }
        if packed.malwarebazaar == Some(true) {
            scans.push(format!(
                "{name}: MalwareBazaar {}",
                lang.pick("ស្គាល់ថាជាមេរោគ", "knows it as malware")
            ));
        }
    }
    if !scans.is_empty() {
        lines.push(lang.pick("🛡️ ការស្កេនមេរោគ៖", "🛡️ Virus scans:").to_owned());
        lines.extend(scans.iter().map(|scan| format!("• {scan}")));
    }
    lines.join("\n")
}

fn power_name(power: Power, lang: Lang) -> &'static str {
    match power {
        Power::ReadsSms => lang.pick("អាន SMS", "read SMS"),
        Power::ControlsScreen => lang.pick("គ្រប់គ្រងអេក្រង់", "control the screen"),
        Power::DrawsOverApps => lang.pick("បង្ហាញពីលើ app ផ្សេង", "draw over apps"),
        Power::DeviceAdmin => lang.pick("គ្រប់គ្រងឧបករណ៍", "act as device admin"),
        Power::InstallsApps => lang.pick("ដំឡើង app ផ្សេង", "install apps"),
        Power::ReadsNotifications => lang.pick("អាន notification", "read notifications"),
        Power::ReadsCards => lang.pick("អានកាតតាម NFC", "read cards by NFC"),
    }
}

fn khmer_digits(number: i64) -> String {
    number
        .to_string()
        .chars()
        .map(|c| match c.to_digit(10) {
            Some(digit) => char::from_u32('០' as u32 + digit).unwrap_or(c),
            None => c,
        })
        .collect()
}

fn site_name(site: &Site, lang: Lang) -> &'static str {
    match (site.kind, site.domain) {
        (Kind::Government, "gov.kh") => lang.pick("ស្ថាប័នរដ្ឋកម្ពុជា", "a Cambodian government office"),
        (Kind::Government, "nbc.gov.kh") => lang.pick(
            "ធនាគារជាតិនៃកម្ពុជា (Bakong)",
            "National Bank of Cambodia (Bakong)",
        ),
        _ => site.name,
    }
}

fn site_note(site: &Site, lang: Lang) -> Option<String> {
    let name = site.name;
    Some(match (site.kind, lang) {
        (Kind::Hosting, Lang::Km) => format!(
            "អ្នកណាក៏អាចបង្កើតគេហទំព័រលើ {name} បានដោយឥតគិតថ្លៃដែរ។ កុំទុកចិត្តគ្រាន់តែដោយសារឈ្មោះក្នុង link។"
        ),
        (Kind::Hosting, Lang::En) => format!(
            "Anyone can make a site on {name} for free. Don't trust it just because of the name in the link."
        ),
        (Kind::Shortener, _) => lang
            .pick(
                "នេះជា link ខ្លី ដែលលាក់គេហទំព័រពិត ហើយ CheckSen មិនអាចដឹងថាវានាំទៅណាទេ។ សូមប្រយ័ត្ន។",
                "This is a short link that hides the real site, and CheckSen couldn't see where it goes. Be careful.",
            )
            .to_owned(),
        (kind, _) if kind.anyone_can_post() => lang
            .pick(
                "អ្នកណាក៏អាចបង្ហោះនៅលើនេះបានដែរ។ សូមឆែកមើលឱ្យច្បាស់ថាអ្នកណាជាអ្នកបង្ហោះ មុននឹងទុកចិត្ត។",
                "Anyone can post here. Check who posted it before you trust it.",
            )
            .to_owned(),
        _ => return None,
    })
}

fn kind_name(kind: Kind, lang: Lang) -> &'static str {
    let (km, en) = match kind {
        Kind::Bank => ("ធនាគារ", "bank"),
        Kind::Finance => ("ស្ថាប័នហិរញ្ញវត្ថុ", "financial institution"),
        Kind::Wallet => ("កាបូបលុយអេឡិចត្រូនិក", "e-wallet"),
        Kind::Telecom => ("ក្រុមហ៊ុនទូរស័ព្ទ", "mobile network"),
        Kind::Government => ("ស្ថាប័នរដ្ឋ", "government"),
        Kind::Messaging => ("app ផ្ញើសារ", "messaging app"),
        Kind::Social => ("បណ្តាញសង្គម", "social network"),
        Kind::Video => ("គេហទំព័រវីដេអូ", "video site"),
        Kind::Code => ("ជាកន្លែងសម្រាប់រក្សាទុក និងចែករំលែកកូដកម្មវិធី", "code hosting site"),
        Kind::Files => ("សេវាឯកសារ និងទម្រង់បំពេញ", "documents and forms"),
        Kind::Email => ("សេវាអ៊ីមែល", "email"),
        Kind::Tech => ("ក្រុមហ៊ុនបច្ចេកវិទ្យា", "tech company"),
        Kind::AppStore => ("ហាង app ទូរស័ព្ទ", "app store"),
        Kind::Shopping => ("ហាងទំនិញអនឡាញ", "online shop"),
        Kind::Classifieds => ("គេហទំព័រលក់ទិញ", "buy and sell site"),
        Kind::News => ("សារព័ត៌មាន", "news"),
        Kind::Reference => ("សព្វវចនាធិប្បាយអនឡាញ", "online encyclopedia"),
        Kind::Ai => ("សេវា AI", "AI service"),
        Kind::Ride => ("app ហៅឡាន និងកុម្ម៉ង់ម្ហូប", "ride and food delivery app"),
        Kind::Shortener => ("សេវា link ខ្លី", "link shortener"),
        Kind::Hosting => ("សេវាបង្កើតគេហទំព័រ", "website builder"),
        Kind::Design => ("app រចនា", "design tool"),
    };
    lang.pick(km, en)
}

/// A payment QR, or one that was edited or couldn't be read as one.
fn about_qr(check: &Check) -> bool {
    matches!(check.subject, Subject::Khqr(_))
        || check.signals.iter().any(|signal| {
            matches!(
                signal,
                Signal::NotKhqr
                    | Signal::ChecksumInvalid
                    | Signal::DuplicateTag
                    | Signal::Malformed
                    | Signal::Expired
            )
        })
}

fn subject_name(subject: &Subject, lang: Lang) -> &'static str {
    match subject {
        Subject::Text => lang.pick("💬 សារ", "💬 Message"),
        Subject::Contact(_) => lang.pick("👤 ទំនាក់ទំនង", "👤 Contact"),
        Subject::Link(_) => lang.pick("🔗 Link", "🔗 Link"),
        Subject::Khqr(_) => "💳 KHQR",
        Subject::File(_) => lang.pick("📎 File", "📎 File"),
        Subject::Unreadable => lang.pick("🖼 រូបភាព", "🖼 Image"),
    }
}

fn indicator_name(kind: IndicatorKind) -> (&'static str, &'static str) {
    match kind {
        IndicatorKind::Phone => ("លេខទូរស័ព្ទ", "phone number"),
        IndicatorKind::TelegramUsername => ("គណនី Telegram", "Telegram account"),
        IndicatorKind::Domain => ("គេហទំព័រ", "website"),
        IndicatorKind::KhqrAccount => ("គណនី", "account"),
    }
}

fn defang(host: &str) -> String {
    host.replace('.', "[.]")
}

pub(crate) fn visible(value: &str) -> String {
    value
        .chars()
        .filter(|&c| {
            !c.is_control() && !matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2028}'..='\u{2029}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

/// Hides a phone number in a name, so a warning doesn't pass it on.
fn without_number(name: &str) -> String {
    let hides = name.chars().filter(|c| c.is_numeric()).count() >= 6;
    name.chars()
        .map(|c| if hides && c.is_numeric() { '•' } else { c })
        .collect()
}

/// Someone's name as Telegram HTML, which can't act as a link, a tag or a command.
fn shown_name(name: &str, lang: Lang) -> String {
    let name = inert(&without_number(name));
    match is_blank(&name) {
        true => lang.pick("អ្នកម្នាក់", "someone").to_owned(),
        false => escape(name.trim()),
    }
}

fn inert(value: &str) -> String {
    let value = visible(value);
    let mut out = String::with_capacity(value.len());
    let mut previous: Option<char> = None;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        let after_word = previous.is_some_and(|before| before.is_alphanumeric() || before == '_');
        match c {
            '.' if chars.peek().is_some_and(|next| next.is_alphanumeric()) => out.push_str("[.]"),
            ':' if chars.peek() == Some(&'/') => out.push_str("[:]"),
            '@' if !after_word => out.push('＠'),
            // A tag needs more than digits, so "Cafe #2" isn't one.
            '#' if chars
                .clone()
                .take_while(|next| next.is_alphanumeric() || *next == '_')
                .any(|next| !next.is_numeric()) =>
            {
                out.push_str("[#]");
            }
            // A command someone could tap.
            '/' if !after_word
                && previous.is_none_or(|before| !matches!(before, '/' | '<'))
                && chars.peek().is_some_and(char::is_ascii_alphanumeric) =>
            {
                out.push('／');
            }
            _ => out.push(c),
        }
        previous = Some(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::khqr::{self, tests::INDIVIDUAL_KHR_500};

    fn render_km(checks: &[Check]) -> String {
        render(checks, About::default(), Lang::Km)
    }

    fn check_with(signals: Vec<Signal>, valid: bool) -> Check {
        let subject = if valid {
            Subject::Khqr(Box::new(khqr_core::decode(INDIVIDUAL_KHR_500).unwrap()))
        } else {
            Subject::Unreadable
        };
        Check { subject, signals }
    }

    fn link_check(signals: Vec<Signal>) -> Check {
        Check {
            subject: Subject::Link(LinkInfo {
                host: "bit.ly".to_owned(),
                redirected_to: Some("ababank-verify.com".to_owned()),
                age_days: Some(3),
                site: None,
                title: Some("ABA Bank Login".to_owned()),
                in_file: false,
                unread: false,
            }),
            signals,
        }
    }

    #[test]
    fn a_qrs_amount_cant_become_a_link() {
        for (written, shown) in [
            ("5 https://evil.example", "5 https[:]//evil[.]example"),
            ("@evil_shop", "＠evil_shop"),
            ("10.50", "10.50 KHR"),
        ] {
            let mut payee = khqr_core::decode(INDIVIDUAL_KHR_500).unwrap();
            payee.transaction_amount = Some(written.to_owned());
            let check = Check {
                subject: Subject::Khqr(Box::new(payee)),
                signals: Vec::new(),
            };
            let reply = render_km(&[check]);
            assert!(reply.contains(shown), "{reply}");
        }
    }

    #[test]
    fn levels_follow_signals() {
        assert_eq!(
            decide(&check_with(vec![Signal::ChecksumInvalid], false)),
            Level::HighRisk
        );
        assert_eq!(
            decide(&check_with(vec![Signal::Expired], true)),
            Level::Suspicious
        );
        assert_eq!(
            decide(&check_with(vec![Signal::NotKhqr], false)),
            Level::CantTell
        );
        assert_eq!(decide(&check_with(vec![], true)), Level::NoKnownSignals);
        assert_eq!(
            decide(&link_check(vec![Signal::Lookalike("ABA")])),
            Level::Suspicious
        );
        assert_eq!(
            decide(&link_check(vec![
                Signal::Lookalike("ABA"),
                Signal::NewDomain
            ])),
            Level::HighRisk
        );
        assert_eq!(decide(&link_check(vec![])), Level::NoKnownSignals);
    }

    #[test]
    fn model_reaches_high_risk_only_with_cited_rule_evidence() {
        let text = |signals| Check {
            subject: Subject::Text,
            signals,
        };
        let model = |cited| Signal::Model {
            category: ScamCategory::Loan,
            cited,
        };
        assert_eq!(decide(&text(vec![model(false)])), Level::Suspicious);
        assert_eq!(
            decide(&text(vec![Signal::UpfrontFee, model(false)])),
            Level::Suspicious
        );
        assert_eq!(
            decide(&text(vec![Signal::LoanBait, model(true)])),
            Level::HighRisk
        );
        assert_eq!(
            decide(&text(vec![Signal::OtpRequest, model(false)])),
            Level::HighRisk
        );
    }

    #[test]
    fn reported_account_is_suspicious_alone_and_high_risk_with_evidence() {
        let reported = check_with(vec![Signal::Reported(3)], true);
        assert_eq!(decide(&reported), Level::Suspicious);
        assert!(render_km(&[reported]).contains("៣ នាក់"));
        assert_eq!(
            decide(&check_with(
                vec![Signal::Reported(3), Signal::Expired],
                true
            )),
            Level::HighRisk
        );
    }

    #[test]
    fn a_links_reasons_are_about_its_page() {
        let model = Signal::Model {
            category: ScamCategory::Job,
            cited: false,
        };
        let km = render_km(&[link_check(vec![model])]);
        assert!(km.contains("AI គិតថាទំព័រនេះមើលទៅដូចជាការងារក្លែងក្លាយ។"), "{km}");
        for signal in ASKS {
            for (lang, message, page) in [
                (Lang::Km, "សារនេះ", "ទំព័រនេះ"),
                (Lang::En, "this message", "this page"),
            ] {
                let text = render(&[link_check(vec![model, signal])], About::default(), lang)
                    .to_lowercase();
                assert!(!text.contains(message), "{text}");
                assert!(text.contains(page), "{text}");
                let own = render(
                    &[Check {
                        subject: Subject::Text,
                        signals: vec![signal],
                    }],
                    About::default(),
                    lang,
                );
                assert!(!own.to_lowercase().contains(page), "{own}");
            }
        }
    }

    #[test]
    fn a_page_the_ai_suspects_gets_advice_about_what_it_wants() {
        let model = Signal::Model {
            category: ScamCategory::Job,
            cited: false,
        };
        for (lang, page, password) in [
            (
                Lang::Km,
                "👉 កុំផ្ញើអត្តសញ្ញាណប័ណ្ណ លេខកូដ ឬលុយ តាមទំព័រនេះ។",
                "កុំបញ្ចូលលេខសម្ងាត់ ឬលេខកូដ OTP លើគេហទំព័រនេះ។",
            ),
            (
                Lang::En,
                "👉 Don't send ID papers, codes or money through this page.",
                "Don't enter a password or OTP code on this site.",
            ),
        ] {
            let reply = |signals| render(&[link_check(signals)], About::default(), lang);
            let suspected = reply(vec![model]);
            assert!(
                suspected.contains(page) && !suspected.contains(password),
                "{suspected}"
            );
            let both = reply(vec![Signal::PasswordPage, model]);
            assert!(both.contains(&format!("{page} {password}")), "{both}");
            let rules_only = reply(vec![Signal::NewDomain]);
            assert!(rules_only.contains(password) && !rules_only.contains(page));
        }
    }

    #[test]
    fn every_reply_sends_user_to_bank_app_and_never_says_safe() {
        for lang in [Lang::Km, Lang::En] {
            let render_km = |checks: &[Check]| render(checks, About::default(), lang);
            let replies = [
                screenshot_unread(lang),
                render_km(&[]),
                render_km(&[khqr::check(INDIVIDUAL_KHR_500)]),
                render_km(&[check_with(vec![Signal::ChecksumInvalid], false)]),
                render_km(&[check_with(vec![Signal::Expired], true)]),
                render_km(&[check_with(vec![Signal::NotKhqr], false)]),
                render_km(&[link_check(vec![
                    Signal::Lookalike("ABA"),
                    Signal::NewDomain,
                ])]),
                render_km(&[link_check(vec![])]),
                render_km(&[crate::analyzers::text::check("សូមផ្ញើលេខកូដ OTP មកខ្ញុំ")]),
                render_km(&[crate::analyzers::text::check("See you at the café at 6")]),
                render_km(&[Check {
                    subject: Subject::Text,
                    signals: vec![Signal::ModelUnavailable],
                }]),
                render_km(&[Check {
                    subject: Subject::Text,
                    signals: vec![Signal::Model {
                        category: ScamCategory::Prize,
                        cited: false,
                    }],
                }]),
            ];
            for reply in replies {
                let reminded = reply.contains(BANK_APP_ADVICE.get(lang))
                    || reply.contains(ACTED_ADVICE.get(lang));
                assert!(reminded, "{reply}");
                assert!(!reply.contains("សុវត្ថិភាព") && !reply.to_lowercase().contains("safe"));
            }
        }
    }

    #[test]
    fn high_risk_never_suggests_paying_but_says_what_to_do_if_you_did() {
        let otp = render(
            &[crate::analyzers::text::check(
                "Send me the OTP code you just received",
            )],
            About::default(),
            Lang::En,
        );
        assert!(!otp.contains(BANK_APP_ADVICE.en), "{otp}");
        assert!(
            otp.contains(ACTED_ADVICE.en) && !otp.contains("blockquote"),
            "{otp}"
        );
        let edited_qr = render_km(&[check_with(vec![Signal::ChecksumInvalid], false)]);
        assert!(edited_qr.contains(BANK_APP_ADVICE.km));
        let fake_link = render(
            &[
                crate::analyzers::text::check(
                    "Your ABA account will be locked today. Verify now at the link below.",
                ),
                link_check(vec![Signal::Lookalike("ABA"), Signal::NewDomain]),
            ],
            About::default(),
            Lang::En,
        );
        assert!(
            fake_link.contains("💬 Message · 🟠 Suspicious"),
            "{fake_link}"
        );
        assert!(!fake_link.contains("⚪"), "{fake_link}");
    }

    #[test]
    fn flagged_messages_naming_a_bank_say_whom_to_contact() {
        use crate::analyzers::contacts;
        let otp = || Check {
            subject: Subject::Text,
            signals: vec![Signal::OtpRequest],
        };
        let wing = About {
            names: contacts::mentioned("Wing support here"),
            ..About::default()
        };
        let reply = render(&[otp()], wing, Lang::En);
        assert!(
            reply.contains("📞 To check, contact Wing: hotline 023 999 989"),
            "{reply}"
        );
        let clean = Check {
            subject: Subject::Text,
            signals: vec![],
        };
        assert!(!render(&[clean], wing, Lang::En).contains("📞"));
        let listed = About {
            number_of: contacts::owner_of("85523999989"),
            ..About::default()
        };
        let reply = render(&[otp()], listed, Lang::Km);
        assert!(
            reply.contains("📞 នេះជាហតឡាញ 023 999 989 របស់ Wing"),
            "{reply}"
        );
        assert!(!reply.to_lowercase().contains("unofficial"));
    }

    #[test]
    fn what_a_voice_message_said_is_folded_and_cannot_render_as_a_link() {
        let check = Check {
            subject: Subject::Text,
            signals: vec![Signal::OtpRequest],
        };
        let long = format!("Send the OTP to <b>evil.example</b> {}", "x".repeat(400));
        let about = About {
            heard: Some(&long),
            ..About::default()
        };
        let reply = render(&[check], about, Lang::En);
        let fold = reply.split("<blockquote expandable>").nth(1).unwrap();
        assert!(fold.starts_with("ℹ️ Details\n🎙 What I heard:"), "{reply}");
        assert!(fold.contains("&lt;b&gt;evil[.]example&lt;/b&gt;") && fold.contains("…"));
    }

    #[test]
    fn valid_reply_shows_payee() {
        let reply = render_km(&[khqr::check(INDIVIDUAL_KHR_500)]);
        assert!(reply.contains("jonhsmith@nbcq") && reply.contains("500 KHR"));
    }

    #[test]
    fn a_long_reply_loses_details_but_not_its_verdict_or_reminder() {
        let links: Vec<Check> = (0..40)
            .map(|n| {
                let mut check = link_check(vec![Signal::Lookalike("ABA"), Signal::NewDomain]);
                if let Subject::Link(link) = &mut check.subject {
                    link.host = format!("aba-verify-{n}.top");
                }
                check
            })
            .collect();
        for lang in [Lang::Km, Lang::En] {
            let short = render(&links[..1], About::default(), lang);
            assert_eq!(fit(&short).as_deref(), Some(short.as_str()));
            let long = render(&links, About::default(), lang);
            assert!(shown_utf16(&long) > MAX_MESSAGE_UTF16);
            let fitted = fit(&long).unwrap();
            assert!(shown_utf16(&fitted) <= MAX_MESSAGE_UTF16);
            let verdict = long.split_once("<blockquote").unwrap().0;
            assert!(fitted.starts_with(verdict) && fitted.ends_with("</blockquote>"));
            assert!(fitted.contains(&escape(ACTED_ADVICE.get(lang))), "{fitted}");
            for text in [help(Ai::Shared, lang), PRIVACY.get(Ai::Shared, lang)] {
                assert!(text.encode_utf16().count() <= MAX_MESSAGE_UTF16);
            }
        }
        assert_eq!(fit(&"a".repeat(MAX_MESSAGE_UTF16 + 1)), None);
        let escaped = "&lt;".repeat(MAX_MESSAGE_UTF16);
        assert_eq!(fit(&escaped).as_deref(), Some(escaped.as_str()));
    }

    #[test]
    fn fixed_answers_never_say_safe() {
        for lang in [Lang::Km, Lang::En] {
            for (name, ai) in Intent::NAMES
                .iter()
                .flat_map(|name| Ai::ALL.map(|ai| (name, ai)))
            {
                let intent: Intent = serde_json::from_value(serde_json::json!(name)).unwrap();
                let Some(answer) = answer(intent, lang, ai) else {
                    continue;
                };
                assert!(!answer.contains("សុវត្ថិភាព") && !answer.to_lowercase().contains("safe"));
            }
            for fixed in [
                FROM_TELEGRAM.get(lang),
                REPLY_FAILED.get(lang),
                TOO_SHORT.get(lang),
                UNCHECKABLE.get(lang),
                OWN_ANSWER.get(lang),
                NEW_WORDS_UNKNOWN.get(lang),
                AI_IS_DOWN.get(lang),
                GUARD_HOW.get(lang),
                GUARD_IN_GROUP.get(lang),
                GUARD_ON.get(lang),
                GUARD_OFF.get(lang),
                &guard_warning("Sok", "", false, lang),
                &guard_warning("Sok", "", true, lang),
                &suggestion_preview("", lang),
                help(Ai::Shared, lang),
            ] {
                assert!(!fixed.contains("សុវត្ថិភាព") && !fixed.to_lowercase().contains("safe"));
            }
            // Shared by every kind of report, so none of them may assume a QR code.
            for shared in [REPORT_LIMIT, REPORT_FAILED, FORGET_FAILED] {
                assert!(!shared.get(lang).contains("QR"));
            }
            assert!(
                help(Ai::Shared, lang).contains("🚩") && HOW_TO_REPORT.get(lang).contains("🚩")
            );
        }
    }

    #[test]
    fn a_guard_warnings_name_can_not_act_as_a_tag_or_a_link() {
        let shown = |name: &str| {
            let text = guard_warning(name, "", false, Lang::En);
            let name = text.strip_prefix("🛡 <b>Careful with ").unwrap();
            name.split_once("</b>\n").unwrap().0.to_owned()
        };
        assert_eq!(
            shown("<b>t.me/x</b>\u{202E}"),
            "&lt;b&gt;t[.]me/x&lt;/b&gt;"
        );
        assert_eq!(shown("Dara \u{061C}(@evil_help)"), "Dara (＠evil_help)");
        assert_eq!(shown("tg://resolve?domain=x"), "tg[:]//resolve?domain=x");
        assert_eq!(shown("Dara /forget"), "Dara ／forget");
        assert_eq!(shown("Dara:/forget"), "Dara[:]／forget");
        assert_eq!(shown("Dara #ababank #ជំនួយ #"), "Dara [#]ababank [#]ជំនួយ #");
        assert_eq!(shown("Cafe #2 #២"), "Cafe #2 #២");
        assert_eq!(shown("Cafe #2nd #2_go"), "Cafe [#]2nd [#]2_go");
        assert_eq!(shown("Da\u{2028}ra\u{2029}"), "Dara");
        assert_eq!(shown("Dara 012 345 678"), "Dara ••• ••• •••");
        assert_eq!(shown("០១២.៣៤៥ ①"), "•••.••• •");
        assert_eq!(shown("Dara 16888"), "Dara 16888");
        assert_eq!(shown("សុខ A/B"), "សុខ A/B");
        for blank in [
            "",
            " ",
            "\u{202E}",
            "\u{3164}",
            "\u{200B} \u{2800}",
            "\u{34F}",
            "\u{AD}\u{2062}",
            "\u{E0041}",
            "\u{17B4}",
            "\u{115F} \u{FFA0}",
        ] {
            assert_eq!(shown(blank), "someone", "{blank:?}");
            assert!(guard_warning(blank, "", false, Lang::Km).contains("<b>ប្រយ័ត្នជាមួយ អ្នកម្នាក់</b>"));
        }
    }

    #[test]
    fn a_quiet_warning_shows_no_number_from_a_forwarded_name() {
        let checks = [check_with(vec![Signal::OtpRequest], false)];
        for (asked, shown) in [(true, "Dara 012345678"), (false, "Dara •••••••••")]
        {
            let about = About {
                forwarded_from: Some("Dara 012345678"),
                asked,
                ..About::default()
            };
            let text = render(&checks, about, Lang::En);
            assert!(text.contains(shown), "{text}");
        }
    }

    #[test]
    fn a_warning_about_only_an_app_says_so() {
        for (lang, says) in [
            (
                Lang::Km,
                "\nគេទើបផ្ញើ app Android មកអ្នក។ គណនីដែលត្រូវគេលួច ច្រើនតែផ្ញើ file បែបនេះ។ សូមតេសួរគេសិន មុនពេលដំឡើង។\n\nverdict",
            ),
            (
                Lang::En,
                "\nThey just sent you an Android app. Stolen accounts often send files like this. Call them before you install it.\n\nverdict",
            ),
        ] {
            assert!(guard_warning("Sok", "verdict", true, lang).ends_with(says));
            assert!(!guard_warning("Sok", "verdict", false, lang).contains("Android"));
        }
    }

    #[test]
    fn a_guard_warning_keeps_its_verdict_as_it_is() {
        let verdict = render_km(&[check_with(vec![Signal::ChecksumInvalid], false)]);
        for lang in [Lang::Km, Lang::En] {
            assert!(
                guard_warning("Sok", &verdict, false, lang).ends_with(&format!("\n\n{verdict}"))
            );
        }
    }

    #[test]
    fn scam_cards_say_how_to_spot_it_and_where_to_report() {
        for lang in [Lang::Km, Lang::En] {
            let guide = scams_guide(lang);
            assert!(guide.ends_with(SCAMS_REPORT.get(lang)));
            assert!(guide.contains("/quiz"), "{guide}");
            for scam in Scam::ALL {
                let card = scam.steps(lang);
                assert_eq!(Lang::of(&card), Some(lang), "{card}");
                assert!(card.starts_with(scam.button(lang)));
                assert!(card.ends_with(SCAMS_REPORT.get(lang)));
                assert_eq!(card.matches("\n\n").count(), 4, "{card}");
                assert!(!card.contains("សុវត្ថិភាព") && !card.to_lowercase().contains("safe"));
            }
            // Hotline numbers change; the guide points to the bank's own and the police app.
            let all: String = Scam::ALL.iter().map(|scam| scam.steps(lang)).collect();
            assert!(!all.chars().any(|c| c.is_ascii_digit()), "{all}");
            assert!(SCAMS_REPORT.get(lang).contains("Kapea Scams"));
        }
    }

    #[test]
    fn a_qr_with_no_signs_warns_that_its_name_can_be_faked() {
        let found = khqr::check(INDIVIDUAL_KHR_500);
        assert!(found.signals.is_empty());
        for (lang, advice) in [
            (
                Lang::Km,
                "ឈ្មោះលើ QR អាចក្លែងបាន។ ពេលស្កេន សូមមើលឈ្មោះម្ចាស់គណនីក្នុង app ធនាគារ។ បើ QR ដាក់ឈ្មោះអ្នកផ្ទាល់ តែគេឱ្យអ្នកបង់លុយ នោះជាការបោកប្រាស់ហើយ។",
            ),
            (
                Lang::En,
                "The name in a QR can be faked. When you scan it, check the account owner's name in your bank app. If the QR has your own name but someone tells you to pay, it's a scam.",
            ),
        ] {
            let reply = render(std::slice::from_ref(&found), About::default(), lang);
            assert!(reply.contains(&escape(advice)), "{reply}");
        }
    }

    #[test]
    fn the_job_guide_covers_fake_applications() {
        for (lang, parts) in [
            (Lang::Km, ["bot ក្នុង Telegram", "«ផ្ទៀងផ្ទាត់គណនី»"]),
            (
                Lang::En,
                ["through a Telegram bot", "\"verify your account\""],
            ),
        ] {
            for text in [Scam::Jobs.steps(lang), Scam::Jobs.warning(lang)] {
                for part in parts {
                    assert!(text.contains(part), "{part}: {text}");
                }
                assert!(text.encode_utf16().count() <= MAX_MESSAGE_UTF16, "{text}");
            }
        }
    }

    #[test]
    fn a_fee_after_hiring_is_told_as_a_fake_job() {
        use crate::analyzers::text::check;
        for (text, category) in [
            (
                "You got the job! Pay a $15 uniform fee before you start",
                ScamCategory::Job,
            ),
            (
                "You got the job! Pay the $15 registration fee first to start work",
                ScamCategory::Job,
            ),
            (
                "អ្នកបានជាប់ការងារហើយ សូមបង់ថ្លៃកាតបុគ្គលិក ៥ដុល្លារ មុនចូលធ្វើការ",
                ScamCategory::Job,
            ),
        ] {
            let check = check(text);
            assert_eq!(decide(&check), Level::Suspicious, "{text}");
            assert_eq!(scam_category(&check), Some(category), "{text}");
            assert_eq!(check.signals, [Signal::HiringFee], "{text}");
            for lang in [Lang::Km, Lang::En] {
                let card = Scam::of(category).unwrap();
                let how = how_line(card, Level::Suspicious, lang);
                let reply = render(std::slice::from_ref(&check), asked(), lang);
                assert!(reply.contains(&how), "{reply}");
                let fee = reason(Signal::UpfrontFee, lang);
                assert_eq!(reply.matches(&fee).count(), 1, "{reply}");
            }
        }
    }

    #[test]
    fn paying_to_verify_is_named_a_job_scam_only_when_it_is_about_work() {
        use crate::analyzers::text::check;
        for (text, category) in [
            (
                "Pay 10,000 riel to verify your account for your salary.",
                ScamCategory::Job,
            ),
            (
                "Scan this QR to verify your account.",
                ScamCategory::Account,
            ),
        ] {
            assert_eq!(scam_category(&check(text)), Some(category), "{text}");
        }
    }

    #[test]
    fn every_category_maps_to_its_card_or_to_none() {
        use ScamCategory as C;
        for (category, scam) in [
            (C::Loan, Some(Scam::Loans)),
            (C::Job, Some(Scam::Jobs)),
            (C::Otp, Some(Scam::Codes)),
            (C::Prize, Some(Scam::Prize)),
            (C::Account, Some(Scam::Links)),
            (C::Authority, Some(Scam::Officials)),
            (C::Investment, Some(Scam::Investment)),
            (C::Mule, Some(Scam::MoveMoney)),
            (C::Family, Some(Scam::Family)),
            (C::Telegram, Some(Scam::Telegram)),
            (C::Malware, Some(Scam::Apps)),
            (C::Charity, None),
            (C::Shop, Some(Scam::Shopping)),
            (C::Gambling, None),
            (C::Extortion, Some(Scam::Sextortion)),
            (C::Recruitment, Some(Scam::Jobs)),
            (C::OtherScam, None),
            (C::None, None),
        ] {
            assert_eq!(Scam::of(category), scam, "{category:?}");
        }
    }

    #[test]
    fn checks_without_a_category_still_find_a_card() {
        use crate::analyzers::file::Scans;
        let apk = Check {
            subject: Subject::File(Box::new(FileInfo {
                name: "photo.jpg".to_owned(),
                real: Some(FileKind::AndroidApp),
                scans: Scans::default(),
                unread: None,
                package: None,
                powers: Vec::new(),
                links: Vec::new(),
                inside: Vec::new(),
                qrs: Vec::new(),
                pictures: Pictures::default(),
            })),
            signals: vec![Signal::DisguisedFile {
                shown: FileKind::Image,
                real: FileKind::AndroidApp,
            }],
        };
        assert_eq!(card_for(&apk), Some(Scam::Apps));

        let lookalike = link_check(vec![Signal::Lookalike("ABA"), Signal::NewDomain]);
        assert_eq!(decide(&lookalike), Level::HighRisk);
        assert_eq!(card_for(&lookalike), Some(Scam::Links));
        let phishing = link_check(vec![Signal::KnownBadSite(Threat::Phishing)]);
        assert_eq!(card_for(&phishing), Some(Scam::Links));
        for signal in [
            Signal::KnownMalwareLink,
            Signal::KnownBadSite(Threat::Malware),
            Signal::KnownBadSite(Threat::UnwantedSoftware),
            Signal::DownloadsProgram(FileKind::AndroidApp),
        ] {
            assert_eq!(
                card_for(&link_check(vec![signal])),
                Some(Scam::Apps),
                "{signal:?}"
            );
        }

        let otp = crate::analyzers::text::check("Send me the OTP code now");
        assert_eq!(card_for(&otp), Some(Scam::Codes));
        let loan = Check {
            subject: Subject::Text,
            signals: vec![Signal::LoanBait, Signal::UpfrontFee],
        };
        assert_eq!(card_for(&loan), Some(Scam::Loans));

        let edited = INDIVIDUAL_KHR_500.replace("5303116", "5303840");
        let edited = khqr::check(&edited);
        assert!(edited.signals.contains(&Signal::ChecksumInvalid));
        assert_eq!(card_for(&edited), None);
    }

    #[test]
    fn no_card_speaks_as_the_bot() {
        assert_eq!(Scam::ALL.len(), 13);
        for scam in Scam::ALL {
            let km = scam.warning(Lang::Km);
            assert!(!km.contains("ខ្ញុំ"), "{km}");
            let en = scam.warning(Lang::En).replace("t.me/", "");
            let speaks = en
                .split(|c: char| !c.is_ascii_alphabetic())
                .any(|word| matches!(word, "I" | "me" | "Me" | "my" | "My"));
            assert!(!speaks, "{en}");
        }
    }

    #[test]
    fn own_pages_are_recognised_only_when_unchanged() {
        for lang in [Lang::Km, Lang::En] {
            for scam in Scam::ALL {
                let sent = format!("{BOT_LINK}\n{}", scam.alert(lang));
                for page in [scam.warning(lang), scam.steps(lang), sent] {
                    assert!(is_own_page(&page), "{page}");
                    assert!(is_own_page(&format!("\n {page} \n")), "{page}");
                    for changed in [
                        format!("{page} now"),
                        format!("now {page}"),
                        format!("{page}\nhttps://aba-verify.top/login"),
                    ] {
                        assert!(!is_own_page(&changed), "{changed}");
                    }
                }
            }
            let answer = OWN_PAGE.get(lang);
            assert!(!answer.contains("សុវត្ថិភាព") && !answer.to_lowercase().contains("safe"));
        }
        assert!(!is_own_page(""));
    }

    #[test]
    fn every_quiz_page_is_the_bots_own_only_when_unchanged() {
        let mut pages = Vec::new();
        for lang in [Lang::Km, Lang::En] {
            for (i, question) in quiz::QUESTIONS.iter().enumerate() {
                let q = i + 1;
                for n in 1..=5 {
                    let page = quiz::question_page(n, question, lang);
                    pages.push((format!("{lang:?} Q{q} question ({n}/5)"), page));
                }
                for right in [true, false] {
                    let page = quiz::answer_page(question, right, lang);
                    pages.push((format!("{lang:?} Q{q} answer, right={right}"), page));
                }
            }
            for score in 0..=5 {
                let page = quiz::score_page(score, lang);
                pages.push((format!("{lang:?} score page {score}"), page));
            }
        }
        let unrecognised: Vec<String> = pages
            .iter()
            .filter(|(_, page)| !is_own_page(page))
            .map(|(name, page)| {
                format!("{name}: {:?}", decide(&crate::analyzers::text::check(page)))
            })
            .collect();
        assert!(
            unrecognised.is_empty(),
            "{} of {} not recognised:\n{}",
            unrecognised.len(),
            pages.len(),
            unrecognised.join("\n")
        );
        for (_, page) in &pages {
            for changed in [
                format!("{page} now"),
                format!("now {page}"),
                format!("{page}\nhttps://aba-verify.top/login"),
            ] {
                assert!(!is_own_page(&changed), "{changed}");
            }
        }
    }

    #[test]
    fn a_shared_quiz_score_is_the_bots_own_text() {
        for lang in [Lang::Km, Lang::En] {
            for score in 0..=5 {
                let shared = quiz::shared_score(score, lang);
                assert!(is_own_page(&shared), "{shared}");
                assert!(!is_own_page(&format!("{shared} https://aba-verify.top")));
            }
        }
    }

    #[test]
    fn warnings_carry_the_card_and_where_to_check() {
        for lang in [Lang::Km, Lang::En] {
            let check = match lang {
                Lang::Km => "🔎 សង្ស័យសារណា ផ្ញើទៅឆែកសិន៖ t.me/CheckSen_bot",
                Lang::En => "🔎 Not sure about a message? Check it first: t.me/CheckSen_bot",
            };
            for scam in Scam::ALL {
                let warning = scam.warning(lang);
                let card = scam.card();
                for part in [&card.title, &card.how, &card.spot, &card.act] {
                    assert!(warning.contains(part.get(lang)), "{warning}");
                }
                assert!(warning.starts_with(scam.button(lang)), "{warning}");
                assert!(warning.ends_with(check), "{warning}");
                assert!(!warning.contains(SCAMS_REPORT.get(lang)), "{warning}");
                assert!(!warning.contains("សុវត្ថិភាព") && !warning.to_lowercase().contains("safe"));
                assert!(warning.encode_utf16().count() <= 4_096, "{warning}");
            }
        }
    }

    #[test]
    fn telegram_login_codes_are_not_treated_as_payments() {
        let check = khqr::check("tg://login?token=AQIDBAUG");
        for lang in [Lang::Km, Lang::En] {
            let reply = render(
                &[khqr::check("tg://login?token=AQIDBAUG")],
                About::default(),
                lang,
            );
            assert!(reply.contains(Level::HighRisk.label(lang)), "{reply}");
            assert!(reply.contains("Settings → Devices"), "{reply}");
            assert!(!reply.contains("KHQR"), "{reply}");
            assert!(!reply.contains("Don't pay with this QR"), "{reply}");
            assert!(!reply.contains("កុំបង់ប្រាក់តាម QR"), "{reply}");
        }
        assert_eq!(scam_category(&check), Some(ScamCategory::Telegram));
    }

    #[test]
    fn the_guide_covers_telegram_account_theft() {
        let card = Scam::Telegram.steps(Lang::En);
        for part in ["QR", "vote", "Settings → Devices", "Two-Step Verification"] {
            assert!(card.contains(part), "{part}: {card}");
        }
        assert!(Scam::ALL.contains(&Scam::Telegram));
    }

    #[test]
    fn flagged_replies_with_details_point_to_the_scams_guide() {
        let fake_link = render(
            &[link_check(vec![
                Signal::Lookalike("ABA"),
                Signal::NewDomain,
            ])],
            About::default(),
            Lang::En,
        );
        let fold = fake_link.split("<blockquote expandable>").nth(1).unwrap();
        assert!(fold.contains(SCAMS_POINTER.en), "{fake_link}");
        let plain = render(&[link_check(vec![])], About::default(), Lang::En);
        assert!(!plain.contains("/scams"), "{plain}");
        let otp = render(
            &[crate::analyzers::text::check("Send me the OTP code now")],
            About::default(),
            Lang::Km,
        );
        assert!(!otp.contains("blockquote"), "{otp}");
    }

    fn how_line(scam: Scam, level: Level, lang: Lang) -> String {
        let prefix = match (level, lang) {
            (Level::HighRisk, Lang::Km) => "📖 របៀបដែលគេបោក៖",
            (Level::HighRisk, Lang::En) => "📖 How this scam works:",
            (_, Lang::Km) => "📖 បើជាការបោកប្រាស់ គេច្រើនធ្វើបែបនេះ៖",
            (_, Lang::En) => "📖 If it's a scam, this is how it usually goes:",
        };
        escape(&format!("{prefix} {}", scam.card().how.get(lang)))
    }

    fn card_for(check: &Check) -> Option<Scam> {
        Scam::for_check(check, std::slice::from_ref(check))
    }

    fn asked() -> About<'static> {
        About {
            asked: true,
            ..About::default()
        }
    }

    fn text_check(signals: Vec<Signal>) -> Check {
        Check {
            subject: Subject::Text,
            signals,
        }
    }

    #[test]
    fn a_flagged_reply_explains_the_scam_just_above_the_guide() {
        let high = text_check(vec![Signal::OtpRequest]);
        let suspicious = text_check(vec![Signal::LoanBait]);
        for lang in [Lang::Km, Lang::En] {
            for (check, level, scam) in [
                (&high, Level::HighRisk, Scam::Codes),
                (&suspicious, Level::Suspicious, Scam::Loans),
            ] {
                assert_eq!(decide(check), level);
                let reply = render(std::slice::from_ref(check), asked(), lang);
                let how = how_line(scam, level, lang);
                let pointer = SCAMS_POINTER.get(lang);
                assert!(
                    reply.ends_with(&format!("{how}\n\n{pointer}</blockquote>")),
                    "{reply}"
                );
                assert_eq!(reply.matches("📖").count(), 1, "{reply}");
                assert!(!reply.contains("សុវត្ថិភាព") && !reply.to_lowercase().contains("safe"));
            }
        }
    }

    #[test]
    fn the_story_told_matches_the_warning() {
        let rows = [
            (Signal::PayToVerify, ScamCategory::Account, None),
            (Signal::RemoteAccess, ScamCategory::Account, None),
            (Signal::AccountRental, ScamCategory::Mule, None),
            (Signal::FakeDocument, ScamCategory::Authority, None),
            (Signal::WrongTransfer, ScamCategory::Shop, None),
            (
                Signal::InstallFromLink,
                ScamCategory::Malware,
                Some(Scam::Apps),
            ),
            (
                Signal::PastTheWarning,
                ScamCategory::Malware,
                Some(Scam::Apps),
            ),
            (
                Signal::ReturnTransfer,
                ScamCategory::Mule,
                Some(Scam::Shopping),
            ),
        ];
        let model = Signal::Model {
            category: ScamCategory::Otp,
            cited: true,
        };
        for (signal, category, card) in rows {
            // The model's category is no second story under a rule's reason.
            for signals in [vec![signal, Signal::Urgency], vec![signal, model]] {
                let check = text_check(signals);
                assert_eq!(scam_category(&check), Some(category), "{signal:?}");
                assert_eq!(card_for(&check), card, "{signal:?}");
                for lang in [Lang::Km, Lang::En] {
                    let reply = render(std::slice::from_ref(&check), asked(), lang);
                    match card {
                        Some(card) => {
                            let how = how_line(card, decide(&check), lang);
                            assert!(reply.contains(&how), "{reply}");
                        }
                        None => assert!(!reply.contains("📖"), "{reply}"),
                    }
                }
            }
        }
        let otp = text_check(vec![Signal::PayToVerify, Signal::OtpRequest]);
        assert_eq!(card_for(&otp), Some(Scam::Codes));
        let reply = render(&[otp], asked(), Lang::En);
        let how = how_line(Scam::Codes, Level::HighRisk, Lang::En);
        assert!(reply.contains(&how), "{reply}");
        assert_eq!(card_for(&text_check(vec![model])), Some(Scam::Codes));
    }

    #[test]
    fn an_uncited_guess_never_makes_a_check_high_risk() {
        let guess = Signal::Model {
            category: ScamCategory::Account,
            cited: false,
        };
        for signals in [
            [Signal::BrandClaim("ABA"), Signal::PasswordPage],
            [Signal::PasswordPage, Signal::BrandClaim("ABA")],
            [Signal::LoanBait, Signal::JobBait],
        ] {
            for at in 0..=signals.len() {
                let mut signals = signals.to_vec();
                signals.insert(at, guess);
                let check = text_check(signals.clone());
                assert_eq!(decide(&check), Level::Suspicious, "{signals:?}");
            }
        }
    }

    #[test]
    fn the_story_follows_the_headline() {
        let model = |category| Signal::Model {
            category,
            cited: true,
        };
        use Signal as S;
        let rows = [
            // Ties go to the headline, not the last rule.
            (vec![S::LoanBait, S::FakeDocument], Some(Scam::Loans)),
            (
                vec![S::MoveMoneyOut, S::TelegramTakeover],
                Some(Scam::MoveMoney),
            ),
            (vec![S::PasteCommand], None),
            (vec![S::Extortion], None),
            (vec![S::FaceScan, S::LoanBait], None),
            (vec![model(ScamCategory::Mule), S::Urgency], None),
            (vec![model(ScamCategory::Extortion), S::Urgency], None),
            (vec![S::AccountThreat], None),
            (vec![model(ScamCategory::Account), S::Urgency], None),
            (vec![S::AuthorityThreat, S::PrizeBait], Some(Scam::Prize)),
            (vec![S::AuthorityThreat, S::ShopBait], Some(Scam::Officials)),
            (
                vec![
                    S::AuthorityThreat,
                    S::PrizeBait,
                    model(ScamCategory::Authority),
                ],
                None,
            ),
            (vec![S::UpfrontFee, S::LoanBait], Some(Scam::Loans)),
            (
                vec![S::UpfrontFee, model(ScamCategory::Investment)],
                Some(Scam::Investment),
            ),
            (vec![S::PayBeforeMeeting, S::JobBait], Some(Scam::Jobs)),
            // The model's headline and the rule under it must tell the same story.
            (vec![S::LoanBait, model(ScamCategory::Prize)], None),
            (vec![S::LoanBait, model(ScamCategory::OtherScam)], None),
            (vec![S::DonationRequest, model(ScamCategory::Prize)], None),
            (
                vec![S::JobBait, model(ScamCategory::Recruitment)],
                Some(Scam::Jobs),
            ),
            (vec![S::PaymentRedirect, S::ShopBait], Some(Scam::Shopping)),
            // The headline is about the fee, not about an official.
            (vec![S::AuthorityThreat, S::UpfrontFee], None),
            (vec![S::UpfrontFee, S::AuthorityThreat, S::Urgency], None),
            (vec![S::AuthorityThreat], Some(Scam::Officials)),
            (
                vec![S::AuthorityThreat, S::UpfrontFee, S::PrizeBait],
                Some(Scam::Prize),
            ),
        ];
        for (signals, card) in rows {
            let check = text_check(signals.clone());
            assert_eq!(card_for(&check), card, "{signals:?}");
            for lang in [Lang::Km, Lang::En] {
                let reply = render(std::slice::from_ref(&check), asked(), lang);
                match card {
                    Some(card) => {
                        let how = how_line(card, decide(&check), lang);
                        assert!(reply.contains(&how), "{signals:?}: {reply}");
                    }
                    None => assert!(!reply.contains("📖"), "{signals:?}: {reply}"),
                }
            }
        }
    }

    #[test]
    fn a_scam_that_asks_for_a_tax_is_not_told_as_a_police_call() {
        use ScamCategory as C;
        let police = [Lang::Km, Lang::En].map(|lang| reason(Signal::AuthorityThreat, lang));
        for (message, category, card) in [
            (
                "Congratulations! You won a car in our lucky draw. Pay the tax first to receive your prize.",
                C::Prize,
                Scam::Prize,
            ),
            (
                "You won $5,000! To claim your prize, pay the 5% tax to this account.",
                C::Prize,
                Scam::Prize,
            ),
            (
                "អបអរសាទរ! អ្នកបានឈ្នះរង្វាន់រថយន្ត។ សូមបង់ពន្ធជាមុន ដើម្បីទទួលរង្វាន់។",
                C::Prize,
                Scam::Prize,
            ),
            (
                "អ្នកបានឈ្នះរង្វាន់ $5000 សូមផ្ទេរថ្លៃពន្ធដារមកគណនីនេះជាមុន",
                C::Prize,
                Scam::Prize,
            ),
            (
                "Guaranteed profit 20% a day. To withdraw, pay the tax first.",
                C::Investment,
                Scam::Investment,
            ),
            (
                "Fast loan, no guarantor. Pay the processing fee and tax first, then we transfer the money.",
                C::Loan,
                Scam::Loans,
            ),
            (
                "កម្ចីរហ័ស មិនត្រូវការអ្នកធានា។ បង់ថ្លៃសេវា និងពន្ធដារជាមុន យើងផ្ទេរលុយភ្លាម",
                C::Loan,
                Scam::Loans,
            ),
            (
                "Work from home, earn $50 a day. Pay the $10 tax to start.",
                C::Job,
                Scam::Jobs,
            ),
        ] {
            let checks = [crate::analyzers::text::check(message)];
            assert_eq!(scam_category(&checks[0]), Some(category), "{message}");
            assert_eq!(
                Scam::for_check(&checks[0], &checks),
                Some(card),
                "{message}"
            );
            for lang in [Lang::Km, Lang::En] {
                let reply = render(&checks, asked(), lang);
                let how = how_line(card, decide(&checks[0]), lang);
                assert!(reply.contains(&how), "{message}: {reply}");
                let shown = reply.split(FOLD.0).next().unwrap();
                assert!(
                    !police.iter().any(|police| shown.contains(police)),
                    "{shown}"
                );
            }
        }
        let police = text_check(vec![Signal::AuthorityThreat, Signal::Urgency]);
        assert_eq!(scam_category(&police), Some(C::Authority));
    }

    #[test]
    fn every_bait_tells_which_scam_the_tax_belongs_to() {
        use ScamCategory as C;
        for (bait, category) in [
            (Signal::PrizeBait, C::Prize),
            (Signal::LoanBait, C::Loan),
            (Signal::JobBait, C::Job),
            (Signal::PayToVerifyForWork, C::Job),
            (Signal::FakeHiring, C::Job),
            (Signal::HiringFee, C::Job),
            (Signal::InvestmentBait, C::Investment),
        ] {
            for signals in [
                vec![bait, Signal::AuthorityThreat],
                vec![Signal::AuthorityThreat, bait],
            ] {
                let check = text_check(signals);
                assert!(is_only_the_tax(&check, Signal::AuthorityThreat), "{bait:?}");
                assert!(!is_only_the_tax(&check, bait), "{bait:?}");
                assert_eq!(scam_category(&check), Some(category), "{bait:?}");
                assert_eq!(top_signal(&check, decide(&check)), Some(bait));
                assert_eq!(card_for(&check), Scam::of(category), "{bait:?}");
            }
        }
        let police = text_check(vec![Signal::AuthorityThreat, Signal::UpfrontFee]);
        assert!(!is_only_the_tax(&police, Signal::AuthorityThreat));
    }

    #[test]
    fn a_fake_link_is_only_told_with_a_flagged_link() {
        for message in [
            "Your ABA account is locked. Reply to this message to verify it.",
            "គណនីរបស់អ្នកត្រូវបានបិទ សូមឆ្លើយតបសារនេះដើម្បីផ្ទៀងផ្ទាត់",
        ] {
            let text = || crate::analyzers::text::check(message);
            assert!(text().signals.contains(&Signal::AccountThreat));
            for (checks, card) in [
                (vec![text()], None),
                (vec![text(), link_check(vec![])], None),
                (
                    vec![text(), link_check(vec![Signal::Punycode])],
                    Some(Scam::Links),
                ),
            ] {
                assert_eq!(scam_category(&checks[0]), Some(ScamCategory::Account));
                assert_eq!(Scam::for_check(&checks[0], &checks), card);
                let reply = render(&checks, asked(), Lang::En);
                assert_eq!(reply.contains("📖"), card.is_some(), "{reply}");
            }
        }
        let page = [link_check(vec![Signal::AccountThreat])];
        assert_eq!(Scam::for_check(&page[0], &page), Some(Scam::Links));
        assert!(render(&page, asked(), Lang::En).contains("📖"));
    }

    #[test]
    fn the_explanation_leaves_what_shows_before_the_fold_alone() {
        let fake_link = link_check(vec![Signal::Lookalike("ABA"), Signal::NewDomain]);
        let mut loan_link = link_check(vec![Signal::Lookalike("ABA")]);
        loan_link.signals.push(Signal::LoanBait);
        for check in [
            text_check(vec![Signal::OtpRequest]),
            text_check(vec![Signal::LoanBait]),
            fake_link,
            loan_link,
        ] {
            for lang in [Lang::Km, Lang::En] {
                let before = render(std::slice::from_ref(&check), About::default(), lang);
                let after = render(std::slice::from_ref(&check), asked(), lang);
                if Scam::matching(&check, &[]).is_none() {
                    assert_eq!(after, before);
                    continue;
                }
                assert!(after.contains("📖"), "{after}");
                match before.split_once(FOLD.0) {
                    Some((shown, _)) => {
                        assert_eq!(after.split_once(FOLD.0).unwrap().0, shown)
                    }
                    None => assert!(after.starts_with(&format!("{before}\n\n{}", FOLD.0))),
                }
            }
        }
    }

    #[test]
    fn nothing_is_explained_without_a_kind_of_scam() {
        use crate::analyzers::file::{Content, Scans, inspect};
        let file = || inspect("setup.exe", None, Content::Bytes(b"MZ"), Scans::default());
        for checks in [
            vec![link_check(vec![Signal::NewDomain])],
            vec![link_check(vec![
                Signal::Lookalike("ABA"),
                Signal::NewDomain,
            ])],
            vec![file()],
            vec![text_check(vec![])],
            vec![check_with(vec![Signal::NotKhqr], false)],
        ] {
            for lang in [Lang::Km, Lang::En] {
                let reply = render(&checks, asked(), lang);
                assert!(!reply.contains("📖"), "{reply}");
            }
        }
        // Files have their own steps, even when the kind of scam is known.
        let mut malware = file();
        malware.signals.push(Signal::MalwareFile);
        assert!(scam_category(&malware).is_some());
        assert!(!render(&[malware], asked(), Lang::En).contains("📖"));
    }

    #[test]
    fn only_the_leading_check_is_explained() {
        let loan = text_check(vec![Signal::LoanBait]);
        let otp = text_check(vec![Signal::OtpRequest]);
        assert_eq!(decide(&loan), Level::Suspicious);
        let reply = render(&[loan, otp], asked(), Lang::En);
        assert!(
            reply.contains(&how_line(Scam::Codes, Level::HighRisk, Lang::En)),
            "{reply}"
        );
        assert_eq!(reply.matches("📖").count(), 1, "{reply}");
    }

    #[test]
    fn a_guest_reply_drops_the_explanation_before_the_reminder() {
        let job = text_check(vec![Signal::JobBait, Signal::PayToVerifyForWork]);
        let level = decide(&job);
        for lang in [Lang::Km, Lang::En] {
            let reply = render(std::slice::from_ref(&job), asked(), lang);
            let how = how_line(Scam::Jobs, level, lang);
            assert!(reply.contains(&how), "{reply}");
            let (shown, fold) = reply.split_once(FOLD.0).unwrap();
            let padding = "a".repeat(MAX_MESSAGE_UTF16 - shown_utf16(&reply) + 1);
            let long = format!("{padding}{shown}{}{fold}", FOLD.0);
            let fitted = fit(&long).unwrap();
            assert!(!fitted.contains(&how), "{fitted}");
            assert!(fitted.starts_with(&format!("{padding}{shown}")));
            let reminded = [ACTED_ADVICE, BANK_APP_ADVICE]
                .iter()
                .any(|advice| fitted.contains(&escape(advice.get(lang))));
            assert!(reminded, "{fitted}");
        }
    }

    #[test]
    fn the_explanation_never_pushes_a_chat_reply_over_the_limit() {
        let link = |n: usize, length: usize| {
            let mut check = link_check(vec![
                Signal::Lookalike("ABA"),
                Signal::NewDomain,
                Signal::DisguisedLink,
            ]);
            if let Subject::Link(link) = &mut check.subject {
                link.host = format!("{n}{}.top", "a".repeat(length));
                link.redirected_to = Some(format!("{n}{}.xyz", "b".repeat(length)));
            }
            check
        };
        let checks = |length| {
            let job = text_check(vec![
                Signal::JobBait,
                Signal::PayToVerifyForWork,
                Signal::FakeHiring,
            ]);
            [job, link(1, length), link(2, length), link(3, length)]
        };
        let heard = "ក".repeat(HEARD_CHARS + 1);
        for lang in [Lang::Km, Lang::En] {
            let about = |asked| About {
                heard: Some(&heard),
                asked,
                ..About::default()
            };
            let preface = answer(Intent::AlreadyScammed, lang, Ai::Off);
            let how = how_line(Scam::Jobs, Level::HighRisk, lang);

            let long = reply(preface, &checks(20), about(true), lang);
            assert!(long.contains(&how), "{long}");
            assert!(shown_utf16(&long) <= MAX_MESSAGE_UTF16);

            // Very long addresses leave no room for it.
            let without = reply(preface, &checks(240), about(false), lang);
            let explained = render(&checks(240), about(true), lang);
            assert!(shown_utf16(&without) <= MAX_MESSAGE_UTF16);
            assert!(shown_utf16(&explained) > MAX_MESSAGE_UTF16 - 500);
            assert_eq!(reply(preface, &checks(240), about(true), lang), without);
        }
    }

    #[test]
    fn inline_results_explain_nothing() {
        for lang in [Lang::Km, Lang::En] {
            let short = short(&[text_check(vec![Signal::OtpRequest])], lang).unwrap();
            assert!(!short.text.contains("📖"), "{}", short.text);
        }
    }

    #[test]
    fn deep_links_open_the_matching_answer() {
        for lang in [Lang::Km, Lang::En] {
            assert_eq!(
                start(Some("report"), Ai::Off, lang),
                HOW_TO_REPORT.get(lang)
            );
            assert_eq!(start(Some("codes"), Ai::Off, lang), ABOUT_CODES.get(lang));
            assert_eq!(
                start(Some("help"), Ai::Shared, lang),
                help(Ai::Shared, lang)
            );
            assert_eq!(
                start(Some("privacy"), Ai::Off, lang),
                answer(Intent::AsksPrivacy, lang, Ai::Off).unwrap()
            );
            assert_eq!(start(Some("guard"), Ai::Off, lang), GUARD_HOW.get(lang));
            assert_eq!(
                start(Some("bizChat123"), Ai::Off, lang),
                GUARD_HOW.get(lang)
            );
            assert_eq!(start(Some("nonsense"), Ai::Off, lang), WELCOME.get(lang));
            assert_eq!(start(None, Ai::Off, lang), WELCOME.get(lang));
        }
    }

    #[test]
    fn help_is_short_and_names_every_feature() {
        for lang in [Lang::Km, Lang::En] {
            for ai in Ai::ALL {
                let help = help(ai, lang);
                for feature in [
                    "KHQR",
                    "screenshot",
                    "file",
                    "🚩",
                    "👍",
                    "👎",
                    "📣",
                    "/check",
                    "/protect ",
                    "/protect delete",
                    "/unprotect",
                    "/guard",
                    "/family",
                    "/scams",
                    "/quiz",
                    "/lang",
                    "/suggest",
                    "/forget",
                    "/privacy",
                    "@CheckSen_bot",
                    "🆘",
                ] {
                    assert!(help.contains(feature), "{feature}: {help}");
                }
                assert!(help.chars().count() < 1200, "{}", help.chars().count());
                assert!(
                    help.lines().all(|line| line.chars().count() < 190),
                    "{help}"
                );
            }
        }
    }

    #[test]
    fn help_and_privacy_say_which_ai_sees_messages() {
        let privacy = |ai| answer(Intent::AsksPrivacy, Lang::En, ai).unwrap();
        for lang in [Lang::Km, Lang::En] {
            for notice in [&AI_SHARED, &AI_BACKED, &AI_PRIVATE] {
                assert!(notice.get(lang).contains("QR"));
                let page = lang.pick("អក្សរលើទំព័រក្នុង link", "the text of a page behind a link");
                assert!(notice.get(lang).contains(page));
            }
        }
        for lang in [Lang::Km, Lang::En] {
            let kept = lang.pick("សំណួរ ៣ ចុងក្រោយ", "Your last 3 questions");
            let first = lang.pick("សំណួរដែលអ្នកវាយសួរខ្ញុំ", "Questions you type to me");
            for ai in Ai::ALL {
                let told = start(Some("privacy"), ai, lang);
                assert_eq!(told.contains(kept), ai != Ai::Off, "{told}");
                assert_eq!(told.contains(first), ai == Ai::Backed, "{told}");
                let asks = lang.pick("សំណួរអំពីការបោកប្រាស់", "question about scams");
                assert_eq!(help(ai, lang).contains(asks), ai != Ai::Off);
            }
        }
        assert!(privacy(Ai::Shared).contains("may use them to improve its service"));
        assert!(privacy(Ai::Private).contains("doesn't use them to train its AI"));
        assert!(!privacy(Ai::Private).contains("improve its service"));
        for ai in Ai::ALL {
            let second = privacy(ai).contains("second outside company");
            assert_eq!(second, ai == Ai::Backed);
        }
        for lang in [Lang::Km, Lang::En] {
            let off = answer(Intent::AsksPrivacy, lang, Ai::Off).unwrap();
            assert!(off.contains(AI_OFF.get(lang)), "{off}");
            assert!(!off.contains(AI_SHARED.get(lang)) && !off.contains(AI_PRIVATE.get(lang)));
            let voice = lang.pick("សារសំឡេង", "voice message");
            for ai in Ai::ALL {
                let help = help(ai, lang);
                assert_eq!(help.contains(voice), ai != Ai::Off, "only AI can listen");
                assert!(help.ends_with(JOIN_HELP.get(lang)));
            }
        }
    }

    #[test]
    fn a_text_under_a_banner_is_at_most_six_short_lines() {
        for lang in [Lang::Km, Lang::En] {
            let group = |delete, ai| protected(delete, ai, Ai::Shared, None, lang);
            let notice = format!("\n\n{}", GROUP_USES_AI.get(lang));
            let texts = [
                WELCOME.get(lang).to_owned(),
                scams_guide(lang),
                GUARD_HOW.get(lang).to_owned(),
                GUARD_ON.get(lang).to_owned(),
                family::how_it_works(lang).to_owned(),
                group(false, false),
                group(true, false),
                group(false, true).replace(&notice, ""),
                group(true, true).replace(&notice, ""),
            ];
            for text in texts {
                let text = text.split("\n\n").next().unwrap();
                let lines: Vec<&str> = text.lines().skip(1).collect();
                let icons = lines
                    .iter()
                    .filter(|line| !line.starts_with(char::is_alphabetic));
                assert!((1..=6).contains(&icons.count()), "{text}");
                for line in lines {
                    assert!(line.chars().count() <= 125, "{line}");
                }
            }
        }
    }

    #[test]
    fn the_guard_steps_make_sense_without_the_picture() {
        for lang in [Lang::Km, Lang::En] {
            let steps = GUARD_HOW.get(lang);
            let mut rest = steps;
            for word in [
                "1️⃣",
                "Settings",
                "2️⃣",
                "Chat Automation",
                "iPhone",
                "3️⃣",
                "CheckSen_bot",
                "Add",
            ] {
                rest = rest
                    .split_once(word)
                    .unwrap_or_else(|| panic!("{word}: {steps}"))
                    .1;
            }
        }
    }

    #[test]
    fn privacy_still_says_what_the_guard_text_left_out() {
        for lang in [Lang::Km, Lang::En] {
            for short in [GUARD_HOW, GUARD_ON] {
                assert!(short.get(lang).contains("/privacy"));
            }
            for ai in [Ai::Shared, Ai::Backed, Ai::Private] {
                let privacy = PRIVACY.get(ai, lang);
                let chats = privacy
                    .split("\n\n")
                    .find(|part| part.contains("/guard") && !part.contains("/family"))
                    .unwrap();
                let outside = lang.pick("សេវាខាងក្រៅ", "outside services");
                for fact in ["server", "AI", outside, "tag"] {
                    assert!(chats.contains(fact), "{fact}: {chats}");
                }
            }
        }
    }

    #[test]
    fn privacy_mentions_family_links() {
        for (lang, saved, deleted) in [
            (Lang::Km, "លេខ Telegram អ្នកទាំងពីរ", "ការភ្ជាប់គ្រួសារ"),
            (
                Lang::En,
                "both people's Telegram IDs, encrypted",
                "family connections",
            ),
        ] {
            for ai in Ai::ALL {
                let privacy = PRIVACY.get(ai, lang);
                assert!(privacy.contains(saved), "{privacy}");
                let forget = privacy.lines().rfind(|line| line.contains("/forget"));
                assert!(forget.unwrap().contains(deleted), "{privacy}");
            }
        }
    }

    #[test]
    fn privacy_is_short_lines_under_headings() {
        for ai in Ai::ALL {
            for lang in [Lang::Km, Lang::En] {
                let text = PRIVACY.get(ai, lang);
                let sections: Vec<&str> = text.split("\n\n").collect();
                assert_eq!(sections.len(), if ai == Ai::Off { 5 } else { 6 }, "{text}");
                for section in &sections[..sections.len() - 1] {
                    let (heading, lines) = section.split_once('\n').expect(section);
                    assert!(heading.chars().count() < 40, "{heading}");
                    for line in lines.lines() {
                        assert!(line.starts_with("• "), "{line}");
                        assert!(line.chars().count() < 200, "{line}");
                    }
                }
                for fact in [
                    "👎",
                    "hash",
                    "Google",
                    "URLhaus",
                    "VirusTotal",
                    "MalwareBazaar",
                    "/guard",
                    "/family",
                    "/suggest",
                    "/forget",
                ] {
                    assert!(text.contains(fact), "{fact}: {text}");
                }
                for fact in ["@CheckSen_bot", "/protect noai"] {
                    assert_eq!(text.contains(fact), ai != Ai::Off, "{fact}: {text}");
                }
            }
        }
    }

    #[test]
    fn identical_sections_are_shown_once() {
        let urgent = || Check {
            subject: Subject::Text,
            signals: vec![Signal::Urgency],
        };
        let reply = render_km(&[urgent(), urgent()]);
        assert_eq!(reply.matches("មិនឃើញពាក្យ").count(), 1);
        assert!(!reply.contains("ប្រញាប់ធ្វើតាម"));
        let urgent_fee = Check {
            subject: Subject::Text,
            signals: vec![Signal::UpfrontFee, Signal::Urgency],
        };
        assert!(render_km(&[urgent_fee]).contains("ប្រញាប់ធ្វើតាម"));
    }

    #[test]
    fn about_line_names_the_kind_and_sender() {
        let about = About {
            forwarded_from: Some("NEO GAME OASIS"),
            kind: Some(MessageKind::Promotion),
            official: None,
            ..About::default()
        };
        assert_eq!(
            about_line(about, Lang::En).as_deref(),
            Some("A promotion or ad from a business · forwarded from NEO GAME OASIS")
        );
        let impostor = About {
            forwarded_from: Some("@ABA_Support"),
            kind: Some(MessageKind::Other),
            official: None,
            ..About::default()
        };
        assert_eq!(
            about_line(impostor, Lang::Km).as_deref(),
            Some("forward ពី ＠ABA_Support")
        );
        assert_eq!(about_line(About::default(), Lang::Km), None);
    }

    #[test]
    fn reported_contacts_say_what_was_reported() {
        let check = Check {
            subject: Subject::Text,
            signals: vec![Signal::ReportedScam(IndicatorKind::Phone, 4)],
        };
        assert_eq!(decide(&check), Level::Suspicious);
        assert!(render_km(&[check]).contains("មានមនុស្ស ៤ នាក់បានរាយការណ៍ថាលេខទូរស័ព្ទ"));
    }

    #[test]
    fn the_example_shows_a_real_warning() {
        for lang in [Lang::Km, Lang::En] {
            let check = crate::analyzers::text::check(EXAMPLE_MESSAGE.get(lang));
            assert_eq!(decide(&check), Level::HighRisk, "{lang:?}");
            let shown = example(lang);
            assert!(shown.contains(Level::HighRisk.label(lang)), "{shown}");
            assert_eq!(Lang::of(&shown), Some(lang));
        }
    }

    #[test]
    fn shared_contact_cards_say_whether_the_number_was_reported() {
        use crate::analyzers::contacts;
        let card = |signals| Check {
            subject: Subject::Contact(IndicatorKind::Phone),
            signals,
        };
        for lang in [Lang::Km, Lang::En] {
            let unreported = render(&[card(vec![])], About::default(), lang);
            assert!(
                unreported.contains(CONTACT_UNREPORTED.get(lang)),
                "{unreported}"
            );
            assert!(
                unreported.contains(BANK_APP_ADVICE.get(lang)),
                "{unreported}"
            );
            assert!(!unreported.contains(NO_TEXT_SIGNALS.get(lang)));
            assert!(!unreported.contains("សុវត្ថិភាព") && !unreported.to_lowercase().contains("safe"));
        }
        let reported = card(vec![Signal::ReportedScam(IndicatorKind::Phone, 5)]);
        assert_eq!(decide(&reported), Level::Suspicious);
        assert!(render_km(&[reported]).contains("មានមនុស្ស ៥ នាក់"));
        let wing = About {
            number_of: contacts::owner_of("85523999989"),
            ..About::default()
        };
        let official = render(&[card(vec![])], wing, Lang::En);
        assert!(
            official.contains("📞 This is Wing's hotline 023 999 989"),
            "{official}"
        );
    }

    #[test]
    fn contacts_confirmed_by_reviewers_are_high_risk() {
        let check = Check {
            subject: Subject::Text,
            signals: vec![Signal::ConfirmedScam(IndicatorKind::Domain)],
        };
        assert_eq!(decide(&check), Level::HighRisk);
        assert!(
            render(&[check], About::default(), Lang::En)
                .contains("reviewers confirmed this website")
        );
    }

    #[test]
    fn flagged_checks_are_counted_under_the_strongest_rule() {
        let check = |signals| Check {
            subject: Subject::Text,
            signals,
        };
        let loan = check(vec![
            Signal::Urgency,
            Signal::LoanBait,
            Signal::Model {
                category: ScamCategory::Job,
                cited: true,
            },
        ]);
        assert_eq!(scam_category(&loan), Some(ScamCategory::Loan));
        let model_only = check(vec![Signal::Model {
            category: ScamCategory::Shop,
            cited: true,
        }]);
        assert_eq!(scam_category(&model_only), Some(ScamCategory::Shop));
        assert_eq!(scam_category(&check(vec![Signal::Urgency])), None);
    }

    #[test]
    fn weekly_posts_name_the_numbers_and_the_bot() {
        let totals = Totals {
            checks: 120,
            high_risk: 30,
            suspicious: 12,
            top: vec![(ScamCategory::Loan, 14), (ScamCategory::Job, 9)],
        };
        let en = weekly_post(
            &WEEKLY_TITLE,
            "2026-10-19",
            "2026-10-25",
            &totals,
            "CheckSen_bot",
            Lang::En,
        );
        assert!(en.starts_with("📊 CheckSen last week (2026-10-19"), "{en}");
        assert!(en.contains("120 checks"), "{en}");
        assert!(en.contains("a fake loan (14) · a fake job (9)"), "{en}");
        assert!(en.ends_with("send it to @CheckSen_bot to check first."));
        let km = weekly_post(
            &WEEKLY_TITLE,
            "2026-10-19",
            "2026-10-25",
            &totals,
            "CheckSen_bot",
            Lang::Km,
        );
        assert!(km.contains("បានឆែក ១២០ ដង"), "{km}");
        assert!(!km.contains("safe") && !km.contains("សុវត្ថិភាព"));
        let stats = weekly_post(&STATS_TITLE, "a", "b", &totals, "CheckSen_bot", Lang::En);
        assert!(
            stats.starts_with("📊 CheckSen in the last 7 days"),
            "{stats}"
        );
    }

    #[test]
    fn malware_is_named_as_harmful_software() {
        assert_eq!(category_name(ScamCategory::Malware, Lang::Km), "មេរោគ");
    }

    #[test]
    fn shared_messages_cannot_render_as_links() {
        let item = shared_item(
            Some("Pay at <a href=x>scam.example</a>"),
            "no_known_signals",
            &[],
            Lang::En,
        );
        assert!(
            item.contains("&lt;a href=x&gt;scam[.]example&lt;/a&gt;"),
            "{item}"
        );
        assert!(item.contains("<code>no_known_signals</code>"));
    }

    #[test]
    fn long_shared_messages_fit_in_one_telegram_message() {
        let signals = ["urgency".to_owned(), "asks_for_otp".to_owned()];
        for text in ["a.".repeat(2_000), "😀".repeat(4_000)] {
            let item = shared_item(Some(&text), "high_risk", &signals, Lang::Km);
            assert!(item.encode_utf16().count() <= 4_096, "{}", item.len());
            assert!(item.ends_with("នេះជាការបោកប្រាស់មែនទេ?"));
        }
    }

    #[test]
    fn review_items_cannot_render_as_links() {
        let site = Indicator {
            kind: IndicatorKind::Domain,
            value: "evil.example<b>".to_owned(),
        };
        let item = review_item(&site, 3, Lang::En);
        assert!(
            item.contains("<code>evil[.]example&lt;b&gt;</code>"),
            "{item}"
        );
        assert!(reviewed(&site, true, Lang::Km).starts_with("✅"));
    }

    #[test]
    fn official_channels_and_impostor_senders_are_named() {
        let about = About {
            forwarded_from: Some("Telegram News"),
            kind: None,
            official: Some("Telegram"),
            ..About::default()
        };
        assert_eq!(
            about_line(about, Lang::En).as_deref(),
            Some("Forwarded from Telegram's official channel")
        );
        let check = Check {
            subject: Subject::Text,
            signals: vec![Signal::ImpersonatedSender("ABA")],
        };
        assert_eq!(decide(&check), Level::Suspicious);
        assert!(
            render(&[check], About::default(), Lang::En)
                .contains("forwarded from a personal account named like ABA")
        );
    }

    #[test]
    fn reply_puts_verdict_summary_and_action_first() {
        let reply = render_km(&[khqr::check(INDIVIDUAL_KHR_500)]);
        let mut lines = reply.lines();
        assert_eq!(lines.next(), Some("<b>⚪ មិនទាន់រកឃើញសញ្ញាបោកប្រាស់ទេ</b>"));
        assert!(lines.next().unwrap().contains("500 KHR"));
        assert!(lines.next().unwrap().starts_with("👉 ឈ្មោះលើ QR អាចក្លែងបាន។"));
        assert!(reply.contains("<blockquote expandable>ℹ️ ព័ត៌មានលម្អិត"));
        assert!(reply.ends_with("</blockquote>"));
        let edited = render_km(&[check_with(vec![Signal::ChecksumInvalid], false)]);
        assert!(!edited.contains("blockquote"));
        let plain = render_km(&[Check {
            subject: Subject::Text,
            signals: vec![],
        }]);
        assert!(!plain.contains("blockquote") && plain.contains(BANK_APP_ADVICE.km));
    }

    #[test]
    fn government_links_and_job_ads_get_plain_lines_and_a_tip() {
        let link = Check {
            subject: Subject::Link(LinkInfo {
                host: "go.gov.kh".to_owned(),
                redirected_to: None,
                age_days: None,
                site: crate::analyzers::sites::identify("go.gov.kh"),
                title: None,
                in_file: false,
                unread: false,
            }),
            signals: vec![],
        };
        let about = About {
            forwarded_from: None,
            kind: Some(MessageKind::JobAd),
            official: None,
            ..About::default()
        };
        let reply = render(&[link], about, Lang::Km);
        assert!(reply.contains("go[.]gov[.]kh · គេហទំព័ររដ្ឋាភិបាលកម្ពុជា"));
        assert!(reply.contains("👉 ការងារពិត មិនដែលឱ្យបង់ថ្លៃមុនទេ"));
        assert!(!reply.contains(".gov.kh"));
    }

    #[test]
    fn file_replies_name_the_real_type_and_unread_files() {
        use crate::analyzers::file::{Content, Scans, inspect};
        let page = render_km(&[inspect(
            "statement.html",
            None,
            Content::Bytes(b"<html><form>"),
            Scans::default(),
        )]);
        assert!(page.contains("ទំព័រវេប ដែលអាចបង្ហាញទំព័រចូលគណនីក្លែងក្លាយ"));
        assert!(!page.contains(".apk ឬ .exe"));
        assert!(!page.contains(BANK_APP_ADVICE.km));
        let big = render(
            &[inspect(
                "movie.mp4",
                None,
                Content::Unread(Unread::TooBig(50)),
                Scans::default(),
            )],
            About::default(),
            Lang::En,
        );
        assert!(big.contains("Couldn't look inside: the file is over 50 MB"));
    }

    #[test]
    fn files_that_were_not_read_never_look_checked() {
        use crate::analyzers::file::{Content, Scans, inspect};
        use crate::analyzers::inside::tests::zipped;
        let reply = |name: &str, content: Content| {
            let check = inspect(name, None, content, Scans::default());
            (decide(&check), render(&[check], About::default(), Lang::En))
        };
        let locked = b"%PDF-1.7\ntrailer<</Encrypt 5 0 R>>";
        for (name, content, why) in [
            ("a.pdf", Content::Bytes(locked), "This document is locked"),
            (
                "a.bz2",
                Content::Bytes(b"BZh91AY"),
                "can't open this kind of archive",
            ),
            ("a.pdf", Content::Unread(Unread::TooBig(100)), "over 100 MB"),
            (
                "a.pdf",
                Content::Unread(Unread::DownloadFailed),
                "download failed",
            ),
        ] {
            let (level, text) = reply(name, content);
            assert_eq!(level, Level::CantTell, "{why}");
            assert!(
                text.starts_with("<b>❔ Couldn't look inside this file</b>"),
                "{text}"
            );
            assert!(text.contains(why), "{text}");
            assert!(text.contains("👉"), "{text}");
            assert!(!text.contains("No signs") && !text.contains("🆘"), "{text}");
        }
        let (_, text) = reply("a.pdf", Content::Bytes(locked));
        let shown = text.split("<blockquote").next().unwrap();
        assert!(shown.contains("👉 Don't open it if the password came in the same message"));

        let nested = zipped(&[("inner.zip", b"PK")]);
        for (name, bytes, note) in [
            (
                "a.zip",
                nested.as_slice(),
                "Couldn't check everything inside this file",
            ),
            ("a.xyz", b"\x01\x02\0", "don't know this type of file"),
            (
                "a.pdf",
                b"%PDF-1.7\n4 0 obj<</Subtype/Image/Width 600/Height 600/Filter/JPXDecode>>stream\nx\nendstream",
                "send me a photo of the QR",
            ),
        ] {
            let (level, text) = reply(name, Content::Bytes(bytes));
            assert_eq!(level, Level::NoKnownSignals, "{name}");
            assert!(text.contains(note), "{text}");
        }
        // A program's name is warning enough, read or not.
        let (level, _) = reply("a.apk", Content::Unread(Unread::TooBig(100)));
        assert_eq!(level, Level::Suspicious);
    }

    #[test]
    fn clean_files_say_no_danger_rather_than_no_scam() {
        use crate::analyzers::file::{Content, Scans, inspect};
        let file = || {
            inspect(
                "notes.pdf",
                None,
                Content::Bytes(b"%PDF-1.4"),
                Scans::default(),
            )
        };
        assert_eq!(decide(&file()), Level::NoKnownSignals);
        let km = render_km(&[file()]);
        assert!(km.starts_with("<b>⚪ មិនទាន់រកឃើញសញ្ញាគ្រោះថ្នាក់ទេ</b>"));
        let en = render(&[file()], About::default(), Lang::En);
        assert!(en.starts_with("<b>⚪ No signs of danger found yet</b>"));
        assert!(!en.contains("scam signs"));
    }

    #[test]
    fn antivirus_results_are_not_repeated_in_file_details() {
        use crate::analyzers::file::{Content, Scans, VirusTotal, inspect};
        let scans = Scans {
            clamav_clean: Some(false),
            virustotal: Some(VirusTotal::Seen {
                malicious: 66,
                engines: 68,
            }),
            malwarebazaar: Some(true),
            ..Scans::default()
        };
        let reply = render_km(&[inspect(
            "eicar.txt",
            None,
            Content::Bytes(b"X5O!"),
            scans.clone(),
        )]);
        assert_eq!(reply.matches("ClamAV").count(), 1);
        assert_eq!(reply.matches("VirusTotal").count(), 1);
        assert!(reply.contains("🛡️ ការស្កេនមេរោគ៖\n• ClamAV: រកឃើញមេរោគ"));
        assert_eq!(reply.matches("🛡️").count(), 1);

        let program = render(
            &[inspect("photo.exe", None, Content::Bytes(b"MZ"), scans)],
            About::default(),
            Lang::En,
        );
        assert_eq!(program.matches("a Windows program").count(), 1, "{program}");
    }

    #[test]
    fn opened_steps_fit_the_device() {
        use crate::analyzers::file::{Content, Scans, inspect};
        use crate::analyzers::inside::tests::zipped;
        use crate::analyzers::rar::tests::rar5_with;
        let folded = |name: &str, bytes: &[u8]| {
            let check = inspect(name, None, Content::Bytes(bytes), Scans::default());
            let reply = render(&[check], About::default(), Lang::En);
            reply.split_once("🆘").unwrap().1.to_owned()
        };
        let windows = "only harm a Windows computer";
        assert!(folded("invoice.exe", b"MZ").contains(windows));
        assert!(
            folded(
                "course.rar",
                &rar5_with(&[("a.pdf", b"x", false), ("a.pdf.lnk", b"L", false)])
            )
            .contains(windows)
        );
        let apk = zipped(&[("AndroidManifest.xml", b"")]);
        assert!(folded("update.apk", &apk).contains("only harm an Android phone"));
        assert!(folded("trade.mobileconfig", b"<?xml").contains("only affect an iPhone"));
        assert!(folded("login.html", b"<html><form>").contains("what you typed"));
        let general = OPENED_FILE.en.split_once("🆘").unwrap().1;
        let mixed = rar5_with(&[("a.exe", b"MZ", false), ("b.apk", b"PK", false)]);
        assert!(folded("mixed.rar", &mixed).starts_with(general));
        assert!(folded("run.sh", b"#!/bin/sh").starts_with(general));
        for lang in [Lang::Km, Lang::En] {
            let heading = OPENED_FILE.get(lang).lines().next().unwrap();
            assert!(OPENED_PAGE.get(lang).starts_with(heading));
            for device in Device::ALL {
                let text = device.steps(lang);
                assert!(text.ends_with(SEND_FILE.get(lang)));
                assert!(!text.contains("សុវត្ថិភាព") && !text.to_lowercase().contains("safe"));
            }
        }
    }

    #[test]
    fn context_recalls_the_result_and_the_steps() {
        use crate::analyzers::file::{Content, Scans, inspect};
        use crate::analyzers::rar::tests::rar5_with;
        let rar = rar5_with(&[("course.pdf.exe", b"MZ", false)]);
        let checks = [inspect(
            "course.rar",
            None,
            Content::Bytes(&rar),
            Scans::default(),
        )];
        let context = context(&checks, None, true).unwrap();
        assert!(
            context
                .recap(Lang::En)
                .contains("🔴 High risk\n👉 Don't open or install")
        );
        assert!(context.opened(Lang::En).unwrap().contains(WINDOWS_STEPS.en));
        assert!(context.opened(Lang::Km).unwrap().contains(WINDOWS_STEPS.km));

        let pdf = [inspect(
            "bill.pdf",
            None,
            Content::Bytes(b"%PDF-1.7"),
            Scans::default(),
        )];
        let context = super::context(&pdf, None, true).unwrap();
        assert!(context.opened(Lang::En).is_none());
        assert!(!context.recap(Lang::En).to_lowercase().contains("safe"));
    }

    #[test]
    fn programs_inside_archives_show_their_own_lookups() {
        use crate::analyzers::file::{Content, Packed, Scans, VirusTotal, inspect};
        use crate::analyzers::inside::tests::zipped;
        let zip = zipped(&[("course.pdf.exe", b"MZ")]);
        let scans = Scans {
            virustotal: Some(VirusTotal::Unknown),
            packed: Some(Packed {
                name: "course.pdf.exe".to_owned(),
                virustotal: Some(VirusTotal::Seen {
                    malicious: 40,
                    engines: 70,
                }),
                malwarebazaar: Some(false),
            }),
            ..Scans::default()
        };
        let check = inspect("course.zip", None, Content::Bytes(&zip), scans);
        assert_eq!(decide(&check), Level::HighRisk);
        let reply = render(&[check], About::default(), Lang::En);
        assert!(reply.contains(
            "• VirusTotal: nobody has scanned this file yet\n• course․pdf․exe: VirusTotal 40/70 engines found malware"
        ), "{reply}");
    }

    #[test]
    fn a_flagged_program_is_not_called_the_file_itself() {
        use crate::analyzers::file::{Content, Packed, Scans, VirusTotal, inspect};
        use crate::analyzers::inside::tests::zipped;
        let zip = zipped(&[("tools/setup.cmd", b"@echo off")]);
        let seen = |malicious| {
            Some(VirusTotal::Seen {
                malicious,
                engines: 61,
            })
        };
        let reply = |outer, virustotal, malwarebazaar| {
            let scans = Scans {
                virustotal: outer,
                packed: Some(Packed {
                    name: "tools/setup.cmd".to_owned(),
                    virustotal,
                    malwarebazaar,
                }),
                ..Scans::default()
            };
            let check = inspect("tools.zip", None, Content::Bytes(&zip), scans);
            render(&[check], About::default(), Lang::En)
        };
        let unknown = Some(VirusTotal::Unknown);
        for (text, line) in [
            (
                reply(unknown, seen(22), None),
                "22 antivirus programs flag a program inside this file: setup․cmd\n",
            ),
            (
                reply(unknown, None, Some(true)),
                "MalwareBazaar, a public list of malware, lists a program inside this file: setup․cmd\n",
            ),
        ] {
            assert!(text.contains(line), "{text}");
            assert!(!text.contains("this file as"), "{text}");
            assert!(!text.contains("hidden"), "{text}");
        }
        let both = reply(seen(30), seen(22), None);
        assert!(both.contains("30 antivirus programs know this file as malware"));
    }

    #[test]
    fn progress_ticks_off_finished_steps() {
        assert_eq!(
            progress(&[Step::Download], Step::Scan, Lang::En),
            "<b>🔍 Checking…</b>\n✅ Download the file\n⏳ Scan for viruses…"
        );
    }

    #[test]
    fn apps_that_steal_codes_are_high_risk_with_their_powers_on_the_card() {
        use crate::analyzers::file::{Content, Scans, inspect};
        use crate::analyzers::inside::tests::{manifest, zipped};
        let apk = zipped(&[(
            "AndroidManifest.xml",
            &manifest(
                "com.aba.update",
                &[
                    "android.permission.READ_SMS",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                ],
            ),
        )]);
        let check = inspect(
            "ABA Update.apk",
            None,
            Content::Bytes(&apk),
            Scans::default(),
        );
        assert_eq!(decide(&check), Level::HighRisk);
        let reply = render(&[check], About::default(), Lang::En);
        let (shown, folded) = reply.split_once("<blockquote").unwrap();
        assert!(shown.contains("🔓 Can: read SMS · draw over apps"));
        assert!(!shown.contains("📦") && folded.contains("📦 com․aba․update"));
        assert!(!folded.contains("can read your text messages, including"));
        assert!(!reply.contains("com.aba.update"));
    }

    #[test]
    fn file_replies_show_the_level_the_reason_and_the_action_first() {
        use crate::analyzers::file::{Content, Scans, VirusTotal, inspect};
        let about = || About {
            forwarded_from: Some("Dara"),
            ..About::default()
        };
        let program = inspect(
            "photo.exe",
            None,
            Content::Unread(Unread::TooBig(20)),
            Scans::default(),
        );
        let program = render(&[program], about(), Lang::En);
        let (shown, folded) = program.split_once("<blockquote expandable>").unwrap();
        let limit = shown.find("⚠️ Couldn't look inside").unwrap();
        assert!(limit < shown.find("👉").unwrap(), "{shown}");
        assert!(
            !shown.contains("Forwarded") && !shown.contains("📎"),
            "{shown}"
        );
        assert!(
            folded.starts_with("🆘 If you already opened it:"),
            "{folded}"
        );
        assert!(
            folded.contains("📎 photo․exe\n↪️ Forwarded from Dara"),
            "{folded}"
        );

        let scans = Scans {
            clamav_clean: Some(true),
            virustotal: Some(VirusTotal::Unknown),
            malwarebazaar: Some(false),
            ..Scans::default()
        };
        let pdf = inspect("bill.pdf", None, Content::Bytes(b"%PDF-1.7"), scans);
        let pdf = render(&[pdf], about(), Lang::En);
        let (shown, folded) = pdf.split_once("<blockquote expandable>").unwrap();
        assert_eq!(shown.trim_end().lines().count(), 2, "{shown}");
        assert!(folded.starts_with("ℹ️ Details\n📎 bill․pdf · a PDF\n↪️ Forwarded from Dara\n🛡️ Virus scans:\n• ClamAV: no virus found\n• MalwareBazaar: not on its malware list\n• VirusTotal: nobody has scanned this file yet"), "{folded}");
    }

    #[test]
    fn a_virus_scan_that_did_not_finish_is_not_hidden() {
        use crate::analyzers::file::{Content, Scans, inspect};
        let scans = Scans {
            unfinished: true,
            malwarebazaar: Some(false),
            ..Scans::default()
        };
        let check = inspect("a.pdf", None, Content::Bytes(b"%PDF-1.7"), scans);
        let reply = render(&[check], About::default(), Lang::En);
        let shown = reply.split("<blockquote").next().unwrap();
        assert!(shown.contains("⚠️ The virus scan didn't finish"), "{shown}");
    }

    #[test]
    fn searched_pictures_are_only_mentioned_in_the_details() {
        use crate::analyzers::file::{Content, Scans, inspect};
        let pdf = crate::analyzers::pictures::tests::pdf_with_qr();
        let check = inspect("a.pdf", None, Content::Bytes(&pdf), Scans::default());
        let reply = render(&[check], About::default(), Lang::En);
        let (shown, folded) = reply.split_once("<blockquote").unwrap();
        assert!(!shown.contains("🖼"), "{shown}");
        assert!(
            folded.contains("🖼 I checked the pictures in this PDF for QR codes"),
            "{folded}"
        );
    }

    #[test]
    fn a_reply_about_several_files_names_the_worst_one() {
        use crate::analyzers::file::{Content, Scans, inspect};
        let file = |name: &str, bytes| inspect(name, None, Content::Bytes(bytes), Scans::default());
        let reply = render(
            &[file("a.pdf", b"%PDF-1.7"), file("b.exe", b"MZ")],
            About::default(),
            Lang::En,
        );
        let shown = reply.split("<blockquote").next().unwrap();
        assert!(
            shown.contains("📎 b․exe") && !shown.contains("a․pdf"),
            "{shown}"
        );
    }

    #[test]
    fn attacker_text_cannot_inject_html() {
        let check = Check {
            subject: Subject::Link(LinkInfo {
                host: "evil.top".to_owned(),
                redirected_to: None,
                age_days: None,
                site: None,
                title: Some("<a href=x>ABA</a> & co".to_owned()),
                in_file: false,
                unread: false,
            }),
            signals: vec![],
        };
        let reply = render_km(&[check]);
        assert!(reply.contains("&lt;a href=x&gt;ABA&lt;/a&gt; &amp; co"));
        assert!(!reply.contains("<a "));
    }

    #[test]
    fn known_bad_site_reasons_never_say_safe() {
        use crate::analyzers::reputation::Threat;
        for lang in [Lang::Km, Lang::En] {
            for threat in [Threat::Phishing, Threat::Malware, Threat::UnwantedSoftware] {
                let text = reason(Signal::KnownBadSite(threat), lang).to_lowercase();
                assert!(!text.contains("safe") && !text.contains("សុវត្ថិភាព"), "{text}");
            }
        }
    }

    #[test]
    fn language_follows_script() {
        assert_eq!(Lang::of("សួស្តី hi"), Some(Lang::Km));
        assert_eq!(Lang::of("Your account is locked"), Some(Lang::En));
        assert_eq!(Lang::of("012 345 678"), None);
    }

    #[test]
    fn inline_verdicts_are_short_and_never_show_a_payee() {
        for lang in [Lang::Km, Lang::En] {
            let otp = short(
                &[crate::analyzers::text::check("Send me the OTP code now")],
                lang,
            )
            .unwrap();
            assert_eq!(otp.title, Level::HighRisk.label(lang));
            assert_eq!(otp.description, reason(Signal::OtpRequest, lang));
            assert!(otp.text.starts_with(&format!("<b>{}</b>\n", otp.title)));
            assert!(otp.text.contains("\n👉 ") && otp.text.ends_with(ACTED_ADVICE.get(lang)));
            assert!(!otp.text.contains("blockquote"));

            let qr = short(&[khqr::check(INDIVIDUAL_KHR_500)], lang).unwrap();
            assert!(!qr.text.contains("jonhsmith") && !qr.description.contains("jonhsmith"));
            assert!(!qr.text.contains("500") && qr.text.ends_with(BANK_APP_ADVICE.get(lang)));

            let link = short(&[link_check(vec![Signal::Lookalike("ABA")])], lang).unwrap();
            assert!(!link.text.contains("ababank-verify.com"), "{}", link.text);
            for reply in [otp, qr, link] {
                assert!(!reply.text.contains("សុវត្ថិភាព"));
                assert!(!reply.text.to_lowercase().contains("safe"));
            }
        }
        assert!(short(&[], Lang::En).is_none());
    }

    #[test]
    fn qr_payee_fields_cannot_become_links_or_hide_text() {
        assert_eq!(inert("aba-help.top"), "aba-help[.]top");
        assert_eq!(inert("@ABA_Support KH"), "＠ABA_Support KH");
        assert_eq!(inert("sok@abaa"), "sok@abaa");
        assert_eq!(inert("Mr. Sok"), "Mr. Sok");
        assert_eq!(inert("SOK\u{202E}ARAD"), "SOKARAD");
    }

    #[test]
    fn link_reply_names_the_site_owner() {
        let reply = |host: &str| {
            render_km(&[Check {
                subject: Subject::Link(LinkInfo {
                    host: host.to_owned(),
                    redirected_to: None,
                    age_days: None,
                    site: crate::analyzers::sites::identify(host),
                    title: None,
                    in_file: false,
                    unread: false,
                }),
                signals: vec![],
            }])
        };
        let github = reply("github.com");
        assert!(github.contains("GitHub (") && github.contains("អ្នកណាក៏អាចបង្ហោះនៅលើនេះបានដែរ"));
        assert!(reply("www.ababank.com").contains("ABA (ធនាគារ)"));
        assert!(reply("aba-gift.github.io").contains("បង្កើតលើ៖ GitHub Pages"));
        assert!(reply("example.com").contains("មិនមែនជាគេហទំព័រល្បី"));
        assert_eq!(khmer_digits(19), "១៩");
        let english = render(
            &[Check {
                subject: Subject::Link(LinkInfo {
                    host: "github.com".to_owned(),
                    redirected_to: None,
                    age_days: Some(365 * 19),
                    site: crate::analyzers::sites::identify("github.com"),
                    title: None,
                    in_file: false,
                    unread: false,
                }),
                signals: vec![],
            }],
            About::default(),
            Lang::En,
        );
        assert!(
            english.contains("• Owner: GitHub (code hosting site)") && english.contains("19 years")
        );
    }

    #[test]
    fn a_bad_link_inside_a_file_is_named_up_top() {
        use crate::analyzers::file::{Content, Scans, inspect};
        let file = inspect(
            "receipt.pdf",
            None,
            Content::Bytes(b"%PDF-1.7"),
            Scans::default(),
        );
        let link = Check {
            subject: Subject::Link(LinkInfo {
                host: "aba-verify-login.top".to_owned(),
                redirected_to: None,
                age_days: None,
                site: None,
                title: None,
                in_file: true,
                unread: false,
            }),
            signals: vec![Signal::Lookalike("ABA")],
        };
        let reply = render(&[file, link], About::default(), Lang::En);
        let mut lines = reply.lines();
        assert_eq!(lines.next(), Some("<b>🟠 Suspicious</b>"));
        assert_eq!(
            lines.next(),
            Some("🔗 Link inside the file: aba-verify-login[.]top")
        );
        assert_eq!(reply.matches("Link inside the file").count(), 1);
        assert!(
            reply
                .split_once("<blockquote expandable>")
                .unwrap()
                .1
                .contains("receipt")
        );
    }

    #[test]
    fn links_found_in_files_say_so() {
        let link = LinkInfo {
            host: "aba-verify.top".to_owned(),
            redirected_to: None,
            age_days: None,
            site: None,
            title: None,
            in_file: true,
            unread: false,
        };
        assert!(
            render_link(&link, Lang::En).starts_with("• Link inside the file: aba-verify[.]top")
        );
    }

    #[test]
    fn a_recap_also_says_when_a_page_was_not_read() {
        for (signals, unread, says) in [
            (vec![], true, true),
            (vec![], false, false),
            (vec![Signal::Lookalike("ABA")], true, false),
        ] {
            let mut check = link_check(signals);
            if let Subject::Link(link) = &mut check.subject {
                link.unread = unread;
            }
            let context = context(&[check], None, true).unwrap();
            for lang in [Lang::Km, Lang::En] {
                let recap = context.recap(lang);
                assert_eq!(recap.contains(PAGE_UNREAD.get(lang)), says, "{recap}");
            }
        }
    }

    #[test]
    fn link_reply_defangs_domains() {
        let reply = render_km(&[link_check(vec![Signal::Lookalike("ABA")])]);
        assert!(reply.contains("bit[.]ly") && reply.contains("ababank-verify[.]com"));
        assert!(!reply.contains("ababank-verify.com"));
        let two_links = render_km(&[link_check(vec![]), link_check(vec![])]);
        assert_eq!(two_links.matches(LINK_ADVICE.km).count(), 1);
        assert!(reply.contains("ABA Bank Login"));
    }
}
