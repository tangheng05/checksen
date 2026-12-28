use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

use super::text::Normalized;

/// Questions longer than this are only answered when the model agrees, since forwarded scams ask questions too.
const RULES_QUESTION_MAX_CHARS: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    Check,
    Greeting,
    Thanks,
    AlreadyScammed,
    OpenedFile,
    AsksAboutContact,
    AsksAboutCodes,
    AsksHowToReport,
    AsksWhatBotDoes,
    AsksPrivacy,
    OtherQuestion,
}

impl Intent {
    pub const NAMES: [&'static str; 11] = [
        "check",
        "greeting",
        "thanks",
        "already_scammed",
        "opened_file",
        "asks_about_contact",
        "asks_about_codes",
        "asks_how_to_report",
        "asks_what_bot_does",
        "asks_privacy",
        "other_question",
    ];
}

fn compile(pattern: &str) -> Regex {
    Regex::new(&format!("(?s){pattern}")).expect("intent patterns are valid")
}

static GREETING: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"^(?:hi+|hello+|hey+|helo|yo|good (?:morning|afternoon|evening)|សួស្តី|ជំរាបសួរ|ហាយ|ហេឡូ)(?:\s*(?:bot|checksen|there|bro|បង|បាទ|ចាស))?$",
    )
});
static THANKS: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"^(?:thanks?(?: you)?(?: so much| a lot)?|thank u|thx|ty|tq|ok(?:ay)?(?: thanks?)?|okie|got it|អរគុណ(?:ច្រើន)?|ok អរគុណ|អូខេ|បាទ|ចាស|យល់ហើយ)(?:\s*(?:bot|bro|បង|ណា|បាទ|ចាស))?$",
    )
});
static THANKS_FIRST: LazyLock<Regex> =
    LazyLock::new(|| compile(r"^\W*(?:(?:many )?thanks?\b|thank u\b|thx\b|អរគុណ)"));
static VICTIM: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"ខ្ញុំ.{0,30}(?:ត្រូវ(?:គេ|បាន)?បោក|ចាញ់បោក|បាត់(?:លុយ|ប្រាក់))",
        r"|ខ្ញុំ(?:បាន)?(?:ផ្ញើ|ប្រាប់|ឱ្យ|វាយ|បញ្ចូល)(?:លេខ)?(?:កូដ|otp|pin|លេខសម្ងាត់)",
        r"|(?:គណនី|telegram|facebook|fb).{0,20}(?:hack|ហែក|ត្រូវគេលួច)",
        r"|\b(?:i|we)\b.{0,15}\b(?:got|been|was|were|am|get) (?:scammed|hacked|cheated|tricked|robbed)\b",
        r"|\blost (?:all )?(?:my |the )?money\b|\bmy (?:\w+ )?account (?:was|got|has been|is) hacked",
        r"|\bi (?:already |just |accidentally )?(?:gave|sent|shared|told|entered|typed) (?:them |him |her |it |the |my )*(?:otp|code|pin|password)",
    ))
});
const PAYER: &str = r"\b(?:i|we|my (?:mom|mum|mother|dad|father|parents|wife|husband|brother|sister|son|daughter|aunt|uncle|cousin|friend|grandma|grandpa))(?:['’]ve| have| has)?(?: already| just)?";
const AMOUNT: &str = r"(?:\$ ?\d[\d.,]*k?|\d[\d.,]*k? ?(?:\$|៛|usd|dollars?|riels?))";
const PAYER_KM: &str =
    r"(?:(?:ម៉ាក់|ប៉ា|ម្តាយ|ឪពុក|បង|បងប្រុស|បងស្រី|ប្អូន|ប្អូនប្រុស|ប្អូនស្រី|ប្តី|ប្រពន្ធ|កូន|យាយ|តា|មីង|ពូ|មិត្ត)?ខ្ញុំ)";
const PAID_KM: &str = r"(?:បាន|ទើបតែ|ទើប)?(?:ផ្ញើ|ផ្ទេរ|បង់|បាញ់|វេរ|ឱ្យ)(?:(?:លុយ|ប្រាក់)(?:\d[\d.,]*)?(?:\$|៛|ដុល្លារ?|រៀល)?|\$?\d[\d.,]*(?:\$|៛|ដុល្លារ?|រៀល))";

/// Says that money was sent and nothing else, asks what to do now, or calls it a scam. Anything
/// more, like what it was for, is usually an ordinary payment.
static PAID: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"^\W*(?:(?:oh no|so|but|and|sorry|help|please help)\W+)?{payer} (?:paid(?: (?:him|her|them|it))?(?: (?:the |my )?(?:money|{amount}))?|(?:sent|transferred|gave|wired)(?: (?:him|her|them))? (?:the |my |some |all (?:the |my )?)?(?:money|{amount})(?: to (?:him|her|them))?)(?: (?:already|now|today|yesterday|last night|this morning))*\W*$",
            r"|{payer} (?:paid|transferred|wired|(?:sent|gave) (?:(?:the|them|him|her|my|some|all) ){{0,3}}(?:money|{amount})).{{0,60}}\b(?:scam|fake|now what|what now|what to do|what (?:do|should|can) (?:i|we|he|she|they) do|help)",
            r"|^\W*{payer_km}{paid_km}(?:(?:ទៅ)?(?:ឱ្យ)?(?:គេ|វា|គាត់))?(?:បាត់|អស់|រួច)*(?:ហើយ|រួច)\W*$",
            r"|(?:^\W*|{payer_km}){paid_km}.{{0,40}}(?:ហើយ|រួច).{{0,30}}(?:ធ្វើ(?:ម៉េច|ដូចម្តេច|យ៉ាងម៉េច|យ៉ាងណា)|បោក|ជួយផង|ជួយខ្ញុំ)",
        ),
        payer = PAYER,
        amount = AMOUNT,
        payer_km = PAYER_KM,
        paid_km = PAID_KM,
    ))
});
static TRANSFERRED: LazyLock<Regex> =
    LazyLock::new(|| compile(r"ខ្ញុំ(?:បាន)?(?:ផ្ទេរ|បង់)(?:លុយ|ប្រាក់).{0,40}(?:ហើយ|រួច)"));
static EVERYDAY_BILL: LazyLock<Regex> =
    LazyLock::new(|| compile(r"ថ្លៃ(?:ផ្ទះ|បន្ទប់|ឈ្នួល|ទឹក|ភ្លើង|បាយ|ម្ហូប|អាហារ|កាហ្វេ|សាលា|រៀន|សាំង|អ៊ីនធឺណិត)"));
static OPENED: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?:^|ខ្ញុំ)(?:បាន|ទើបតែ|ច្រលំ)?\s*(?:ចុច\s*)?(?:បើក|ដំឡើង|ទាញយក|ដោនឡូត|download|install|open|click)",
        // ហើយ also means "and", so it only counts at the end of a clause.
        r"[^?？!។]{0,30}?(?:ហើយ|រួច(?:ហើយ)?)\s*(?:$|ធ្វើ|តើ|អី|ម៉េច|បង|ចឹង|[?？!។,])",
        r"|\bi(?:'ve| have)? (?:already |just |accidentally |mistakenly )?(?:opened|clicked|installed|downloaded|ran|tapped)\b",
    ))
});
static MISTAKEN_TRANSFER: LazyLock<Regex> =
    LazyLock::new(|| compile(r"ច្រលំ|ដោយអចេតនា|by mistake|wrong (?:account|number)"));
static QUESTION: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"[?？]$|(?:^|[\s,.!?។])តើ|(?:ទេ|អត់|ឬទេ|ឬអត់|មែនទេ|ម៉េច|អី)$|^(?:how|what|why|who|where|when|is|are|can|could|does|do|did|should|will|would)\b",
    )
});
static WHAT_BOT_DOES: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"what (?:can|do) you do|how (?:do i|to|can i) use|who are you|what (?:is|are) (?:this bot|you|checksen)|ធ្វើអី(?:បាន|ខ្លះ)|អ្នក(?:ជា)?នរណា|ប្រើ(?:យ៉ាង)?ម៉េច|ប្រើដូចម្តេច|របៀបប្រើ",
    )
});
static PRIVACY: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"privacy|private|do you (?:save|store|keep|read)|(?:save|store|keep) my|ឯកជនភាព|រក្សាទុក|មើលសារ",
    )
});
static REPORT: LazyLock<Regex> = LazyLock::new(|| compile(r"report|រាយការណ៍|ប្តឹង"));
static CODES: LazyLock<Regex> =
    LazyLock::new(|| compile(r"otp|\bpin\b|password|passcode|លេខកូដ|លេខសម្ងាត់|\bcode\b"));
static CONTACT: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"(?:\+?855|\b0)\d[\d -]{6,11}\d|@\w{4,}|លេខទូរស័ព្ទ|លេខនេះ|គណនីនេះ|អ្នកនេះ|ផេកនេះ|\b(?:number|this (?:account|page|person|guy|seller|shop))\b",
    )
});

static ABOUT_IT: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"ពិត|ក្លែង|បោក|ទុកចិត្ត|សុវត្ថិភាព|គ្រោះថ្នាក់|មេរោគ|វីរុស|ធ្វើ(?:ម៉េច|អី|អ្វី|ដូចម្តេច)|គួរ|\b(?:real|fake|scam|legit|safe|trust|virus|malware|dangerous|what (?:should|do|can) i do|now what)\b",
    )
});

static ABOUT_ONESELF: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"^\W*(?:(?:hi|hello|ok|okay|so|but|and)\W+)?(?:(?:what|how|why|when|where|who)(?: \w+)? )?(?:can|could|should|may|must|do|will|would|am|if) i\b[^.!?？។]*[?？\s]*$",
        r"|^\W*is it \w+ (?:to|if i|for me)\b[^.!?？។]*[?？\s]*$",
        r"|^(?:តើ)?\s*(?:ខ្ញុំ|លក់គណនី)[^.!?？។]*(?:បាន|គួរ|អាច)[^.!?？។]*[?？\s]*$",
    ))
});
/// Scammers ask questions too, but about the reader, a loan, a price or getting a code.
static OFFER: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"\b(?:you|your|yours|u|ur|borrow|buy)\b|\bi (?:\w+ )?(?:have|get|see|know|take|use|check|ask|receive)\b.*\b(?:codes?|otp|pin|passwords?|accounts?)\b|[$៛]|\d{2,}|អ្នក|បង|ប្អូន|លោក|ខ្ចី|ទិញ|ជួល|ដុល្លារ|សុំ",
    )
});
/// Selling, sharing or paying what is the writer's own, which the rules take for a scam's demand.
static ONES_OWN: LazyLock<Regex> = LazyLock::new(|| {
    compile(r"\b(?:sell|rent|lend|give|share|send|tell|show)\b.*\bmy\b|\bi pay\b|លក់គណនី")
});

/// A message that only makes sense about the result the bot just gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowUp {
    Opened,
    AboutIt,
}

pub fn follow_up(text: &str) -> Option<FollowUp> {
    if text.chars().count() > RULES_QUESTION_MAX_CHARS {
        return None;
    }
    match detect(text)? {
        Intent::OpenedFile => Some(FollowUp::Opened),
        Intent::OtherQuestion if Normalized::new(text).matches(&ABOUT_IT) => {
            Some(FollowUp::AboutIt)
        }
        _ => None,
    }
}

pub fn starts_with_thanks(text: &str) -> bool {
    THANKS_FIRST.is_match(&Normalized::new(text).spaced)
}

/// What rules alone can tell about why the person sent this.
pub fn detect(text: &str) -> Option<Intent> {
    let normalized = Normalized::new(text);
    let bare = normalized
        .spaced
        .trim_matches(|c: char| !(c.is_alphanumeric() || ('\u{1780}'..='\u{17FF}').contains(&c)));
    if GREETING.is_match(bare) {
        return Some(Intent::Greeting);
    }
    if THANKS.is_match(bare) {
        return Some(Intent::Thanks);
    }
    let paid = normalized.matches(&PAID)
        || normalized.matches(&TRANSFERRED) && !normalized.matches(&EVERYDAY_BILL);
    if (paid || normalized.matches(&VICTIM)) && !normalized.matches(&MISTAKEN_TRANSFER) {
        return Some(Intent::AlreadyScammed);
    }
    if normalized.matches(&OPENED) {
        return Some(Intent::OpenedFile);
    }
    if normalized.matches(&WHAT_BOT_DOES) {
        return Some(Intent::AsksWhatBotDoes);
    }
    if !QUESTION.is_match(normalized.spaced.trim()) {
        return None;
    }
    Some(if normalized.matches(&PRIVACY) {
        Intent::AsksPrivacy
    } else if normalized.matches(&REPORT) {
        Intent::AsksHowToReport
    } else if normalized.matches(&CODES) {
        Intent::AsksAboutCodes
    } else if normalized.matches(&CONTACT) {
        Intent::AsksAboutContact
    } else {
        Intent::OtherQuestion
    })
}

/// A short question about what the writer may or should do, not an offer to the reader.
pub fn about_oneself(text: &str) -> bool {
    let normalized = Normalized::new(text.trim());
    text.chars().count() <= RULES_QUESTION_MAX_CHARS
        && normalized.matches(&ABOUT_ONESELF)
        && !normalized.matches(&OFFER)
}

/// Whether that is also why the rules see a scam's words in it.
pub fn about_ones_own(text: &str) -> bool {
    about_oneself(text) && Normalized::new(text).matches(&ONES_OWN)
}

/// Either side can spot a victim or someone who opened a file; otherwise the model's reading wins.
/// A forward is someone else's words, so it is always checked.
pub fn decide(rules: Option<Intent>, model: Option<Intent>, text: &str, forwarded: bool) -> Intent {
    if forwarded {
        return Intent::Check;
    }
    if [rules, model].contains(&Some(Intent::AlreadyScammed)) {
        return Intent::AlreadyScammed;
    }
    let rules = rules.filter(|_| text.chars().count() <= RULES_QUESTION_MAX_CHARS);
    if [rules, model].contains(&Some(Intent::OpenedFile)) {
        return Intent::OpenedFile;
    }
    model.or(rules).unwrap_or(Intent::Check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greetings_and_thanks_are_only_whole_messages() {
        for text in ["hi", "Hello!", "សួស្តីបង", "ជំរាបសួរ 🙏", "hi bot"]
        {
            assert_eq!(detect(text), Some(Intent::Greeting), "{text}");
        }
        for text in ["Thanks!", "thank you so much", "អរគុណច្រើន", "ok", "អូខេ"]
        {
            assert_eq!(detect(text), Some(Intent::Thanks), "{text}");
        }
        assert_ne!(
            detect("Hi, I'm from ABA. Send me your OTP"),
            Some(Intent::Greeting)
        );
    }

    #[test]
    fn victims_are_recognised_in_both_languages() {
        for text in [
            "ខ្ញុំបានផ្ញើលេខ OTP ទៅគេហើយ",
            "ខ្ញុំត្រូវគេបោកហើយ",
            "ខ្ញុំផ្ទេរលុយ 100$ ទៅគេហើយ ធ្វើម៉េចឥឡូវ",
            "I think I got scammed",
            "I already gave them the OTP code",
            "I already sent them the money, what can I do now?",
            "my telegram account was hacked",
        ] {
            assert_eq!(detect(text), Some(Intent::AlreadyScammed), "{text}");
        }
        assert_ne!(
            detect("Sorry, I transferred money to your account by mistake, please send it back"),
            Some(Intent::AlreadyScammed)
        );
    }

    #[test]
    fn people_who_already_paid_are_recognised() {
        for text in [
            "I already sent him the money, what now",
            "I already sent the money",
            "I paid him already",
            "I already paid, what should I do?",
            "I’ve already paid them $50 😭",
            "Oh no, I just sent her the money!!",
            "I gave him my code",
            "I told them the code already",
            "my mom already transferred $200 to him",
            "My mom sent him 200 dollars yesterday. What should she do?",
            "I sent them the money for the parcel and it was a scam",
            "I already sent him the money for lunch, what should I do?",
            "ខ្ញុំផ្ញើលុយឱ្យគេហើយ",
            "ខ្ញុំ ផ្ញើ លុយ ឲ្យ គេ ហើយ!",
            "ខ្ញុំផ្ទេរលុយហើយ",
            "ខ្ញុំបានបង់លុយឱ្យគេរួចហើយ ធ្វើម៉េច",
            "ខ្ញុំឱ្យលេខកូដគេហើយ",
            "ខ្ញុំបាញ់លុយឱ្យគេបាត់ហើយ",
            "ខ្ញុំផ្ញើ ២០០$ ទៅគេហើយ",
            "ម៉ាក់ខ្ញុំផ្ទេរលុយឱ្យគេហើយ",
            "ផ្ញើលុយហើយ ធ្វើម៉េច",
            "ខ្ញុំបង់លុយថ្លៃសេវាឱ្យគេហើយ",
            "ខ្ញុំផ្ញើលុយថ្លៃផ្ទះឱ្យគេហើយ ឥឡូវធ្វើម៉េច?",
            "ខ្ញុំផ្ទេរលុយថ្លៃបន្ទប់ឱ្យគេហើយ តែគេបោកខ្ញុំ",
        ] {
            assert_eq!(detect(text), Some(Intent::AlreadyScammed), "{text}");
        }
        for text in [
            "I already sent him the money for lunch",
            "I already sent my sister the money",
            "I already sent you the money",
            "I already paid the rent",
            "I paid him back already",
            "We already paid for dinner, see you at 7",
            "I haven't sent him the money",
            "I will pay him tomorrow, he already sent the bag",
            "Did you get it? I already sent the money, please check",
            "My brother already paid me",
            "My friend sent me $20 yesterday",
            "He said he already sent the money",
            "I already sent him the money to the wrong account",
            "ខ្ញុំផ្ញើលុយថ្លៃផ្ទះឱ្យគេហើយ",
            "ខ្ញុំផ្ទេរលុយថ្លៃផ្ទះឱ្យគេហើយ",
            "ខ្ញុំបង់លុយថ្លៃភ្លើងរួចហើយ",
            "ខ្ញុំផ្ញើលុយថ្លៃបាយឱ្យបងហើយ",
            "ខ្ញុំផ្ញើលុយឱ្យម៉ាក់ហើយ",
            "ខ្ញុំមិនទាន់ផ្ញើលុយឱ្យគេទេ",
            "គេផ្ញើលុយឱ្យខ្ញុំហើយ",
            "ម៉ាក់ផ្ញើលុយឱ្យខ្ញុំហើយ",
            "ផ្ញើលុយហើយ សូមពិនិត្យ",
        ] {
            assert_ne!(detect(text), Some(Intent::AlreadyScammed), "{text}");
        }
    }

    #[test]
    fn people_who_opened_a_file_are_recognised() {
        for text in [
            "ខ្ញុំបានបើកវាហើយ",
            "ខ្ញុំទាញយក ហើយចុចបើកវាហើយ ធ្វើម៉េច",
            "បើកហើយ ធ្វើម៉េចបង?",
            "I already opened the file, what should I do?",
            "i clicked it and installed the app",
        ] {
            assert_eq!(detect(text), Some(Intent::OpenedFile), "{text}");
        }
        for text in [
            "ខ្ញុំមិនទាន់បើកវាទេ",
            "សូមចុចបើកតំណនេះ ហើយបញ្ចូលលេខកូដ",
            "បើកកម្មវិធី ABA ហើយចូល Settings",
            "Click to open the file",
        ] {
            assert_ne!(detect(text), Some(Intent::OpenedFile), "{text}");
        }
        assert_eq!(
            decide(
                Some(Intent::OpenedFile),
                Some(Intent::OtherQuestion),
                "x",
                false
            ),
            Intent::OpenedFile
        );
    }

    #[test]
    fn follow_ups_are_only_about_the_last_result() {
        for text in [
            "ពិតអត់?",
            "តើវាជាការបោកប្រាស់ទេ?",
            "is it real?",
            "so what should I do now?",
            "ធ្វើម៉េចទៅ?",
        ] {
            assert_eq!(follow_up(text), Some(FollowUp::AboutIt), "{text}");
        }
        assert_eq!(follow_up("ខ្ញុំបានបើកវាហើយ"), Some(FollowUp::Opened));
        for text in [
            "តើថ្ងៃនេះភ្លៀងទេ?",
            "How do I report a scam?",
            "hi",
            "Your account is locked. Is this real? Call 012 345 678 now to verify your details or it will be closed today, we are waiting for you",
        ] {
            assert_eq!(follow_up(text), None, "{text}");
        }
    }

    #[test]
    fn questions_get_a_topic() {
        let cases = [
            ("តើ ABA សុំលេខកូដ OTP តាមសារទេ?", Intent::AsksAboutCodes),
            ("Does a bank ever ask for my PIN?", Intent::AsksAboutCodes),
            ("តើលេខ 012 345 678 ជាអ្នកបោកទេ?", Intent::AsksAboutContact),
            ("is this number a scammer?", Intent::AsksAboutContact),
            ("How do I report a scam?", Intent::AsksHowToReport),
            ("do you save my messages?", Intent::AsksPrivacy),
            ("what can you do", Intent::AsksWhatBotDoes),
            ("តើថ្ងៃនេះភ្លៀងទេ?", Intent::OtherQuestion),
        ];
        for (text, intent) in cases {
            assert_eq!(detect(text), Some(intent), "{text}");
        }
        assert_eq!(detect("Your parcel is waiting. Pay the fee here."), None);
    }

    #[test]
    fn model_wins_except_for_victims_and_long_rule_guesses() {
        let question = Some(Intent::OtherQuestion);
        assert_eq!(
            decide(question, None, "is it real?", false),
            Intent::OtherQuestion
        );
        assert_eq!(
            decide(question, Some(Intent::Check), "is it real?", false),
            Intent::Check
        );
        assert_eq!(
            decide(question, None, &"a".repeat(200), false),
            Intent::Check
        );
        assert_eq!(
            decide(
                Some(Intent::AlreadyScammed),
                Some(Intent::Check),
                "x",
                false
            ),
            Intent::AlreadyScammed
        );
        assert_eq!(decide(None, None, "x", false), Intent::Check);
    }

    #[test]
    fn questions_about_oneself_are_told_from_offers() {
        for text in [
            "can i sell my telegram account?",
            "What should I do with this app?",
            "is it ok to share my ID card?",
            "Should I pay a fee to get a loan?",
            "can i lend my bank account to a friend?",
            "លក់គណនីធនាគារបានអត់?",
            "ខ្ញុំលក់ account Telegram បានអត់?",
            "តើខ្ញុំគួរលក់គណនី Telegram ទេ?",
        ] {
            assert!(about_oneself(text), "{text}");
        }
        for text in [
            "can i buy your telegram account?",
            "Can I borrow some money?",
            "Do you want to earn money at home?",
            "ខ្ញុំទិញគណនីធនាគារ លក់បានអត់?",
            "ខ្ញុំចង់ជួលគណនី បានអត់?",
            "តើអ្នកចង់លក់គណនីទេ?",
            "ខ្ញុំអាចឱ្យ 200$ ក្នុងមួយខែ យកអត់?",
        ] {
            assert!(!about_oneself(text), "{text}");
        }
    }

    #[test]
    fn forwarded_messages_are_always_checked() {
        let notice = "យើងបានផ្ញើលេខកូដ OTP ទៅលេខទូរស័ព្ទរបស់អ្នក សូមកុំប្រាប់អ្នកណា";
        assert_ne!(detect(notice), Some(Intent::AlreadyScammed));
        for intent in [
            Intent::AlreadyScammed,
            Intent::OtherQuestion,
            Intent::OpenedFile,
        ] {
            assert_eq!(
                decide(Some(intent), Some(intent), "តើអ្នកជានរណាទេ", true),
                Intent::Check
            );
        }
    }
}
