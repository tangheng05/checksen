use std::ops::Range;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::{Check, Signal, Subject, indicators, link};
use jobs::{
    AMOUNT, ASK_TO_PAY, AT_HOME, BOT_INTERVIEW, EASY_MONEY, HIRED, HIRED_THEN_HAND_OVER, JOB_FEE,
    NO_FEE, PAY_TO_VERIFY, SCHOOL, UNIFORM_FEE, UNIFORM_GIVEN, WORK, books_through_bot,
    links_free_hosting, start,
};

mod codes;
mod everyday;
mod installs;
mod jobs;
mod tricks;

pub const RULES_VERSION: u32 = 43;

// Bare otp/pin only as whole Latin words, so "pink" or "shipping" don't count.
const SECRET_CODE_KM: &str = r"(?:លេខកូដ(?:otp|pin|ផ្ទៀងផ្ទាត់|សម្ងាត់|\d+ខ្ទង់|ដែល(?:ទើបតែ)?(?:ទទួល|ផ្ញើ))|លេខសម្ងាត់|(?:^|[^a-z0-9])(?:otp|pin)(?:$|[^a-z0-9]))";
const SECRET_CODE_EN: &str = r"(?:otp|pin|password|passcode|one[- ]time (?:password|pin|code)|(?:verification|security|sms) code|\d[- ]digit code|code (?:we|i|you) (?:just )?(?:sent|received|got))\b";
const NEVER_SHARE: &str =
    r"(?:កុំ|មិនត្រូវ|មិនដែល)(?:ប្រាប់|ផ្ញើ|ផ្តល់|ចែករំលែក)|\b(?:do not|don't|never) (?:share|give|send|tell)";
const WIFI_CODE: &str = concat!(
    r"\bwi-?fi (?:\w+ )?(?:pin|code)|\bwi-?fi\b.{0,60}\bpassword|\b(?:password|passcode|pin|code)\b[^.!?\n]{0,25}\bwi-?fi",
    r"|(?:កូដ|សម្ងាត់|pin|password)[^.!?។\n]{0,15}(?:wi-?fi|វ៉ាយហ្វាយ)|(?:wi-?fi|វ៉ាយហ្វាយ).{0,40}(?:សម្ងាត់|password)",
);
// After an emoji, a greeting or a polite word, but not in quotes or after "they say:".
macro_rules! opens {
    () => {
        concat!(
    r#"(?:(?:^(?:(?:aba|acleda|wing|telegram|whatsapp|facebook)(?: (?:bank|support|team|security|service))?:)?|[^\p{L}\p{M}\p{N}\s"'“”‘’«»:៖(])\s*(?:(?:hi|hello|hey|dear|good (?:morning|afternoon|evening)|sir|madam|mum|mom|customer|bro|sis|and|then|so) ){0,3}"#,
    r"(?:(?:please|pls|plz|now|just|kindly|quickly) ){0,2}|\b(?:you (?:must|need to|have to|should)|(?:can|could) (?:yo)?u) (?:please )?)",
        )
    };
}
const OPENS: &str = opens!();
const ASKS_FOR: &str = concat!(
    opens!(),
    r"(?:(?:send|give|tell|forward|provide)(?: (?:me|us|to us|to me))|reply with) (?:the |your |that |this )?",
);
macro_rules! opens_km {
    () => {
        concat!(
    r#"(?:(?:^|[^\p{L}\p{M}\p{N}\s"'“”‘’«»:៖(])\s*(?:សួស្តី)?\s?(?:(?:បង|អ្នក|លោក|អូន|ប្អូន)(?:ស្រី|ប្រុស|អើយ)?\s?)?(?:សូម|ជួយ|ត្រូវ|មេត្តា)?|[^\sា]\s+សូម)\s?"#,
            r"(?:(?:បង|អ្នក|លោក)\s?)?(?:ជួយ\s?)?",
        )
    };
}
const OPENS_KM: &str = opens_km!();
const ASKS_FOR_KM: &str = concat!(opens_km!(), r"(?:ផ្ញើ|ប្រាប់|ផ្តល់)\s?");
// "Forward the code to us".
const SENDS_ON: &str = r#"(?:^|[^\p{L}\p{M}\p{N}\s"'“”‘’«»:៖(]|\b(?:please|pls|kindly|must|to))\s*(?:please |pls |now |kindly )?(?:send|give|forward) (?:the |your |that |this )?(?:\w+ )?"#;
const ONE_TIME_CODE: &str = r"otp|one[- ]time (?:pin|password|code)";
// Hotels, bikes and doors have these too, so they count only for an account.
const OTHER_CODE: &str = r"pin|\d[- ]digit (?:\w+ )?(?:code|pin)|(?:verification|log-?in|sms|confirmation|security) code";
macro_rules! logs_in {
    () => {
        "aba|acleda|wing|bakong|canadia|sathapana|prasac|true ?money|pi ?pay|telegram|whatsapp|facebook|messenger|instagram|gmail|google|tiktok"
    };
}
const LOGS_IN: &str = concat!("(?:", logs_in!(), ")");
const ACCOUNT: &str = concat!("(?:bank|wallet|accounts?|", logs_in!(), ")");
macro_rules! logs_in_km {
    () => {
        "អេស៊ីលីដា|វីង|តេឡេក្រាម|ហ្វេសប៊ុក|អ៊ីនស្តាក្រាម|ទីកតុក|តិកតុក"
    };
}
const LOGS_IN_KM: &str = concat!("(?:", logs_in_km!(), ")");
const ACCOUNT_KM: &str = concat!("(?:គណនី|កុង|ធនាគារ|", logs_in_km!(), ")");
const CHAT_APP: &str =
    r"(?:telegram|whatsapp|facebook|instagram|gmail|tiktok|messenger|តេឡេក្រាម|ហ្វេសប៊ុក)";
const CODE_JUST_SENT: &str = concat!(
    r"\bcode\b[^.!?\n]{0,30}\byou(?:['’]ve| have)? (?:just (?:now )?(?:received|got|get)\b|(?:received|got)(?: (?:by|on|via|now|just now|today|to|and|so)\b|\s*(?:[.,;!?\n]|$)))",
    r"|\bcode\b[^.!?\n]{0,20}\b(?:i|we)(?:['’]ve| have)? (?:\w+ )?(?:sent|texted)\b|\b(?:i|we)(?:['’]ve| have)? (?:\w+ )?(?:sent|texted)\b[^.!?\n]{0,40}\bcode\b",
    r"|\b(?:code|it)\b[^.!?\n]{0,30}\b(?:(?:sent|texted) to you|by (?:mistake|accident))\b",
    r"|កូដ[^។!?\n]{0,40}(?:ទើប|(?:ផ្ញើ|ចូល)(?:ច្រឡំ|ច្រលំ)?(?:ទៅ|មក)(?:ដល់|ក្នុង)?\s?(?:លេខ|ទូរស័ព្ទ)|ចូលទូរស័ព្ទ|ច្រឡំ|ច្រលំ|តាម\s?(?:សារ|sms))",
    r"|ទើប[^។!?\n]{0,10}(?:ផ្ញើ|ទទួល)[^។!?\n]{0,10}កូដ|ផ្ញើ(?:លេខ)?កូដ[^។!?\n]{0,20}ទៅ\s?(?:បង|លេខ(?:បង|អ្នក|ទូរស័ព្ទ)|ទូរស័ព្ទ)",
);
const CODE_TO_PHONE: &str = r"\b(?:code|it)\b[^.!?\n]{0,30}\b(?:(?:to|on|reach(?:es|ed)?) your (?:\w+ )?(?:phone|number|mobile)|by (?:sms|text))\b";
/// It reached the reader's own phone, or was never meant for them.
const CODE_WENT_ASTRAY: &str = concat!(
    r"\b(?:code|it)\b[^.!?\n]{0,40}\b(?:to|on|reach(?:es|ed)?) your (?:\w+ )?(?:phone|number|mobile|telegram|sms)\b",
    r"|\b(?:code|number)\b[^.!?\n]{0,40}\bby (?:mistake|accident)\b",
    r"|កូដ[^។!?\n]{0,40}(?:ច្រឡំ|ច្រលំ|(?:ចូល|ទៅ|មក|ក្នុង)\s?(?:លេខ|ទូរស័ព្ទ)\s?(?:របស់)?\s?(?:បង|អ្នក|អូន|លោក))",
);
const NEWS_OR_WARNING: &str = r"មាន\s?(?:គេ|ជន|អ្នក)\s?(?:ក្លែង|បន្លំ)\s?(?:ខ្លួន\s?)?ជា\s?(?:ប៉ូលិស|នគរបាល|មន្ត្រី|ធនាគារ|បុគ្គលិក|admin|telegram|facebook)|ព័ត៌មាន៖|ក្រើនរំលឹក|ជនសង្ស័យ|ជនឆបោក|ជនខិលខូច|ជនរងគ្រោះ|ក្លែងបន្លំ|ការបន្លំ|បញ្ឆោត|សូមប្រយ័ត្ន|\bnews\b|\bwarns\b|\bnever (?:ask|charge)";
// A warning or an article as a whole: it starts like one, or tells what police, banks or scammers say.
const TELLS: &str = concat!(
    r"^[^a-z0-9\x{1780}-\x{17B3}]*(?:(?:breaking |local |latest |today.?s |scam )?news(?:\s*[:៖|–—-]|\n| (?:about|update)\b)|(?:scam |fraud )?(?:warning|alert)\b|beware\b|be careful\b",
    r"|(?:សូម)?(?:ប្រយ័ត្ន|ប្រុងប្រយ័ត្ន)|(?:សេចក្តី|ដំណឹង)?ព្រមាន|ព័ត៌មាន|(?:សូម)?ក្រើនរំ[លឭ])",
    r"|\b(?:police|officials?|ministry|authorities|banks?|aba|acleda|wing|telegram) (?:\w+ )?(?:warn|warns|warned|warning) (?:that|about|of|against|people|everyone|customers|users|the public)\b",
    r"|\b(?:police|authorities) (?:\w+ )?(?:say|says|said|arrest|arrested)\b",
    r"|\b(?:banks?|aba|acleda|wing|telegram|staff)(?: \w+)? never (?:asks?|calls?|sends?)\b[^.!?]{0,40}\b(?:otp|pin|passwords?|codes?)\b",
    r"|\b(?:scammers?|fraudsters?|thieves|criminals)\b[^.!?]{0,20}\b(?:say|says|ask|asks|tell|tells|send|sends|sending|pretend|claim|write|call|calling|message|use|trick)\b",
    r"|\bif (?:someone|somebody|anyone|they|an? \w+) (?:says?|claims?|asks?|tells?|sends?|calls?)\b|\b(?:someone|somebody|callers?|strangers?) (?:\w+ )?(?:says?|said|asks?|asked|calls?|called|writes?|wrote)\b",
    r"|(?:ប៉ូលិស|នគរបាល|សមត្ថកិច្ច|ក្រសួង|ធនាគារ)(?:ជាតិ|\s)?(?:បាន)?(?:ព្រមាន|ចាប់ខ្លួន|ឃាត់ខ្លួន|មិនដែល(?:សុំ|ឱ្យ|ទាមទារ|ផ្តល់))",
    r"|ជន(?:បោកប្រាស់|ឆបោក|ខិលខូច|សង្ស័យ)[^។!?]{0,20}(?:និយាយ|ប្រាប់|សុំ|ទាមទារ|បង្កើត|ប្រើ|ធ្វើ|ផ្ញើ|សន្យា|តែង|អាច|ក្លែង|លួច|យក|បញ្ឆោត)",
    r"|បើ(?:មាន)?(?:គេ|នរណា|អ្នកណា)(?:ម្នាក់)?(?:ប្រាប់|សុំ|ឱ្យ|ទាក់ទង|ផ្ញើ)",
    r"|មាន\s?(?:គេ|ជន|អ្នក)\s?(?:ក្លែង|បន្លំ)\s?(?:ខ្លួន\s?)?ជា\s?(?:ប៉ូលិស|នគរបាល|មន្ត្រី|ធនាគារ|បុគ្គលិក|admin|telegram|facebook)",
);
static TELLS_OF_SCAMS: LazyLock<Regex> = LazyLock::new(|| compile(TELLS));
const ACCOUNT_PROBLEM: &str = r"គណនី.{0,20}(?:ខូច|មានបញ្ហា)|\baccount\b.{0,30}\b(?:compromised|damaged|at risk|has a problem)|\bproblem with your (?:bank )?account";

const PROGRAM_NAME: &str = r"\.(?:apk|xapk|apks|apkm|exe|scr|bat|vbs|vbe|ps1|msi|msc|chm|xll|cmd|sh|hta|lnk|jar|pif|jse|wsf|vhdx|appinstaller|mobileconfig|msix|msu|diagcab|jnlp|rdp|sct|au3|a3x|pyw|pyz|pyzw)\b";
const REMOTE_APPS: &str = r"anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid";
const REMOTE_WARNING: &str = r"កុំ(?:ដំឡើង|ទាញយក|ស៊ែរ|ចែករំលែក|បង្ហាញ|បើក)|\b(?:never|do not|don['’]?t) (?:install|download|open|share)\b";

/// Asks the reader for money, not about money already sent or owed.
static LEND_ME: LazyLock<String> = LazyLock::new(|| {
    let km = r"\$?\d[\d,.]*\s?(?:\$|៛|usd|ដុល្លារ|រៀល|ពាន់|ម៉ឺន)*";
    let sum = r"(?:money|cash|\$\s?\d|\d[\d,.]*\s?(?:usd|dollars?|bucks|riels?|៛|\$))";
    // Without a currency, as "200 photos" would go on.
    let en = format!(
        r"(?:{sum}|\d[\d,]*\d(?:\s*(?:[.,;!?\n]|$)| (?:please|pls|plz|now|today|tonight|asap|quick(?:ly)?|first|until|till|for|by|via|to my|don['’]?t|do not)\b))"
    );
    [
        format!(r"(?:សុំ|ចង់)ខ្ចី(?:លុយ|ប្រាក់|{km})"),
        format!(
            r"ខ្ចី(?:(?:លុយ|ប្រាក់)(?:បង|អូន|ប្អូន)?\s?(?:{km})?|(?:បង|អូន|ប្អូន)?\s?{km})\s?(?:សិន|បន្តិច|ផង|បាន(?:ទេ|អត់|ឬ))"
        ),
        format!(
            r"(?:(?:ផ្ញើ|ផ្ទេរ|វេរ|បាញ់)(?:(?:លុយ|ប្រាក់)(?:{km})?|{km})|ផ្ទេរ|វេរ)មក(?:ខ្ញុំ|អូន|ប្អូន|បង|កូន)?(?:បន្តិច)?(?:សិន|ផង)"
        ),
        format!(
            r"\b(?:(?:can|could|would|will) (?:you|u) (?:please )?|(?:please|pls|plz|kindly|just) |need you to )(?:(?:lend|loan|send|transfer|wire) me (?:some |about )?{en}|give me (?:some |about )?{sum})"
        ),
        format!(
            r"{}(?:(?:hi|hey|hello|bro|sis|brother|sister|bong|dear|mum|mom|dad|friend|and|so|quick) ){{0,3}}(?:lend|loan) me (?:some |about )?{en}",
            start!()
        ),
        format!(
            r"\b(?:(?:can|could|may) i|(?:need|want|have) to) borrow (?:some )?{en}"
        ),
    ]
    .join("|")
});
/// A discount, change or a refund, which sounds like money to send.
static MONEY_OFF: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            // "$200 change my phone broke" goes on, so the money isn't change.
            r"(?:\bgive me (?:some |about |an? |the )?(?:{SUM}|money) (?:off|discount)(?: (?:the|this|that|on|next) [^.,;!?\n]{{1,40}}?)?|(?:{SUM}|\bmoney) (?:change|refund))",
            r"(?P<end>\s*(?:[.,;!?\n]|$)| (?:please|pls|when|if|for|from|and|today|now)\b)",
            r"|(?:(?:ផ្ញើ|ផ្ទេរ|វេរ|បាញ់)\s?)?(?:{SUM}\s?)?(?:លុយ|ប្រាក់)អាប់(?:\s?{SUM})?|បញ្ចុះតម្លៃ\s?{SUM}",
        ),
        SUM = SUM,
    ))
});
const DONT_CALL_ME: &str = concat!(
    r"កុំ(?:ទាន់|អាល)?(?:តេ|ទូរស័ព្ទ|ខល|call)(?:មក|រកខ្ញុំ|ណា|[\s,។!]|$)",
    r"|\b(?:do not|don['’]?t) (?:call|phone|ring)(?: (?:me|back|yet|now|right now|today|this number|i|i['’]?m)\b|\s?(?:[.,;!]|$))",
);
pub(super) const SUM: &str = concat!(
    r"(?:\$\s?\d(?:[\d,.]*\d)?|\d(?:[\d,.]*\d)?\s?(?:\$|៛|usd|khr|dollars?|riels?|ដុល្លារ|រៀល|ម៉ឺន|ពាន់)",
    r"|\b(?:(?:an?|one|two|three|four|five|six|seven|eight|nine|ten|fifteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|million)[ -](?:and )?)+(?:usd|dollars?|bucks|riels?)",
    r"|(?:មួយ|ពីរ|បី|បួន|ប្រាំ|ដប់|ម្ភៃ|(?:សាម|សែ|ហា|ហុក|ចិត|ប៉ែត|កៅ)សិប|រយ|ពាន់|ម៉ឺន|សែន)+\s?(?:ដុល្លារ|រៀល))",
);
/// Whether an amount of money is named.
pub fn names_money(message: &str) -> bool {
    static AMOUNT: LazyLock<Regex> = LazyLock::new(|| compile(SUM));
    AMOUNT.is_match(&Normalized::new(message).spaced)
}
const BANK: &str =
    r"(?:bank|aba|acleda|wing|bakong|canadia|sathapana|prasac|true ?money|pi ?pay|wallet)\b";
const BANK_KM: &str = r"(?:គណនី|កុង|aba|acleda|wing|អេស៊ីលីដា|វីង)";
const MOVED_GROUP: &str = concat!(
    r"\b(?:(?:group|channel)(?: chat)?|(?:this|our) chat) (?:(?:has|have|is|was|will be|just|now) )*(?:moving|moved|migrat\w+)\b",
    r"|\bmov(?:e|ed|ing) (?:to|into) (?:a |our |the )?new (?:group|channel|chat)\b",
    r"|\b(?:old|previous) (?:group|channel)\b|\b(?:changed|replaced) (?:the |our |this )?(?:group|channel)\b",
    r"|(?:group|channel|ក្រុម|គ្រុប|ឆានែល)[^។!?\n]{0,30}(?:ប្តូរ|រើ|ផ្លាស់)\s?(?:ទៅ|ប្តូរ|ទីតាំង|មក)|(?:ប្តូរ|រើ|ផ្លាស់)\s?ទៅ\s?(?:group|channel|ក្រុម|គ្រុប|ឆានែល)\s?ថ្មី",
    r"|(?:group|channel|ក្រុម|គ្រុប|ឆានែល)\s?ចាស់",
);
/// Telegram's own links, and words that only look like a group or a move.
static NOT_A_MOVED_GROUP: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"(?:https?://)?(?:www\.)?(?-u:\b)(?:t|telegram)\.me/[a-z0-9_+/?=&-]*|ក្រុម\s?(?:ហ៊ុន|ការងារ|គ្រួសារ|បាល់|កីឡា|តន្ត្រី)|\b(?:group|channel) (?:name|photo|picture|icon|rules)\b",
    )
});
/// Where Telegram really comes from, and a news site's own link.
static TELEGRAM_STORES: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?:https?://)?(?:(?:www|desktop|macos)\.)?(?-u:\b)(?:telegram\.org|play\.google\.com|apps\.apple\.com)(?:/[a-z0-9_.+/?=&%-]*|(?P<end>[^a-z0-9.-])|\.?$)",
        r"|\bread more\b[\s:]*(?:https?://\S+)?|អាន(?:បន្ត|បន្ថែម|លម្អិត)[\s:៖]*(?:https?://\S+)?",
    ))
});
/// Things a shop sells or prints, and other things people rent.
static NOT_A_KHQR_RENTAL: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"khqr (?:code )?(?:stands?|stickers?|signs?|holders?|frames?|speakers?)\b|(?:ស្តង់|ស្ទីគ័រ|ផ្លាក|ជើងទម្រ)\s?(?:ដាក់\s?)?khqr|khqr\s?(?:ស្តង់|ស្ទីគ័រ|ផ្លាក)",
        r"|ជួល\s?(?:ផ្ទះ|បន្ទប់|ឡាន|ម៉ូតូ|តូប|ដី|កន្លែង)",
    ))
});
static NO_COMMISSION: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"\b(?:no|without|zero|free of|0 ?%) (?:any )?commission\b|(?:គ្មាន|ឥត|មិនគិត|មិន(?:ចាំ)?បាច់(?:បង់|គិត)?)\s?(?:ថ្លៃ)?\s?(?:កម្រៃ|ជើងសារ)(?:ជើងសារ)?",
    )
});
static OTHER_CARDS: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"\b(?:sim|library|student|member(?:ship)?|id|memory|sd|business|name|gift|staff|employee|school|work|bus|key|access|door|loyalty) ?cards?\b|\bphone (?:case|cover)\b|ស្រោម\s?ទូរស័ព្ទ|កាត\s?(?:ស៊ីម|មេម៉ូរី|សិស្ស|និស្សិត|សមាជិក|បុគ្គលិក|ទូរស័ព្ទ)|ស៊ីមកាត",
    )
});
const HACKED: &str = r"\bhack(?:ed|ers?|ing)?\b|\bcyber-?\s?attack|ហេក|វាយប្រហារ|សាយប័រ";
const LIFTS_LIMIT: &str = concat!(
    r"\b(?:remove|lift|increase|raise|unlock|bypass|cancel)\b[^.!?\n]{0,40}\blimits?\b",
    r"|\blimits?\b[^.!?\n]{0,20}\b(?:removed|lifted|increased|raised|unlocked)\b",
    r"|\blimits?\b[^\n]{0,40}\b(?:remove|lift|increase|raise|unlock) it\b",
    r"|(?:ដក|ដោះ|លុប|បើក|ដំឡើង|បង្កើន|តម្លើង)(?:ចេញ|ការ|\s)*(?:កម្រិត|លីមីត|limit)",
);
const TRANSFERS: &str = r"\btransfer|\bsend more than\b|\bkhqr\b|\bbakong\b|ផ្ទេរ|បាគង";
/// Told to write to someone, tap something or pay, which a name like "Telegram" alone isn't.
static TURN_TO: LazyLock<String> = LazyLock::new(|| {
    format!(
        concat!(
            r"(?:\b(?:contact|message|chat|dm|inbox|text|write|click|tap)\b|ទាក់ទង|ឆាត|ផ្ញើសារ|ចុច)[^។!?\n]{{0,60}}",
            r"(?:{USERNAME}|{ON_CHAT}|{LINK}|\blink\b|តំណ)",
            r"|\b(?:message|dm|inbox|text|pm)\s?(?:me|us|មក|ខ្ញុំ)|\b(?:click|tap) here\b|ចុច\s?(?:លើ)?\s?ទីនេះ",
            r"|{SUM} (?:service )?fee\b|\bfee (?:of|is) {SUM}|(?:ថ្លៃសេវា\s?(?:តែ|ត្រឹម)?|បង់\s?(?:តែ|ត្រឹម))\s?{SUM}|ឆាតមក\s?(?:យើង|ខ្ញុំ)",
        ),
        USERNAME = USERNAME,
        ON_CHAT = ON_CHAT,
        LINK = LINK,
        SUM = SUM,
    )
});
/// A news site's own link, and "no need to go to a branch", which would clear the offer.
static NOT_THE_OFFER: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?:\b(?:click|tap)\b[^.!?\n]{0,20})?\bread (?:more|the (?:full )?(?:story|article))\b[\s:]*(?:https?://\S+)?",
        r"|(?:ចុច\s?(?:លើ)?\s?(?:link|តំណ)?\s?(?:ដើម្បី)?\s?)?អាន(?:បន្ត|បន្ថែម|លម្អិត)[\s:៖]*(?:https?://\S+)?",
        r"|\b(?:no need|don['’]?t (?:need|have)|without)\b[^.!?\n]{0,20}\b(?:branch|counter)\b",
        r"|មិន(?:ចាំ)?បាច់(?:ទៅ|មក)?[^។!?\n]{0,10}(?:សាខា|បញ្ជរ|ធនាគារ)",
    ))
});
static I_MOVED_IT: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"ខ្ញុំ(?:បាន)?(?:ផ្ទេរ|វេរ)[^។!?\n]*|\b(?:i|we)(?:['’]ve| have)? (?:sent|moved|transferred)\b[^.!?\n]*",
    )
});
// The money itself went astray, not goods or papers that have a price.
static MONEY_SENT_BY_MISTAKE: LazyLock<String> = LazyLock::new(|| {
    format!(
        concat!(
            r"\b{sent}{filler} {en}.{{0,60}}{oops}",
            r"|\b{by_mistake}\b[^.!?\n]{{0,10}}\b{sent}{filler} {en}",
            r"|\b(?:the|my|our) {en}[\s,.!]{{1,3}}(?:(?:i|we) )?(?:just )?{sent}\b(?: (?:it|to|you|u))*{oops}",
            r"|\b{sent}(?: (?:you|the|some|my|our))* {en}.{{0,30}} to the wrong (?:account|number)\b",
            r"|\btransferred(?: \w+){{0,3}} to the wrong (?:account|number)\b.{{0,40}}{en}",
            // An amount without a currency, since "300 pages" would go on.
            r"|\b{sent}{filler} {number}(?: {to_you}[^.!?\n]{{0,20}})?{oops}",
            r"|\b{by_mistake} {sent}{filler} {number}(?: {to_you}|[.,!]|$)",
            r"|\b{sent} (?:my|our) (?:[\w'’]+ ){{0,2}}(?:salary|wages?|savings|tuition|fees?)(?: (?:to|into|for) [^.!?\n]{{0,40}})?{oops}",
            // Only money goes to a bank, and to you "by mistake, $200".
            r"|\b(?:{sent}|put|went|came)\b[^.!?\n]{{0,40}} {to_your} {bank}[^.!?\n]{{0,40}}{oops}",
            r"|\b(?:{sent}|put|went|came){thing} {to_your} account(?: (?:number|just now|today|yesterday))?{oops}",
            r"|\b{by_mistake}\b[^.!?\n]{{0,10}}\b{sent}{thing} (?:{to_your} (?:{bank}|account\b)|your account\b)",
            r"|\bpaid your account{oops}|\b(?:transferred|paid|wired)(?: (?:it|this))?(?: to)? (?:you|u){oops}",
            r"|\bsent{thing} to (?:you|u){oops}[\s,.:]*(?:(?:just now|today|yesterday|it was|about)[\s,.]*)*{sum}",
            r"|\b(?:i|we) (?:\w+ )?{sent} (?:(?:to )?(?:you|u) )?(?:the |a )?wrong amount\b",
            r"|\bwrong transfer\b|(?:ផ្ទេរ|វេរ|បាញ់|ផ្ញើ\s?(?:លុយ|ប្រាក់|{sum})).{{0,20}}{wrong}|ផ្ញើ{wrong}\s?(?:លុយ|ប្រាក់|{sum})",
            r"|(?:ច្រឡំ|ច្រលំ).{{0,10}}(?:ផ្ទេរ|វេរ|បាញ់|ផ្ញើ\s?(?:លុយ|ប្រាក់|{sum}))|(?:លុយ|ប្រាក់|{sum}).{{0,30}}(?:ច្រឡំ|ច្រលំ).{{0,30}}ចូលគណនី|(?:ច្រឡំ|ច្រលំ).{{0,30}}(?:លុយ|ប្រាក់|{sum}).{{0,30}}ចូលគណនី",
            r"|ផ្ញើ\s?(?:ថ្លៃ[^។!?\n]{{0,12}})?(?:ចូល|ទៅ)?\s?{wrong}[^។!?\n]{{0,15}}{bank_km}",
            r"|{wrong}\s?ផ្ញើ\s?(?:ចូល|ទៅ)\s?{bank_km}|ផ្ញើ\s?(?:ចូល|ទៅ)\s?{bank_km}[^។!?\n]{{0,20}}{wrong}",
            r"|ផ្ញើ\s?{wrong}(?:លេខ)?\s?(?:ទៅ|មក|ចូល)\s?(?:បង|អ្នក|លោក|អូន)(?:ស្រី|ប្រុស)?\s?(?:ហើយ)?[\s,]*{sum}",
        ),
        sent = r"(?:sent|transferred|paid|wired|deposited)",
        filler = r"(?: (?:to|you|u|your|the|some|my|our|this|that|about|a|an|extra|total|of|all))*",
        en = format_args!(r"(?:{SUM}|(?:money|cash|funds|payment|rent)\b)"),
        number = r"\d[\d,]{2,}",
        thing = format_args!(
            r"(?: (?:it|this|something|over|the|my|our|some|a|whole|wrong|extra|amount|money|cash|payment|rent|salary|savings|{SUM}|\d[\d,]*))*"
        ),
        to_you = r"(?:to|into|in) (?:you|u|your)\b",
        to_your = r"(?:to|into|in) your",
        bank = BANK,
        by_mistake = r"(?:accidentally|mistakenly|wrongly|by (?:mistake|accident))",
        oops = r"\s(?:by mistake|by accident|accidentally|mistakenly|in error)\b",
        wrong = r"(?:ច្រឡំ|ច្រលំ|ខុស)",
        bank_km = BANK_KM,
        sum = SUM,
    )
});
static MONEY: LazyLock<String> = LazyLock::new(|| {
    format!(
        r"{SUM}|\b\d[\d,]{{2,}}\b|\b(?:money|cash|funds|payment|rent|salary|wages?|savings|tuition|fees?|pay|paid|transfer(?:red)?|wired)\b|លុយ|ប្រាក់|ផ្ទេរ|វេរ|បាញ់"
    )
});
const QUICK_LOAN: &str = r"ខ្ចី(?:លុយ|ប្រាក់)(?:បាន)?(?:ឆាប់|រហ័ស|លឿន|ងាយ|ភ្លាម)|ខ្ចី(?:លុយ|ប្រាក់)(?:តាម)?(?:អនឡាញ|online)|(?:ខ្ចី(?:លុយ|ប្រាក់)).{0,40}(?:មិន(?:ចាំ)?បាច់(?:ដាក់|មាន)|អត់|គ្មាន|មិនត្រូវការ)(?:ទ្រព្យ|អ្នក)?ធានា";
static DONT_TAP: LazyLock<Regex> =
    LazyLock::new(|| compile(r"កុំ(?:ទាន់)?(?:ចុច|ចូល|បើក)(?:លើ|តាម)?\s?(?:link|តំណ|លីង)"));
const PAYS_DELIVERY_FOR_PRIZE: &str = r"បង់(?:តែ)?ថ្លៃដឹក.{0,30}(?:ដើម្បី|ទើប(?:អាច)?)ទទួល(?:បាន)?រង្វាន់";
const WORK_AT_HOME: &str =
    r"(?:ធ្វើការ|ការងារ)(?:ធ្វើ)?(?:នៅ|ពី)ផ្ទះ|ធ្វើពីផ្ទះ|\bwork(?:ing)? (?:from|at) home\b";
const DATA_ENTRY: &str = r"\bdata[- ]entry\b";
const WAGE_SOON: &str = concat!(
    r"(?:\$|\d|\b(?:usd|dollars?|riels?|paid|pay|salary|wages?)\b|៛|ដុល្លារ|រៀល|លុយ|ប្រាក់)[^.!?។\n]{0,15}",
    r"(?:\b(?:hourly|daily|weekly|(?:every|per|an?|each) (?:hour|day|week))\b|/ ?(?:hr|hour|day|week)\b|(?:រាល់|ប្រចាំ|(?:ក្នុង)?មួយ)\s?(?:ម៉ោង|ថ្ងៃ|សប្តាហ៍))",
    r"|\b(?:hourly|daily|weekly|every (?:hour|day|week)) (?:\$|\d|pay|payment|payout|wages?|salary|cash)",
);
// Likes, stars and reviews done for money, usually in "tasks".
const PAID_TASK: &str = concat!(
    r"ភារកិច្ច|(?:ដាក់|ឱ្យ)(?:ផ្កាយ|ពិន្ទុ)|ចុច\s?(?:ឡាយ|like)",
    r"|\btasks?\b|\b(?:like|rate|review)(?:ing)? (?:\w+ )?(?:videos?|hotels?|products?|posts?|pages?|shops?|apps?)\b",
);
const TASK_INCOME: &str = concat!(
    r"ចំណូល|រកបាន|រកលុយ|រកប្រាក់|កម្រៃ|ចំណេញ|ទទួលបាន(?:លុយ|ប្រាក់|\s?\$|\s?\d)",
    r"|\b(?:earn|earnings?|income|profits?|commission|(?:per|a|every|each) (?:day|task))\b",
);
const SCAMMERS_OFFER: &str = concat!(
    r"\b(?:scammers?|fraudsters?) (?:\w+ )?(?:offer|promise|post|pay|want|let)\w*\b",
    r"|ជន(?:បោកប្រាស់|ឆបោក)\s?(?:តែង|ច្រើន|សន្យា|ផ្តល់|ឱ្យ|ផុស)",
);
static OWN_MONEY_TO_START: LazyLock<String> = LazyLock::new(|| {
    format!(
        concat!(
            r"(?:បញ្ចូល|ដាក់|កក់|តម្កល់|បង់|ផ្ទេរ)(?:ទឹក)?(?:លុយ|ប្រាក់|ទុន)?(?:កក់|ជាមុន|មុន)?\s?(?:តែ|ត្រឹម|ចំនួន)*\s?{sum}",
            r"\s?(?:ជាមុន|មុន|សិន)?\s?(?:ដើម្បី|ទើប(?:អាច)?)\s?(?:អាច)?(?:ចាប់ផ្[តដ]ើម|បើក|ដោះសោ|ធ្វើ|ទទួលភារកិច្ច)",
            r"|\b(?:deposit|top[- ]?up|recharge|pay|send|transfer|put in)\b (?:just |only |a |your )*{sum}(?: \w+){{0,3}} to (?:start|begin|unlock|open|activate|join)\b",
        ),
        sum = SUM
    )
});
// Likes and stars paid by the day; the income keeps out shops that ask for a like.
const LIKES_FOR_MONEY: &str = r"ចុច\s?(?:ឡាយ|like)|(?:ដាក់|ឱ្យ)(?:ផ្កាយ|ពិន្ទុ)";
static DAILY_INCOME: LazyLock<String> = LazyLock::new(|| {
    format!(r"(?:ចំណូល|រកបាន|ចំណេញ|កម្រៃ|បានលុយ|បានប្រាក់)\s?{SUM}\s?(?:(?:ក្នុង)?មួយ|រាល់|ប្រចាំ)ថ្ងៃ")
});
static DEPOSIT_FIRST: LazyLock<String> = LazyLock::new(|| {
    format!(r"(?:កក់|បង់|ដាក់|បញ្ចូល)(?:លុយ|ប្រាក់)?(?:កក់)?\s?(?:តែ|ត្រឹម)?\s?{SUM}\s?(?:ជាមុន|មុន|សិន)")
});
const ON_CHAT: &str = r"(?-u:\b)(?:telegram|whatsapp)(?-u:\b)|តេឡេក្រាម|t\.me/";
const NO_SKILL: &str =
    r"មិន(?:ត្រូវការ|(?:ចាំ)?បាច់មាន)(?:បទពិសោធន៍|ជំនាញ)|មិន(?:ចាំ)?បាច់ចេះ|\bno (?:experience|skills?)\b";
const OFFER: &str = r"កម្ចី|ការងារ|រង្វាន់|\b(?:loan|job|prize|reward|won|winner|winnings|claim)\b";
const LINK: &str = concat!(
    r"https?://|(?-u:\b)www\.|[a-z0-9-]+\.[a-z]{2,}/",
    r"|[a-z0-9-]+\.(?:com|net|org|info|biz|top|xyz|kh|app|shop|store|site|online|club|vip|link|live|cc|io|co|icu|example)(?-u:\b)",
);
const USERNAME: &str = r"(?:^|[^\w@.])@[a-z]\w{3,}";
const CHAT_ONLY: &str = r"\b(?:telegram|whatsapp) only\b|\bonly (?:on|by|via|through) (?:telegram|whatsapp)\b|(?:telegram|តេឡេក្រាម|whatsapp)\s?តែ(?:ប៉ុណ្ណោះ|មួយ)";
/// Money sent to a phone number, or by scanning a QR that isn't the driver's.
static PAID_FROM_AFAR: LazyLock<String> = LazyLock::new(|| {
    format!(
        concat!(
            r"\b(?:(?:transfer|wire|send|pay)(?: (?:it|this|the|a|only|just|small|delivery|shipping|fee|cost|money|payment|deposit|{SUM}))*|money|cash|payment|fee) to (?:(?:my|our|this|the) )?(?:(?:phone |wing )?number)?[\s:]*{number}",
            r"|(?:វេរ|ផ្ទេរ|បាញ់|ផ្ញើ|បង់)(?:លុយ|ប្រាក់|ថ្លៃដឹក(?:ជញ្ជូន)?|{SUM}|\s)*(?:មក|ទៅ|តាម|ចូល)(?:ខ្ញុំ|យើង)?\s?(?:លេខ(?:ទូរស័ព្ទ)?)?[\s:៖]*{number}",
            r"|\bscan (?:this|our|my|the (?:attached )?(?:qr|khqr)(?: code)? (?:below|here|above|to pay (?:the|for|your|now)))\b|\bscan (?:(?:the|a) )?(?:qr|khqr)(?: code)? to pay\b",
            r"|\bscan (?:[\w'’]+ ){{0,4}}?to (?:confirm|settle|clear|complete) (?:the |your )?(?:{SUM} )?(?:\w+ )?(?:fee|cost|payment|transfer)\b",
            r"|\bpay(?: [\w$.]+){{0,4}}? (?:by|with|via|using|through) (?:the |this |our |my |a )?(?:qr|khqr)(?: code)? (?:(?:that )?(?:we|i)|below|above|here|attached|in this)\b",
            r"|ស្កេន\s?(?:(?:qr|khqr|កូដ|code)\s?)*(?:នេះ|ខាងក្រោម|ខាងលើ|(?:ដើម្បី)?(?:បង់|ទូទាត់))",
        ),
        SUM = SUM,
        number = r"\+?\d(?:[\s.-]?\d){7,}",
    )
});
/// With any of these, paying a driver or picking something up is no longer ordinary.
static NOT_ORDINARY: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"{LINK}|{USERNAME}|{CHAT_ONLY}|{PAID_FROM_AFAR}|(?-u:\b)(?:{BANK}|accounts?\b)|{BANK_KM}",
            r"|\b(?:held|stuck|on hold|seized)\b|ឃាត់ទុក|ជាប់(?:គយ|នៅ)",
            r"|(?:\bno|\bnot|\bcannot|n['’]?t) (?:\w+ ){{0,2}}cash\b|\bcash (?:\w+ )?(?:is|are)?(?: not|n['’]t)\b|\b(?:arrival|delivery) is(?: not|n['’]t)\b|មិន\S{{0,12}}(?:សាច់ប្រាក់|លុយសុទ្ធ)",
            r"|\b(?:police|arrest\w*|jail|court)\b|ប៉ូលិស|នគរបាល|ចាប់ខ្លួន|តុលាការ",
            r"|\b(?:after|once) (?:you(?:['’]ve| have)? )?(?:pay|paid|paying|payment|the payment)\b|(?:ក្រោយ|បន្ទាប់)(?:ពី|ពេល)?(?:បាន)?បង់",
        ),
        LINK = LINK,
        USERNAME = USERNAME,
        CHAT_ONLY = CHAT_ONLY,
        PAID_FROM_AFAR = *PAID_FROM_AFAR,
        BANK = BANK,
        BANK_KM = BANK_KM,
    ))
});
static SCANS_AND_PAYS: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        r"\bscan\b[^.!?\n]{{0,60}} and pay (?:the |your |a )?(?:small )?(?:{SUM} )?(?:delivery |shipping )?(?:fee|cost)(?: (?:here|online|now|first|with it))?\s*(?:[.,!?\n]|$)"
    ))
});
static SCANS_TO_TRACK: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\bscan (?:[\w'’]+ ){0,5}?to (?:track|follow|locate|see (?:where|when|(?:the |your |its )?(?:status|location|map|route))|find out (?:where|when)|check (?:where|(?:the |your |its )?(?:status|location)))\b",
        r"|ស្កេន[^។!?\n]{0,20}ដើម្បី\s?(?:តាមដាន|ដឹង|(?:មើល|ពិនិត្យ)\s?(?:ទីតាំង|ស្ថានភាព|កញ្ចប់|ឥវ៉ាន់))",
    ))
});
static PAID_ON_ARRIVAL: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"ឱ្យអ្នកដឹក|(?:ពេល|នៅពេល)(?:ទទួល|មកយក|មកដល់|ឥវ៉ាន់)|\bcash\b|\bon (?:arrival|delivery)\b|\bwhen it arrives\b",
        r"|\bpay (?:the |our |your )?(?:driver|rider|courier)(?:$|[^\w'’])",
        r"|\bwhen you (?:receive|get)(?: (?:it|them|(?:the|your) (?:parcel|package|order|items?|goods))\b|\s*(?:[.,!?\n]|$))",
    ))
});
static PAID_BEFORE: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"\b(?:pay|fee)\b[^.!?\n]{0,40}\b(?:first|now|in advance|upfront|online|immediately|to release)\b|ជាមុន|មុនសិន|ពេលទទួល(?:បាន)?សារ",
    )
});
/// Someone else picking it up, which gives the reader no way around the fee.
static THEY_PICK_UP: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\b(?:we|they|he|she|i|couriers?|drivers?|riders?|agents?|staff|team|shippers?|man|manager|colleague)(?:['’]ll)?",
        r"(?: (?:will|can|could|would|must|is|are|to|going|come|comes|go|goes|and|then|also))* (?:pick(?:s|ing)?|collects?|collecting|fetch(?:es)?|gets?)\b[^.!?\n]{0,60}",
        r"|(?:យើង(?:ខ្ញុំ)?|អ្នកដឹក(?:ជញ្ជូន)?|អ្នករត់ឥវ៉ាន់|បុគ្គលិក|ភ្នាក់ងារ|ក្រុមការងារ|គាត់)(?:របស់យើង|យើង)?(?:ខ្ញុំ|នឹង|អាច|កំពុង|ត្រូវ|\s)*(?:មក|ទៅ)(?:យក|ទទួល)[^។!?\n]{0,30}",
    ))
});
static PICKED_UP: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?:មក|ទៅ)(?:យក|ទទួល).{0,20}(?:ផ្ទាល់|ខ្លួនឯង|នៅ(?:ហាង|សាខា|ផ្សារ|ទីតាំង))",
        r"|\bpick (?:it|them|(?:your|the) \w+) up\b|\bpick[- ]?up (?:at|from|in|yourself)\b|\bfor pick-?up\b",
        r"|\bpick up (?:your|the) (?:prize|gift|reward|parcel|package|order)\b",
        r"|\b(?:collect|get|fetch) (?:(?:it|them|(?:your|the) \w+) )?(?:in person|yourself)\b|\bcollect (?:(?:it|them|(?:your|the) \w+) )?(?:at|from)\b",
        r"|\bcome to (?:the|our) (?:\w+ )?(?:shop|store|branch)\b",
    ))
});
static DELIVERY_PAYMENT: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"(?:បង់(?:តែ)?\s?)?ថ្លៃដឹក(?:ជញ្ជូន)?",
            r"|\b(?:pay (?:only |just )?)?(?:the |a |our |for )?(?:small |extra )?(?:{SUM} )?(?:for )?(?:delivery|shipping)(?: (?:fee|cost|charge)s?)?\b",
        ),
        SUM = SUM,
    ))
});
const PAYS_PRIZE_FEE: &str = r"(?:បង់|ផ្ទេរ|ផ្ញើ|វេរ)(?:លុយ|ប្រាក់)?(?:ថ្លៃ(?:សេវា|រដ្ឋបាល|ពិនិត្យ|ដំណើរការ|(?:រត់(?:ការ)?)?ឯកសារ)|ពន្ធ|ប្រាក់ធានា)";
const FREE_DELIVERY: &str = r"មិន(?:ចាំ)?បាច់បង់(?:តែ)?ថ្លៃដឹក";

struct Rule {
    signal: Signal,
    all: Vec<Regex>,
    /// Clears only what the same sentence says, unless the whole text is a warning.
    unless: Option<Regex>,
    /// Clears the rule wherever it stands, since it tells what the message is about.
    unless_about: Option<Regex>,
    /// Left out before the rule looks.
    ignores: Option<&'static Regex>,
}

impl Rule {
    fn new(signal: Signal, all: &[&str], unless: Option<&str>) -> Self {
        Self {
            signal,
            all: all.iter().map(|pattern| compile(pattern)).collect(),
            unless: unless.map(compile),
            unless_about: None,
            ignores: None,
        }
    }

    fn ignoring(self, words: &'static Regex) -> Self {
        Self {
            ignores: Some(words),
            ..self
        }
    }

    fn unless_about(self, pattern: &str) -> Self {
        Self {
            unless_about: Some(compile(pattern)),
            ..self
        }
    }

    fn asks(&self, text: &Normalized) -> bool {
        let about = |words: &Regex| text.matches(words);
        self.all.iter().all(|group| text.matches(group))
            && !self.unless_about.as_ref().is_some_and(about)
    }

    fn fires(&self, text: &Normalized) -> bool {
        let rest = self.ignores.map(|words| text.leaving_out(words));
        let text = rest.as_ref().unwrap_or(text);
        if !self.asks(text) {
            return false;
        }
        match &self.unless {
            Some(words) if text.matches(words) => {
                !text.matches(&TELLS_OF_SCAMS) && self.asks(&text.without(words))
            }
            _ => true,
        }
    }
}

fn compile(pattern: &str) -> Regex {
    Regex::new(&format!("(?s){pattern}")).expect("rule patterns are valid")
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let mut rules = vec![
        Rule::new(
            Signal::OtpRequest,
            &[&format!(
                concat!(
                    r"(?:សូម|ជួយ|ត្រូវ)(?:ស៊ែរ|ផ្ញើ|ប្រាប់|ផ្តល់|ចែករំលែក).{{0,20}}{km}|{km}.{{0,80}}ជួយប្រាប់",
                    r"|\b(?:send|give|tell|share|forward|provide|reply with|type)\b.{{0,30}}\b{en}",
                    r"|\bcode\b.{{0,80}}\bsend (?:it|them) (?:back|to me)",
                ),
                km = SECRET_CODE_KM,
                en = SECRET_CODE_EN,
            )],
            None,
        )
        .unless_about(&format!(
            "{NEVER_SHARE}|{WIFI_CODE}"
        )),
        // "Never share your code" doesn't excuse asking for one that opens an account.
        Rule::new(
            Signal::OtpRequest,
            &[
                NEVER_SHARE,
                &format!(
                    concat!(
                        r"{ASKS_FOR}(?:\w+ ){{0,2}}?(?:{ONE_TIME_CODE})\b|{SENDS_ON}(?:{ONE_TIME_CODE})[^.!?\n]{{0,15}} to (?:us|me)\b",
                        r"|{ASKS_FOR_KM}(?:លេខ)?(?:កូដ)?\s?otp[^.!?។\n]{{0,30}}មក",
                    ),
                    ASKS_FOR = ASKS_FOR,
                    SENDS_ON = SENDS_ON,
                    ONE_TIME_CODE = ONE_TIME_CODE,
                    ASKS_FOR_KM = ASKS_FOR_KM,
                ),
            ],
            None,
        )
        .unless_about(&format!("{WIFI_CODE}|{TELLS}")),
        Rule::new(
            Signal::UpfrontFee,
            &[
                concat!(
                    r"កម្ចី|ការងារ|រង្វាន់|កញ្ចប់|ឥវ៉ាន់|ភារកិច្ច|ប្រាក់ចំណូល|រកលុយ|ធ្វើការនៅផ្ទះ",
                    r"|\b(?:loan|job|hiring|prize|reward|parcel|package|task|won|winner|winnings|claim)\b",
                    // Job scams often promise earnings without saying "job".
                    r"|\bearn(?:ing)?\b.{0,20}(?:\$|usd|៛|\d)|\b(?:work|working) from home\b|\bpart[- ]time\b",
                ),
                concat!(
                    r"បង់.{0,30}មុន(?:សិន|ពេល(?:បើក|ទទួល))|ជាមុន|ថ្លៃសេវា|ថ្លៃរដ្ឋបាល|ថ្លៃពិនិត្យ|ថ្លៃដំណើរការ|ថ្លៃឯកសណ្ឋាន|ថ្លៃរត់(?:ការ)?ឯកសារ|ថ្លៃបណ្តុះបណ្តាល",
                    r"|បង់ពន្ធ|ប្រាក់កក់|ប្រាក់ធានា|ដាក់ប្រាក់|ចំណាយ(?:ប្រាក់)?.{0,20}ដើម្បី(?:ទទួល|បើក)",
                    r"|បង់.{0,30}ដើម្បី(?:ស្នើ)?(?:យក|បើក|ដក)(?:ប្រាក់)?រង្វាន់",
                    r"|\b(?:processing|admin|administration|registration|insurance|redelivery|activation|unlock|commission|service|paperwork|document) fee",
                    r"|\bpay\b.{0,40}\b(?:first (?:to|before)|to (?:claim|receive|release|unlock))\b|\bfirst pay|\bupfront\b",
                    r"|\btransfer the fee|\b(?:pay|send|make|transfer)\b.{0,20}\bdeposit\b|\bdeposit (?:of|fee)\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::UpfrontFee,
            &[
                &format!(r"{OFFER}|កញ្ចប់|ឥវ៉ាន់|\b(?:parcel|package)\b"),
                r"ថ្លៃដឹកជញ្ជូន|\bdelivery fee",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::UpfrontFee,
            &[PAYS_DELIVERY_FOR_PRIZE],
            Some(&format!("{FREE_DELIVERY}|{NEWS_OR_WARNING}")),
        ),
        Rule::new(
            Signal::MoveMoneyOut,
            &[
                &format!(
                    r"{ACCOUNT_PROBLEM}|គណនីបណ្តោះអាសន្ន|គណនីសុវត្ថិភាព|\bsafe account|\btemporary account|\bnew account\b.{{0,40}}\btransfer your"
                ),
                concat!(
                    r"ផ្ទេរ|\btransfer|\bmove (?:all )?(?:your )?(?:money|funds|balance)|\bmove (?:all )?your savings",
                    r"|វេរ.{0,40}គណនីសុវត្ថិភាព|គណនីសុវត្ថិភាព.{0,40}វេរ",
                ),
            ],
            None,
        ),
        Rule::new(
            Signal::AccountRental,
            &[concat!(
                r"(?:ជួល|ទិញ|លក់)គណនី|ផ្ទេរបន្តទៅគណនី",
                r"|\b(?:rent|buy|sell)(?:ing)? (?:your |their |a |an |my )?(?:bank |verified )?accounts?\b|\b(?:open|create)\b.{0,20}\bbank account\b.{0,60}\b(?:let us|for us|use it)",
            )],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::AccountRental,
            &[concat!(
                r"\b(?:rent|buy|sell|lease)(?:ing)? (?:me |us |out )?(?:your |their |a |an |my )?(?:(?:personal|aba|acleda|wing|bakong) )*(?:bank accounts?|khqrs?)\b",
                r"|\bkhqr\b[^\n]{0,30}\b(?:we|i)(?: will| can|[\x27’]ll)? (?:rent|buy|lease) (?:them|it|yours?|monthly|weekly|daily|by the)\b|(?:ជួល|ទិញ)\s?(?:យក)?\s?(?:កូដ|កុង)?\s?khqr|khqr\s?(?:ទំនេរ|(?:សម្រាប់)?\s?ជួល)|(?:ជួល|ទិញ|លក់)\s?កុង\s?(?:aba|acleda|wing|ធនាគារ|អេស៊ីលីដា|វីង)",
            )],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(TELLS)
        .ignoring(&NOT_A_KHQR_RENTAL),
        Rule::new(
            Signal::AccountRental,
            &[
                concat!(
                    r"\b(?:use|borrow|lend(?: me| us)?|through|into|in|on|with) your (?:(?:personal|own|aba|acleda|wing|bakong) )*(?:bank account|khqr)\b",
                    r"|(?:ខ្ចី|ប្រើ|យក|ចូល|តាម)\s?(?:គណនី|កុង|khqr)[^។!?\n]{0,15}របស់\s?(?:អ្នក|បង|អូន)",
                ),
                r"\bcommission\b|\bwe(?:['’]ll| will)? pay you\b|\bi(?:['’]ll| will)? pay you\b|\b(?:you )?keep \d+ ?%|កម្រៃ|ជើងសារ|ឱ្យថ្លៃ(?:ជួល|ខ្ចី)",
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(TELLS)
        .ignoring(&NO_COMMISSION),
        Rule::new(
            Signal::AuthorityThreat,
            &[
                r"ប៉ូលិស|នគរបាល|តុលាការ|ពន្ធដារ|លាងលុយ|\b(?:police|court|customs|tax|money laundering|warrant)\b",
                r"ត្រូវចាប់ខ្លួន|នឹងត្រូវផាក|បង់ប្រាក់ពិន័យ|ផ្ទេរ|ផ្ញើលុយ|ដោះលែង|ទូទាត់|កុំប្រាប់នរណា|\b(?:arrest|fine|transfer|pay|don't tell anyone)\b",
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(r"សាខា|\bbranch\b|\bi (?:have |already )*paid\b|ខ្ញុំ(?:បាន)?បង់(?:រួច|ហើយ)"),
        Rule::new(
            Signal::AccountThreat,
            &[
                r"គណនី|កាបូប|\b(?:account|wallet)",
                r"ផ្អាក|បិទ|លុប|ចាក់សោ|ដោះសោ|បង្កក|\b(?:suspend|locked|lock|closed|closure|delete|deactivat|blocked|terminat|frozen|freeze|hacked|irregular)|\blogged in (?:through|from|on) another",
                r"ផ្ទៀងផ្ទាត់|ចុច|តំណ|ឆ្លើយតប|\b(?:verify|click|kyc|link|reply)\b|https?://",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::AccountThreat,
            &[
                r"ផ្ទៀងផ្ទាត់|\bverif\w*",
                r"គណនី|កាបូប|\b(?:account|wallet)\b",
                r"ចុច|តំណ|\b(?:click|tap)\b|\b(?:this|the) link\b|\blink below\b|https?://",
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(r"កុំចុច|\b(?:do not|don['’]t|never) click"),
        Rule::new(
            Signal::AccountThreat,
            &[
                ACCOUNT_PROBLEM,
                r"(?:បញ្ជាក់|ផ្តល់|ផ្ញើ|ផ្ទៀងផ្ទាត់).{0,20}ព័ត៌មាន|\b(?:confirm|provide|send|update|verify)\b.{0,20}\b(?:details|information|info)\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::AccountThreat,
            &[
                r"ហ្វេសប៊ុក|ផេក|ទំព័រ|\b(?:facebook|page)\b",
                r"ខុស(?:ទៅ)?នឹងគោលការណ៍|រំលោភ(?:បំពាន)?គោលការណ៍|\bviolat\w* (?:our|the|community)",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::FamilyImpersonation,
            &[
                r"លេខថ្មី|បាត់ទូរស័ព្ទ|ទូរស័ព្ទខូច|\b(?:new number|lost my phone|phone (?:is )?broken)\b",
                r"ផ្ញើលុយ|ផ្ទេរ|ខ្ចីលុយ|\b(?:send|transfer|lend)\b.{0,20}(?:\$|money|cash)|\btransfer\b.{0,20}\baccount",
            ],
            None,
        ),
        Rule::new(
            Signal::FamilyImpersonation,
            &[
                r"(?:សាច់ញាតិ|កូន|ប្តី|ប្រពន្ធ|ឪពុក|ម្តាយ)(?:របស់)?អ្នក.{0,30}(?:គ្រោះថ្នាក់|ចាប់ខ្លួន|មន្ទីរពេទ្យ)|\byour (?:son|daughter|relative|husband|wife|father|mother)\b.{0,40}\b(?:accident|arrested|hospital)",
            ],
            Some(NEWS_OR_WARNING),
        ),
        // A hacked friend's account: their bank is blocked, so they need to borrow.
        Rule::new(
            Signal::FamilyImpersonation,
            &[
                concat!(
                    r"(?:ធនាគារ|គណនី|កុង|កាត|\baba\b|\bacleda\b|\bwing\b).{0,30}(?:ជាប់|block|ប្លុក|បិទ|ចាក់សោ|បង្កក|ខូច|គាំង|មានបញ្ហា|ចូលមិនបាន)",
                    r"|\b(?:bank|aba|acleda|wing|account|card|app)\b.{0,40}\b(?:locked|blocked|frozen|not working|down|problem)\b",
                ),
                concat!(
                    r"ខ្ចី(?:លុយ|ប្រាក់|\$|\d)|(?:លុយ|ប្រាក់).{0,25}ខ្ចី",
                    r"|\b(?:lend|loan) me (?:some )?(?:\$|\d|money|cash)|\bborrow (?:some )?(?:\$|\d|money|cash)",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        // Or the friend can't talk, since a call would tell on whoever has the account.
        Rule::new(
            Signal::FamilyImpersonation,
            &[&LEND_ME, DONT_CALL_ME],
            Some(NEWS_OR_WARNING),
        )
        .ignoring(&MONEY_OFF),
        Rule::new(
            Signal::IdPhotoRequest,
            &[
                r"កម្ចី|ខ្ចី(?:លុយ|ប្រាក់)|\bloans?\b",
                concat!(
                    r"(?:រូប|ថត).{0,15}កាន់.{0,10}អត្តសញ្ញាណប័ណ្ណ|ផ្ញើ.{0,40}(?:អត្តសញ្ញាណប័ណ្ណ|សៀវភៅគ្រួសារ)",
                    r"|\bholding (?:your|the|an?) id\b|\bsend\b.{0,40}\b(?:id card|your id|family book)\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::VoteLure,
            &[
                r"បោះឆ្នោត|\bvot(?:e|ing)\b",
                concat!(
                    r"(?:ឱ្យ|ជូន).{0,10}(?:ក្មួយ|កូន|ចៅ|ប្អូន|មិត្ត|ខ្ញុំ)|ប្រឡង(?:គូរ)?គំនូរ",
                    r"|\bfor (?:my|our|a|this)\b.{0,20}\b(?:niece|nephew|son|daughter|child|kid|grand\w+|friend|sister|brother|student)\b",
                    r"|\b(?:drawing|art|painting|kids?|children'?s?)\b.{0,15}\b(?:contest|competition)\b",
                ),
                r"https?://|t\.me/|តំណ|លីង|\blink\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        // A real vote never needs the code that opens Telegram.
        Rule::new(
            Signal::OtpRequest,
            &[
                r"បោះឆ្នោត|\bvot(?:e|ing)\b",
                concat!(
                    r"\b(?:enter|type|put|submit|fill in|use)\b[^.!?\n]{0,50}\b(?:telegram|whatsapp) (?:\w+ )?code\b",
                    r"|\b(?:enter|type|put|submit|fill in|use)\b[^.!?\n]{0,50}\bcode\b[^.!?\n]{0,20}\b(?:from|on|in|by) (?:telegram|whatsapp)\b",
                    r"|(?:បញ្ចូល|ដាក់|វាយ|បំពេញ)[^។!?\n]{0,40}កូដ[^។!?\n]{0,15}(?:telegram|តេឡេក្រាម|whatsapp)",
                ),
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(&format!(
            r"{NEVER_SHARE}|(?:កុំ|\b(?:do not|don['’]t|never) )(?:បញ្ចូល|ដាក់|វាយ|enter|type|put)"
        )),
        Rule::new(
            Signal::PasteCommand,
            &[
                r"\bwin(?:dows)?(?: key)? ?\+ ?r(?:$|[^a-z])",
                r"ctrl ?\+ ?v(?:$|[^a-z])|\bpaste\b|បិទភ្ជាប់",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::PasteCommand,
            &[
                r"\b(?:terminal|powershell|command prompt|cmd)\b",
                r"ctrl ?\+ ?v(?:$|[^a-z])|\bpaste\b|បិទភ្ជាប់",
                r"\b(?:robot|human|captcha)\b|រ៉ូបូត|មនុស្សយន្ត|មនុស្សពិត",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::PasteCommand,
            &[
                r"\b(?:powershell|pwsh)\b.{0,80}(?:\biex\b|\birm\b|-enc|-w(?:indowstyle)? h|downloadstring)|\bmshta\b.{0,10}https?://",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::RemoteAccess,
            &[
                REMOTE_APPS,
                r"ដំឡើង|ទាញយក|បើក|\b(?:install|download|open|get)\b",
                r"ធនាគារ|គណនី|លុយ|ប្រាក់|\b(?:bank|aba|acleda|wing|refund|account|payment)\b",
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(REMOTE_WARNING),
        Rule::new(
            Signal::RemoteAccess,
            &[
                r"(?:ស៊ែរ|ចែករំលែក|បង្ហាញ)អេក្រង់|\bshare (?:your |the )?screen\b|\bscreen[- ]?shar",
                r"(?:កម្មវិធី|app) ?(?:ធនាគារ|aba|acleda|wing|bakong)|សងប្រាក់|\b(?:bank|banking|aba|acleda|wing|bakong)(?: mobile)? app\b|\b(?:refund|balance)\b",
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(REMOTE_WARNING),
        Rule::new(
            Signal::LoanBait,
            &[concat!(
                r"(?:មិនត្រូវការ|គ្មាន|អត់)(?:អ្នក|ទ្រព្យ)ធានា|មិនចាំបាច់មាន(?:ប្លង់|អ្នកធានា)|អនុម័តលឿន|អនុម័តភ្លាម|មិនពិនិត្យប្រវត្តិ|ខ្ចីលុយងាយ|ការប្រាក់ទាប",
                r"|កម្ចីរហ័ស|(?:អត្តសញ្ញាណប័ណ្ណ|\bid\b).{0,40}(?:selfie|សែលហ្វី)",
                r"|\bno (?:guarantor|collateral|credit check)|\b(?:instant|quick|easy) loan|\b(?:fast|instant) approval|\bapprov\w* in \d+ minutes|\bapproved today",
            )],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::LoanBait,
            &[QUICK_LOAN],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::UpfrontFee,
            &[
                r"កម្ចី|ខ្ចី(?:លុយ|ប្រាក់)(?:បាន\s?[$\d]|.{0,20}បាន(?:ថ្ងៃ|ភ្លាម|លឿន))",
                r"បង់(?:តែ)?ថ្លៃ(?:រៀបចំ|រត់(?:ការ)?)?ឯកសារ.{0,20}(?:មុន|សិន)",
            ],
            Some(&format!(
                r"(?:មិន(?:ចាំ)?(?:បាច់|ត្រូវ)|កុំ|អត់(?:បាច់)?)បង់|{NEWS_OR_WARNING}"
            )),
        ),
        Rule::new(
            Signal::UpfrontFee,
            &[
                QUICK_LOAN,
                r"បង់(?:តែ)?(?:(?:ថ្លៃ)?សេវា|ថ្លៃ(?:រដ្ឋបាល|ដំណើរការ|ឯកសារ)|(?:លុយ|ប្រាក់)(?:កក់|ធានា))",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::JobBait,
            &[concat!(
                r"ចុចឡាយ|ចុចតែ|ការងារងាយស្រួល|វាយអក្សរ.{0,60}(?:ប្រាក់ខែ|រកបាន|\$|ដុល្លារ)|ភារកិច្ច.{0,20}(?:រកលុយ|កម្រៃ)",
                r"|រកបាន.{0,20}ក្នុងមួយថ្ងៃ|(?:រកលុយ|រកប្រាក់|ទទួលបាន(?:ទឹក)?(?:ប្រាក់|លុយ)).{0,15}(?:គ្រាន់តែ|ត្រឹមតែ)(?:មើលវីដេអូ|ចុច|វាយអក្សរ)",
                r"|\b(?:like and follow|follow and like|typing job|per task)\b",
                r"|\bearn \$?\d+ (?:per|a) (?:task|day|hour)|\b(?:earn|get paid|make money)\b.{0,30}\bwatch(?:ing)? videos|មើលវីដេអូ.{0,20}(?:រកលុយ|ទទួលបានលុយ)",
            )],
            Some(NEWS_OR_WARNING),
        ),
        // Ordinary shops hire students with no experience too.
        Rule::new(
            Signal::JobBait,
            &[
                r"មិនត្រូវការបទពិសោធន៍|\bno experience needed\b",
                &format!("{EASY_MONEY}|{AT_HOME}"),
            ],
            Some(NEWS_OR_WARNING),
        ),
        // People work from home, and offices need typists, but an ad for both at once is a lure.
        Rule::new(
            Signal::JobBait,
            &[
                &format!("{WORK_AT_HOME}|{DATA_ENTRY}"),
                &format!(
                    r"{EASY_MONEY}|{JOB_FEE}|{ASK_TO_PAY}|ចំណូល|រកលុយ|រកប្រាក់|រកបាន|{NO_SKILL}|\bearn\b"
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::JobBait,
            &[WORK_AT_HOME, DATA_ENTRY],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::JobBait,
            &[
                &format!("{WORK_AT_HOME}|{DATA_ENTRY}"),
                &format!("{WAGE_SOON}|{CHAT_ONLY}"),
                &format!("{ON_CHAT}|{USERNAME}"),
                &MONEY,
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::PrizeBait,
            &[concat!(
                r"អ្នកត្រូវបានជ្រើសរើស.{0,30}(?:រង្វាន់|ថវិកា)|ថវិកាជំនួយ",
                r"|ស្ទង់មតិ.{0,60}(?:ឈ្នះ|រង្វាន់)|(?:ឈ្នះ|ទទួលបាន)រង្វាន់.{0,40}គ្រាន់តែ(?:ឆ្លើយ|ចែករំលែក|ស៊ែរ|ចុច)",
                r"|\bclaim your (?:prize|reward|winnings)",
                r"|\b(?:won|win|get|got) (?:a |an |the )?(?:cash )?(?:reward|prize)s? (?:just )?for (?:answering|completing|taking|sharing)",
                // Fake aid and foundation handouts.
                r"|អំណោយ(?:ដល់)?ប្រជាពលរដ្ឋ.{0,40}(?:(?:\$|ដុល្លារ|អឺរ៉ូ|usd)\s?\d|\d[\d,.]*\s?(?:\$|ដុល្លារ|អឺរ៉ូ|usd))",
                r"|មូលនិធិ.{0,20}(?:សុខុមាលភាព|ជំនួយ)|\baid to (?:the )?people\b|\bwelfare fund\b",
                r"|\beach (?:person|family|citizen) (?:will )?(?:receives?|gets?) (?:\$|usd|€)\s?\d",
            )],
            Some(NEWS_OR_WARNING),
        ),
        // Real winners are told so too, so a bare win only counts when it asks for something.
        Rule::new(
            Signal::PrizeBait,
            &[
                concat!(
                    r"អ្នកបានឈ្នះ|អ្នកជាអ្នកឈ្នះ|អ្នក(?:បាន)?ទទួលបាន(?:ប្រាក់)?រង្វាន់",
                    r"|\byou(?:'ve| have)? won\b|\byou (?:are|have been selected as) (?:the |a )?(?:lucky )?winner",
                    r"|\breceive your (?:cash )?(?:prize|reward)",
                ),
                concat!(
                    r"ចុច|តំណ|ឆាត|តេឡេក្រាម|បំពេញ|ផ្ញើ|បង់|ផ្ទេរ|ចូលគណនី|ចូលទៅកាន់|https?://|t\.me/|bit\.ly",
                    r"|\b(?:click|tap|link|telegram|inbox|log ?in|sign in|fill|send|pay|transfer|whatsapp|credentials)\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::PrizeBait,
            &[
                concat!(
                    r"(?:អ្នក|បង)(?:ស្រី|ប្រុស|ឯង|ប្អូន)?(?:បាន)?(?:ត្រូវ(?:បាន)?|ឈ្នះ|ទទួលបាន)(?:កាដូ|រង្វាន់|អំណោយ)",
                    // This word also means "I", so it has to tell the reader to tap.
                    r"|អូន(?:បាន)?(?:ត្រូវ(?:បាន)?|ឈ្នះ|ទទួលបាន)(?:កាដូ|រង្វាន់|អំណោយ).{0,40}ចុច(?:លើ)?(?:link|តំណ|លីង)",
                    r"|(?:អ្នក|បង)(?:ឯង|ប្អូន)?(?:បាន)?ឈ្នះ.{0,30}ចុច.{0,20}ដើម្បី(?:ទទួល|យក)|អ្នក(?:ជាអ្នក)?មានសំណាង",
                    r"|ចែក(?:លុយ|ប្រាក់).{0,20}(?:គ្រប់គ្នា|ឥតគិតថ្លៃ)",
                    r"|\byou(?:'ve| have)? (?:got|received|been given) (?:an? |your )?(?:new year|christmas|holiday|lucky|free|cash) gift\b",
                ),
                r"(?:ចុច|ចូល|បើក)(?:លើ|តាម)?\s?(?:link|តំណ|លីង)|https?://|t\.me/|bit\.ly|\b(?:click|tap|open)\b.{0,15}\blink\b",
            ],
            // Real winners are often listed behind a link.
            Some(&format!(
                r"(?:មើល|ឆែក).{{0,15}}(?:ឈ្មោះ|បញ្ជី|លទ្ធផល)|{NEWS_OR_WARNING}"
            )),
        )
        .ignoring(&DONT_TAP),
        Rule::new(
            Signal::PrizeBait,
            &[r"(?:អ្នក|បង)(?:បាន)?ឈ្នះ", PAYS_DELIVERY_FOR_PRIZE],
            Some(&format!("{FREE_DELIVERY}|{NEWS_OR_WARNING}")),
        ),
        Rule::new(
            Signal::PrizeBait,
            &[
                r"(?:អ្នក|បង)(?:ស្រី|ប្រុស|ឯង|ប្អូន)?(?:បាន)?(?:ត្រូវ(?:បាន)?|ឈ្នះ|ទទួលបាន|បាន)(?:កាដូ|រង្វាន់|អំណោយ)",
                PAYS_PRIZE_FEE,
            ],
            Some(&format!(
                r"(?:មិន(?:ចាំ)?(?:បាច់|ត្រូវ)|កុំ|អត់(?:បាច់)?){PAYS_PRIZE_FEE}|(?:ប្អូន|កូន|មិត្ត)(?:របស់)?បង|{NEWS_OR_WARNING}"
            )),
        ),
        Rule::new(
            Signal::PrizeBait,
            &[
                r"រង្វាន់|\b(?:prize|reward|lucky draw)\b",
                r"តើ(?:បង|អ្នក)(?:ស្រី|ប្រុស)?ជាម្ចាស់គណនី|\bare you the (?:account )?owner\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::InvestmentBait,
            &[concat!(
                r"ធានា(?:ប្រាក់)?ចំណេញ|មិនខាត|ចំណេញ.{0,15}%.{0,20}(?:ក្នុងមួយ|ប្រចាំ)(?:ថ្ងៃ|សប្តាហ៍)",
                r"|\bguaranteed (?:returns?|profits?)|\bprofit guaranteed|\d+% (?:daily|per day|a day|weekly)|\bdouble your money|\bno risk\b",
                r"|\bhigh (?:returns?|profits?)\b.{0,30}\b(?:short time|quickly|fast|days?|weeks?)\b|ចំណេញខ្ពស់.{0,20}រយៈពេលខ្លី",
                r"|ចូលហ៊ុន.{0,40}(?:សំងាត់|សម្ងាត់)|(?:សំងាត់|សម្ងាត់).{0,40}ចូលហ៊ុន|ប្រមូលលុយជា(?:សំងាត់|សម្ងាត់)|\binsider (?:tips?|info)|\bbefore (?:it'?s|it is) (?:public|announced)",
            )],
            Some(NEWS_OR_WARNING),
        ),
        // Investment offers in the name of the National Bank or an official.
        Rule::new(
            Signal::InvestmentBait,
            &[
                r"ធនាគារជាតិ|ឯកឧត្តម|លោកជំទាវ|\b(?:nbc|national bank|governor|minister|excellency)\b",
                r"វិនិយោគ|\binvest",
                concat!(
                    r"ចំណេញ.{0,20}(?:\d+\s?%|\$\s?\d|\d[\d,.]*\s?(?:\$|ដុល្លារ))|\d+\s?%.{0,20}(?:ក្នុងមួយ|ប្រចាំ|រៀងរាល់)(?:ថ្ងៃ|សប្តាហ៍|ខែ)",
                    r"|\b(?:profits?|returns?|earn)\b.{0,30}(?:\d+\s?%|\$\s?\d)",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::RecoveryScam,
            &[
                concat!(
                    r"ជួយ(?:យក|ទាមទារ|ដក)(?:លុយ|ប្រាក់).{0,40}មកវិញ|សេវា(?:ទាមទារ|យក)(?:លុយ|ប្រាក់).{0,20}មកវិញ",
                    r"|ទាមទារ(?:លុយ|ប្រាក់)(?:ដែល)?(?:ត្រូវ(?:គេ|បាន)?(?:បោក|ឆបោក)|បាត់).{0,20}មកវិញ",
                    r"|\bwe (?:can )?(?:help (?:you )?)?(?:recover|get back|retrieve) (?:all )?(?:your )?(?:lost |stolen |scammed )?(?:money|funds|crypto)|\bfunds? recovery\b",
                    r"|\b(?:help|helps|helping) (?:you )?(?:recover|get back|retrieve) (?:your )?(?:lost |stolen |scammed )?(?:money|funds|crypto)",
                    r"|\brecover (?:your )?(?:lost|stolen|scammed) (?:money|funds|crypto)",
                ),
                r"ថ្លៃ|កម្រៃ|ភាគរយ|ពន្ធ|\d+\s?%|\b(?:fees?|commission|deposit|tax|upfront|advance)\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::ShopBait,
            &[
                concat!(
                    r"បញ្ចុះតម្លៃ.{0,15}[5-9]\d\s?%|តម្លៃបោះដុំ|លក់(?:ចោល|ខាត|ជម្រុះ)|ជម្រុះស្តុក",
                    r"|\b[5-9]\d\s?% (?:off|discount)\b|\b(?:clearance|wholesale price|closing down)\b",
                    r"|\bfirst \d+ (?:customers|buyers)\b",
                ),
                concat!(
                    r"(?:ផ្ទេរ|បង់)(?:លុយ|ប្រាក់)?មុន|ស្កេន\s?(?:qr|ខ្យូអរ)|t\.me/",
                    r"|\bscan (?:the |our |this )?qr\b|\b(?:pay|transfer|deposit) (?:first|in advance|before delivery)\b",
                    r"|\b(?:contact|message|inbox|chat with) us (?:on|via) telegram\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::GroupMovedBait,
            &[
                MOVED_GROUP,
                &format!(
                    concat!(
                        r"\b(?:join|click|tap|open|enter|go to|continue|new (?:group|channel))\b[^.!?\n]{{0,50}}(?:{LINK})",
                        r"|(?:ចូល|ចុច|បើក)[^។!?\n]{{0,50}}(?:{LINK})",
                        r"|\b(?:log|sign)(?:ging|ing)? ?in\b|\bverify your\b|\benter your (?:phone )?number\b|\blog-?in code\b",
                        r"|\blog ?in|ផ្ទៀងផ្ទាត់|(?:បញ្ចូល|វាយ)\s?លេខ\s?(?:ទូរស័ព្ទ|កូដ)",
                    ),
                    LINK = LINK,
                ),
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(&format!(
            r"{TELLS}|\b(?:slack|teams|discord|zoom|google (?:meet|classroom))\b"
        ))
        .ignoring(&NOT_A_MOVED_GROUP),
        Rule::new(
            Signal::FakeTelegramUpdate,
            &[
                concat!(
                    r"(?:^|[.!?\n,:]\s*|\b(?:please|must|need to|have to|now|and|to) )(?:update|upgrade|re-?install) (?:your |the )?(?:old )?telegram\b",
                    r"|\btelegram\b[^.!?\n]{0,40}\b(?:out ?-?of ?-?date|outdated|expired|old version|(?:must|needs? to|has to) be updated|needs? (?:an )?updat\w+|stop working)\b",
                    r"|\btelegram (?:account |app |version )?(?:expires?|will expire|has expired)\b|\bnew (?:telegram version|version of telegram)\b",
                    r"|(?:telegram|តេឡេក្រាម)\s?(?:version|ជំនាន់)?\s?ថ្មី[^។!?\n]{0,30}(?:ទាញយក|ដំឡើង|install|download)",
                    r"|(?:update|អាប់ដេត|ដំឡើងកំណែ)\s?(?:telegram|តេឡេក្រាម)|(?:telegram|តេឡេក្រាម)[^។!?\n]{0,40}(?:ហួសសម័យ|ហួសកំណត់|ជំនាន់ចាស់|version ចាស់|ឈប់ដំណើរការ|ត្រូវ\s?(?:update|អាប់ដេត))",
                ),
                &format!(
                    r"{LINK}|\.apk\b|\bapk\b|\b(?:click|tap) here\b|\b(?:the |this )?(?:attached )?file (?:below|attached|here)\b|\bthis (?:file|link)\b|ចុច\s?(?:លើ)?\s?(?:ទីនេះ|link|តំណ)|file\s?(?:ខាងក្រោម|នេះ)"
                ),
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(TELLS)
        .ignoring(&TELEGRAM_STORES),
        Rule::new(
            Signal::CardOnPhone,
            &[
                concat!(
                    r"\b(?:hold|tap|place|put|press|touch|keep|scan)\b[^.!?\n]{0,25}\bcard\b[^.!?\n]{0,40}\b(?:phone|nfc|device|mobile)\b",
                    r"|(?:ដាក់|ប៉ះ|ផ្អឹប|ផ្តិត|tap)\s?(?:លើ)?\s?(?:កាត|card|atm)[^។!?\n]{0,40}(?:ទូរស័ព្ទ|nfc)",
                    r"|កាត[^។!?\n]{0,20}(?:ដាក់|ប៉ះ|ផ្អឹប|ស្កេន)[^។!?\n]{0,25}(?:ទូរស័ព្ទ|nfc)",
                ),
                concat!(
                    r"\b(?:verif\w+|cancel\w*|refund\w*|unblock\w*|unlock\w*|reactivat\w+|pin|protect\w*)\b|\bconfirm your\b",
                    r"|ផ្ទៀងផ្ទាត់|បញ្ជាក់|បោះបង់|លុបចោល|សង(?:លុយ|ប្រាក់)|ដោះ(?:សោ|ប្លុក)|លេខសម្ងាត់|ការពារ",
                ),
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(&format!(
            concat!(
                r"{TELLS}|\bto pay\b|\bcheckout\b|\b(?:at|in) (?:the|our|any) (?:shop|store|counter|cashier)\b|\b(?:apple|google|samsung) (?:pay|wallet)\b",
                r"|ដើម្បី(?:បង់|ទូទាត់)|នៅ(?:ហាង|បេឡា|បញ្ជរ)",
            ),
            TELLS = TELLS,
        ))
        .ignoring(&OTHER_CARDS),
        // Mules are recruited by asking them to return money "sent by mistake".
        Rule::new(
            Signal::BankNewsBait,
            &[LIFTS_LIMIT, TRANSFERS, &TURN_TO],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(&format!(r"{TELLS}|សាខា|បញ្ជរ|\b(?:branch|counter)\b"))
        .ignoring(&NOT_THE_OFFER),
        Rule::new(
            Signal::BankNewsBait,
            &[
                HACKED,
                &format!(r"(?-u:\b)(?:banks?(?-u:\b)|{BANK})|{BANK_KM}|ធនាគារ"),
                concat!(
                    r"\b(?:compensation|refunds?|reimbursements?)\b|\b(?:compensate|refund|reimburse|repay) you\b|\bmoney back\b",
                    r"|សំណង|សង(?:លុយ|ប្រាក់)|(?:ទទួល|យក)(?:បាន)?\s?(?:លុយ|ប្រាក់)(?:មក)?វិញ",
                ),
                &format!(
                    concat!(
                        r"\bclaim (?:your|it|the)\b|\b(?:click|tap|fill in|fill out|register|apply)\b",
                        r"|ចុច|បំពេញ|ចុះឈ្មោះ|{TURN_TO}",
                    ),
                    TURN_TO = *TURN_TO,
                ),
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(TELLS)
        .ignoring(&NOT_THE_OFFER),
        Rule::new(
            Signal::MoveMoneyOut,
            &[
                HACKED,
                concat!(
                    r"\b(?:transfer|move|send)\b[^.!?\n]{0,15}\byour (?:money|funds|savings|balance)\b[^.!?\n]{0,20}\bto (?:this|our|the|a)\b[^.!?\n]{0,20}\baccount\b",
                    r"|(?:ផ្ទេរ|វេរ)\s?(?:លុយ|ប្រាក់)\s?(?:ទាំងអស់|របស់\s?(?:អ្នក|បង|លោក))[^។!?\n]{0,15}(?:ទៅ|ចូល|មក)\s?(?:កាន់)?\s?គណនី\s?(?:នេះ|ថ្មី|ខាងក្រោម|របស់យើង)",
                ),
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(TELLS)
        .ignoring(&I_MOVED_IT),
        Rule::new(
            Signal::ReturnTransfer,
            &[
                &MONEY_SENT_BY_MISTAKE,
                &MONEY,
                // Only the writer asking the reader: not a promise, a third person or a question.
                &format!(
                    concat!(
                        r"(?:សូម|មេត្តា)(?:មេត្តា)?(?:ជួយ)?\s?(?:បង|អ្នក|លោក|អូន)?\s?(?:ជួយ)?\s?{back}",
                        r"|(?:{start}|\s)(?:(?:បង|អ្នក|អូន)\s?)?(?:ជួយ\s?)?{back}",
                        r"|{back}\s?(?:ផង|បន្តិច)",
                        r"|\b(?:please|pls|plz|kindly|can you|could you)(?: help| kindly| please)? ",
                        r"(?:(?:send|transfer|pay|wire)(?: (?:me|us|it|that|this|all|of|to|the|my|full|whole|same|rest|half|at|least|amount|money|cash|{sum}|\d[\d,]*))*,? back\b|{give_back})",
                        r"|(?:{start}|\band\s+)(?:(?:send|transfer)(?: (?:it|that|the money|me))? back\b|{give_back})",
                    ),
                    back = r"(?:ផ្ទេរ|ផ្ញើ|វេរ|បាញ់|ប្រគល់|បង្វិល)(?:លុយ|ប្រាក់)?(?:ត្រឡប់|មក).{0,30}វិញ",
                    sum = SUM,
                    start = start!(),
                    give_back = r"(?:return|refund) (?:it\b|that\b|me\b|(?:the|my) money\b|(?:the |my )?\$)",
                ),
            ],
            // Warnings that quote the request.
            Some(&format!(
                concat!(
                    r"{news}|ព្រមាន៖|ជនបោកប្រាស់(?:ផ្ទេរ|ផ្ញើ|វេរ|ប្រើ|អាច|តែង)",
                    r"|\bscammers? (?:may|might|will|can|often|usually|are|send|say|ask)\b",
                    r"|\bif (?:someone|somebody|anyone) (?:says|claims|asks|tells)\b|\bdollar bills?\b",
                ),
                news = NEWS_OR_WARNING,
            )),
        ),
        Rule::new(
            Signal::HiringFee,
            &[
                HIRED,
                WORK,
                JOB_FEE,
                &format!(r"{ASK_TO_PAY}|\bbefore you (?:start|begin)\b|ជាមុន|មុន(?:ពេល)?ចូលធ្វើការ"),
            ],
            Some(&format!("{NO_FEE}|{SCHOOL}|{NEWS_OR_WARNING}")),
        ),
        // Together they are High risk: real work never needs the worker's own money first.
        Rule::new(
            Signal::JobBait,
            &[PAID_TASK, TASK_INCOME, &OWN_MONEY_TO_START],
            Some(&format!("{NEWS_OR_WARNING}|{SCAMMERS_OFFER}")),
        ),
        Rule::new(
            Signal::HiringFee,
            &[PAID_TASK, TASK_INCOME, &OWN_MONEY_TO_START],
            Some(&format!("{NEWS_OR_WARNING}|{SCAMMERS_OFFER}")),
        ),
        Rule::new(
            Signal::JobBait,
            &[LIKES_FOR_MONEY, &DAILY_INCOME],
            Some(&format!("{NEWS_OR_WARNING}|{SCAMMERS_OFFER}")),
        ),
        Rule::new(
            Signal::HiringFee,
            &[LIKES_FOR_MONEY, &DAILY_INCOME, &DEPOSIT_FIRST],
            Some(&format!("{NEWS_OR_WARNING}|{SCAMMERS_OFFER}")),
        ),
        Rule::new(
            Signal::HiringFee,
            &[
                r"រក(?:បុគ្គលិក|អ្នកធ្វើការ|មនុស្សធ្វើការ)|ជ្រើសរើសបុគ្គលិក|ត្រូវការបុគ្គលិក",
                &format!(r"(?:កក់|បង់|ដាក់)(?:លុយ|ប្រាក់)?(?:កក់)?\s?{SUM}\s?មុន(?:ពេល)?ចូលធ្វើការ"),
            ],
            Some(&format!("{NO_FEE}|{NEWS_OR_WARNING}|{SCAMMERS_OFFER}")),
        ),
        // A fake seller says the payment went astray and the shop's account is blocked.
        Rule::new(
            Signal::WrongTransfer,
            &[
                concat!(
                    r"(?:ផ្ញើ|ផ្ទេរ)(?:លុយ|ប្រាក់)?.{0,20}ខុស|គណនី(?:ហាង|អាជីវកម្ម|របស់ហាង).{0,30}(?:block|ប្លុក|បិទ|ផ្អាក|បង្កក|ជាប់)|ខូចប្រព័ន្ធ",
                    r"|\b(?:transferred|sent|paid) (?:it |the money |money )?(?:to|into) (?:the |a )?wrong\b",
                    r"|\b(?:store|shop|business|merchant)(?:'s)? account (?:is |was |has been |got )?(?:blocked|frozen|locked|suspended)",
                ),
                concat!(
                    r"(?:បង់|ផ្ទេរ|ផ្ញើ).{0,20}(?:ម្តងទៀត|បន្ថែម|ថ្មី)|ដោះ(?:សោ|ប្លុក|block)",
                    r"|\b(?:pay|transfer|send)\b.{0,30}\b(?:again|another|more|extra)\b|\bun(?:block|freeze|lock)\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::Extortion,
            &[
                r"រូប(?:ថត)?(?:អាសអាភាស|ស្រាត|សិច)|វីដេអូ(?:សិច|ស្រាត|អាសអាភាស)|\b(?:nude|naked|intimate|private|sexy|explicit) (?:photos?|pictures?|pics|videos?|images?)\b|\bsex(?:ual)? videos?\b",
                r"ផុស|ចែក|បង្ហោះ|ផ្ញើ(?:ទៅ|ឱ្យ)|\b(?:post|share|send|leak|upload|publish)\w*\b.{0,40}\b(?:friends|family|contacts|everyone|online|facebook|parents|wife|husband)\b",
                r"ផ្ទេរ|បង់|ផ្ញើលុយ|\b(?:pay|transfer)\b|\bsend (?:me )?(?:\$|usd|money)",
            ],
            Some(&format!(
                r"{NEWS_OR_WARNING}|ជនបោកប្រាស់|អ្នកបោកប្រាស់|\bscammers?\b|\b(?:never|don't|do not) send\b"
            )),
        ),
        Rule::new(
            Signal::FakeDocument,
            &[
                concat!(
                    r"(?:ធ្វើ|រត់ការ|ទិញ)(?:ប័ណ្ណ|បណ្ណ)បើកបរ|(?:ធ្វើ|រត់ការ)(?:លិខិតឆ្លងដែន|អត្តសញ្ញាណប័ណ្ណ|សំបុត្រកំណើត|សញ្ញាបត្រ)",
                    r"|\b(?:driving|driver'?s?) licen[cs]es?\b|\bpassports?\b|\bbirth certificates?\b|\bdiplomas?\b",
                ),
                concat!(
                    r"មិនចាំបាច់(?:ប្រឡង|រៀន|មកផ្ទាល់)|(?:គ្មាន|អត់|ដោយមិន)ប្រឡង",
                    r"|\bwithout (?:a |the |any )?(?:test|exam|driving test)s?\b|\bno (?:test|exam)s? (?:needed|required)\b|\bno (?:test|exam)\b",
                    r"|\b(?:guaranteed|100%) (?:legal|registered)\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::FakeDocument,
            &[
                r"(?:ធ្វើ|រត់ការ)(?:ប័ណ្ណ|បណ្ណ)បើកបរ|(?:ធ្វើ|រត់ការ)(?:លិខិតឆ្លងដែន|អត្តសញ្ញាណប័ណ្ណ|សំបុត្រកំណើត|សញ្ញាបត្រ)",
                r"ស្របច្បាប់",
                r"ទទួល|រហ័ស|ឆាប់បាន|តេឡេក្រាម|\b(?:inbox|telegram)\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::TelegramTakeover,
            &[
                r"តេឡេក្រាម|\btelegram\b",
                r"ផ្ទៀងផ្ទាត់|លុប|\b(?:verif\w*|delete\w*|24 ?hours?|premium|security)\b|24ម៉ោង",
                r"ចុច|តំណ|\b(?:click|link)\b|https?://",
            ],
            Some(&format!(
                r"\b(?:do not|don't|never) (?:give|share)|កុំ(?:ប្រាប់|ផ្ញើ|ចែករំលែក)|{NEWS_OR_WARNING}"
            )),
        ),
        Rule::new(
            Signal::TelegramTakeover,
            &[
                r"តេឡេក្រាម|telegram",
                concat!(
                    r"(?:ស្កេន.{0,10}(?:qr|ខ្យូអរ)|\bscan\b.{0,20}\bqr\b).{0,60}(?:ផ្ទៀងផ្ទាត់|បញ្ជាក់|\bverif|\bunlock)",
                    r"|(?:ផ្ទៀងផ្ទាត់|បញ្ជាក់|\bverif|\bunlock).{0,60}(?:ស្កេន.{0,10}(?:qr|ខ្យូអរ)|\bscan\b.{0,20}\bqr\b)",
                    r"|\byes,? (?:it.?s|this is) me\b|(?:ចុច|យល់ព្រម).{0,15}\byes\b",
                    r"|\b(?:approve|confirm|accept) the (?:log-?in|sign-?in)",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(Signal::TelegramTakeover, &[r"\btg://login"], None),
        Rule::new(
            Signal::TelegramTakeover,
            &[r"\bfree premium\b|\bpremium gift\b|\bgift\b.{0,20}\bpremium\b"],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::DonationRequest,
            &[
                r"បរិច្(?:ចា|ឆា)គ|ឧបត្ថម្ភ|ប្រមូល(?:មូលនិធិ|ទុន|ថវិកា)|តាម(?:សទ្ធា|សិទ្ធា)|(?:សុំ|សូម)ជួយ.{0,20}\d+\s*(?:\$|៛|ដុល្លារ|រៀល)|\bdonat(?:e|ed|ion|ions)\b",
                r"គណនី|ផ្ទេរ|បាញ់លុយ|បញ្ចូលទឹកប្រាក់|ឈឺធ្ងន់|សង្គ្រោះបន្ទាន់|សង្រ្គោះបន្ទាន់|គ្មានលុយ|អត់លុយ|\bqr\b|\b(?:transfer|account|aba|wing|acleda|bakong|true ?money)\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::Extortion,
            &[
                r"អ្នកធានា|បំណុល|ជំពាក់|បើមិនបង់|បើ.{0,40}មិន.{0,40}(?:ផ្ញើ|ផ្ទេរ|បង់)(?:លុយ|ប្រាក់)|(?:ផ្ញើ|ផ្ទេរ|បង់)(?:លុយ|ប្រាក់).{0,60}លុប|\b(?:guarantor|co-debtor|debts?|owes?)\b|\bpay\b.{0,60}\bor (?:we|i) will\b",
                r"ផុស|បង្ហោះ|\b(?:post|publish|share|expose|leak)\w*\b.{0,40}\b(?:photos?|pictures?|videos?|facebook|online|everyone|contacts)\b|\bon facebook\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::PaymentRedirect,
            &[
                r"អគ្គិសនី|ក្រសួង|រដ្ឋាករទឹក|\b(?:edc|electricity|ministry|ppwsa)\b",
                r"បង់|\bpay\b",
                r"ភ្នាក់ងារ|គណនីខាងក្រោម|\b(?:agents?|account below|qr(?: code)? below|personal account)\b",
                r"ផ្តាច់|ជំនួសវិញ|\b(?:cut|disconnect\w*|avoid|penalt\w*|instead)\b|\bsystem\b.{0,20}\bdown\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::RecruitmentBait,
            &[
                r"វាយអក្សរ|ឆាត|\b(?:typing|chatting|add contact|ai model|real model|model ai|call cent(?:er|re))\b|\bcustomer (?:service|chats?)\b.{0,60}\b(?:game|platform|casino)\b",
                r"ប្រាក់ខែ|ប៉ោយប៉ែត|ព្រះសីហនុ|បាវិត|\bsalary\b|\$\s?\d{3,}|\b(?:poipet|sihanoukville|bavet|myawaddy)\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::RecruitmentBait,
            &[
                r"(?:ធ្វើការ|ការងារ|ជ្រើសរើស).{0,80}(?:ប្រទេសថៃ|នៅថៃ|បាងកក|ម៉ាឡេស៊ី|មីយ៉ាន់ម៉ា|ដុបៃ)|\bjobs? in (?:thailand|bangkok|malaysia|myanmar|dubai)\b",
                r"ស្រួល|ងាយ|ប្រាក់ចំណេញ|ប្រាក់ខែខ្ពស់|ទីផ្សារ|\btm\b|\b(?:easy|high (?:pay|salary)|telemarketing|marketing)\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::AuthorityThreat,
            &[
                r"អគ្គិសនី|រដ្ឋាករទឹក|\b(?:edc|electricity|ppwsa)\b",
                r"(?:ពុំនោះទេ|បើមិន|បើពុំ).{0,40}(?:បិទ|ផ្តាច់|កាត់)(?:ភ្លើង|ទឹក|ចរន្ត)|\b(?:otherwise|or (?:else|we will))\b.{0,40}\b(?:cut|disconnect)",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::PayBeforeMeeting,
            &[
                r"មុន(?:ខល|ហៅ|ជួប|វីដេអូ|video).{0,30}(?:ផ្ញើ|ផ្ទេរ|បាញ់)(?:លុយ|ប្រាក់)|(?:ផ្ញើ|ផ្ទេរ|បាញ់)(?:លុយ|ប្រាក់).{0,30}មុន(?:ខល|ជួប)|\b(?:send|transfer)\b.{0,30}\bbefore (?:we|i) (?:call|meet|video)",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::GamblingBait,
            &[
                r"កាស៊ីណូ|បាការ៉ា|ស្លុត|ភ្នាល់|ល្បែងអនឡាញ|ល្បែងស៊ីសងអនឡាញ|ជល់មាន់|\b(?:casino|baccarat|sportsbook|betting|bet now|roulette|poker|slot (?:games?|machines?)|scratch (?:cards?|and win))\b",
                r"បូណូស|ដាក់(?:លុយ|ប្រាក់)|ដក(?:លុយ|ប្រាក់)|ចុះឈ្មោះ|ចូលលេង|ឈ្នះ|\b(?:bonus|deposit|withdraw|free credit|register|sign ?up|play now|join|win)\b|\d+\s?%",
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(r"មិនត្រូវ|ហាមឃាត់|ខុសច្បាប់|\billegal\b"),
        Rule::new(
            Signal::FaceScan,
            &[
                r"(?:ស្កេន|ថត|ផ្ទៀងផ្ទាត់)(?:រូប)?(?:ផ្ទៃ)?មុខ|\b(?:face|facial) (?:scan|verification)\b|\b(?:scan|verify|record) (?:your|the) face\b|\bselfie (?:verification|video)\b",
                r"ចុច|តំណ|ដំឡើង|ទាញយក|https?://|\b(?:click|tap|link|install|download|apk)\b",
                r"ផ្អាក|បិទ|ប្លុក|បច្ចុប្បន្នភាព|ទាមទារ|ត្រូវតែ|ផុតកំណត់|\b(?:suspend\w*|lock\w*|block\w*|update|required?|must|expire\w*|avoid)\b",
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::MalwareFile,
            &[
                PROGRAM_NAME,
            ],
            Some(REMOTE_WARNING),
        ),
        Rule::new(
            Signal::MalwareFile,
            &[
                r"(?:ដំឡើង|ទាញយក|បើក).{0,40}[^a-z0-9.]apk(?:$|[^a-z0-9])|\b(?:install|download|open)\b.{0,40}[^a-z0-9.]apk\b",
                concat!(
                    r"ធនាគារ|អេស៊ីលីដា|វីង|គណនី\s?(?:aba|acleda|wing|bakong|[^\s។!?]{0,15}របស់\s?(?:បង|អ្នក|លោក|អតិថិជន))",
                    r"|\b(?:bank|aba|acleda|wing|bakong)\b|\byour (?:\w+ ){0,2}?(?:accounts?|wallets?)\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        )
        .unless_about(&format!("{REMOTE_WARNING}|មិនដែល")),
        Rule::new(
            Signal::Urgency,
            &[concat!(
                r"ភ្លាមៗ|ឥឡូវនេះ|បន្ទាន់|ក្នុងរយៈពេល\d+(?:ម៉ោង|នាទី)",
                r"|\b(?:immediately|urgent|act now|right now|today only|expires today|limited slots)\b|\bwithin \d+ (?:hours?|minutes?)",
            )],
            None,
        ),
    ];
    rules.extend(tricks::rules());
    rules.extend(everyday::rules());
    rules
});

const HELD_AT_CUSTOMS: &str = r"(?:ជាប់|ឃាត់).{0,15}គយ|គយ.{0,15}ឃាត់";
const PAYS_CUSTOMS: &str = r"បង់(?:ពន្ធ)?|(?:ផ្ទេរ|វេរ|ផ្ញើ)\s?(?:លុយ|ប្រាក់)";
static PARCEL_AT_CUSTOMS: LazyLock<Rule> = LazyLock::new(|| {
    Rule::new(
        Signal::UpfrontFee,
        &[
            r"ទំនិញ|កញ្ចប់|ឥវ៉ាន់|អីវ៉ាន់",
            HELD_AT_CUSTOMS,
            PAYS_CUSTOMS,
            r"ដើម្បី(?:បញ្ចេញ|ទទួល|ដោះលែង|យក|បើក)|តំណ|ចុច|https?://",
        ],
        Some(NEWS_OR_WARNING),
    )
});
static THREATENED: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\b(?:arrest|police|court|warrant|don't tell|jail|prison|drugs|officers (?:will|to)|(?:keep|is|a) (?:(?:it|this) )?(?:a )?secret)",
        r"|ចាប់ខ្លួន|ប៉ូលិស|នគរបាល|តុលាការ|កុំប្រាប់",
    ))
});
static PAY_CUSTOMS: LazyLock<Regex> = LazyLock::new(|| compile(PAYS_CUSTOMS));

/// Whether the text only asks about paying customs, or the writer pays for their own goods.
fn customs_are_the_writers(text: &Normalized) -> bool {
    static HELD: LazyLock<Regex> = LazyLock::new(|| compile(HELD_AT_CUSTOMS));
    static QUESTIONS: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"[^.!?។\n]*(?:\?(?:\s|$)|(?:ប៉ុន្មាន|មែនទេ|បានទេ|ឬទេ|ម៉េច|ដូចម្តេច)[^.!?។\n]{0,20}(?:[.!។\n]|$))",
        )
    });
    static OWN: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"(?:ទំនិញ|កញ្ចប់|ឥវ៉ាន់|អីវ៉ាន់)\s?(?:របស់)?\s?(?:ខ្ញុំ|អូន)|(?:ខ្ញុំ|អូន)\s?(?:បាន|ត្រូវ|ទៅ|នឹង|ទើប)*\s?បង់",
        )
    });
    // "My parcel is stuck, please pay for it" is how online lovers ask.
    static ASKS: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"(?:សូម|ជួយ|មេត្តា|(?:បង|អ្នក|លោក)(?:ស្រី|ប្រុស)?\s?ត្រូវ)[^។!?\n]{{0,15}}(?:{PAYS_CUSTOMS})"
        ))
    });
    let told = text.leaving_out(&QUESTIONS);
    text.matches(&HELD)
        && (!told.matches(&PAY_CUSTOMS) || told.matches(&OWN) && !told.matches(&ASKS))
}

static TELEGRAM_USERNAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:^|[^\w@.])@([a-z][a-z0-9_]{4,31})\b",
        r"|(?-u:\b)(?:t\.me|telegram\.me|telegram\.dog)/(?:s/)?([a-z][a-z0-9_]{4,31})(?-u:\b)",
        r"|(?:^|[^a-z0-9_@.-])([a-z][a-z0-9_]{4,31})\.t\.me(?-u:\b)",
        r"|(?-u:\b)tg:(?://)?resolve/?\?(?:[^\s#]*&)?domain=([a-z][a-z0-9_]{4,31})(?-u:\b)",
    ))
    .expect("valid regex")
});

/// The Telegram usernames a message mentions, as `@name` or in a link, lowercased.
pub fn telegram_usernames(text: &str) -> Vec<String> {
    usernames(&Normalized::new(text))
}

fn usernames(text: &Normalized) -> Vec<String> {
    TELEGRAM_USERNAME
        .captures_iter(&text.spaced)
        .filter_map(|captures| captures.iter().skip(1).flatten().next())
        .filter(|name| !is_on_another_app(text, name.range()))
        .map(|name| name.as_str().to_owned())
        .collect()
}

/// CheckSen is @checksen on TikTok and the like, which isn't its name on Telegram.
fn is_on_another_app(text: &Normalized, name: Range<usize>) -> bool {
    static APPS: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"\b(?:tik ?tok|facebook|fb|instagram|insta|ig|youtube|yt)\b|ទីកតុក|តិកតុក|ហ្វេសប៊ុក|អ៊ីនស្តាក្រាម|យូធូប",
        )
    });
    const TELEGRAM: &str = r"(?:\b(?:telegram|tg)\b|តេឡេក្រាម)";
    static ON_TELEGRAM: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"{TELEGRAM}[^@]{{0,20}}@checksen(?:$|\W)|@checksen (?:on|in|via|at|លើ|នៅ|ក្នុង)\s?{TELEGRAM}"
        ))
    });
    if !text.spaced[..name.start].ends_with('@') || &text.spaced[name.clone()] != "checksen" {
        return false;
    }
    let mut sentences = SENTENCE.find_iter(&text.spaced);
    sentences
        .find(|sentence| sentence.range().contains(&name.start))
        .is_some_and(|sentence| {
            APPS.is_match(sentence.as_str()) && !ON_TELEGRAM.is_match(sentence.as_str())
        })
}

pub fn asks_for_money(text: &str) -> bool {
    static ASKS: LazyLock<Regex> = LazyLock::new(|| {
        let send = "(?:ផ្ញើ|ផ្ទេរ|វេរ|បាញ់|បង់)";
        let sum = format!(r"\s?(?:{AMOUNT})[\d,.]*");
        compile(&format!(
            concat!(
                r"{0}|\b(?:send|give|pay|transfer|lend|wire) (?:me|us) (?:(?:the|some|your) )?(?:money\b|{1})",
                r"|{4}(?:please |kindly |now |just )?wire (?:(?:the|some) )?(?:money\b|{1})",
                r"|សូម(?:ជួយ)?{2}(?:លុយ|ប្រាក់|{3})",
                r"|{2}(?:លុយ|ប្រាក់)?{3}\s?សិន",
                r"|{2}(?:លុយ|ប្រាក់|{3})\s?មក(?:លេខ|គណនី|(?:អូន|ខ្ញុំ|បង|យើង)?\s?(?:ផង|សិន|$))",
            ),
            ASK_TO_PAY,
            AMOUNT,
            send,
            sum,
            start!()
        ))
    });
    Normalized::new(text).leaving_out(&MONEY_OFF).matches(&ASKS)
}

/// Whether the text asks for a code that opens an account.
fn asks_for_an_accounts_code(text: &Normalized) -> bool {
    const KIND_KM: &str = r"(?:(?:លេខ)?(?:កូដ)?\s?(?:pin|sms|ផ្ទៀងផ្ទាត់|\d+ខ្ទង់)|លេខ(?:កូដ)?សម្ងាត់)";
    static NEVER: LazyLock<Regex> = LazyLock::new(|| compile(NEVER_SHARE));
    static CLEARED: LazyLock<Regex> = LazyLock::new(|| compile(&format!("{WIFI_CODE}|{TELLS}")));
    // "Your bank code", which payrolls ask for too, or the one on a card.
    static ITS_CODE: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"(?:{ASKS_FOR}(?:\w+ )?|{SENDS_ON}){ACCOUNT}(?:['’]s)? (?:(?:account|app|bank|mobile|new) ){{0,2}}(?:{OTHER_CODE}|code)\b|",
                r"{ASKS_FOR}(?:\w+ ){{0,2}}?(?:{OTHER_CODE}|code)(?: \w+){{0,3}}?",
                r" (?:(?:on|at|from) (?:the )?back of (?:your card|(?:your|the) (?:visa|master ?card|credit|debit|atm|{ACCOUNT})\b)|(?:of|on|from) (?:your|the) (?:visa|master ?card|credit card|debit card|atm card)\b)",
                r"|{ASKS_FOR_KM}(?:លេខ)?\s?(?:កូដ|pin|សម្ងាត់)(?:(?:pin|sms|\d+ខ្ទង់|របស់|ពី|នៃ|ដែល|ចូល|\s)*{ACCOUNT_KM}|[^.!?។\n]{{0,25}}ក្រោយ\s?(?:កាត|ប័ណ្ណ)\s?(?:បង|អ្នក|visa|mastercard|atm|ឥណទាន|{ACCOUNT}|{ACCOUNT_KM}))[^.!?។\n]{{0,40}}មក",
            ),
            ASKS_FOR = ASKS_FOR,
            SENDS_ON = SENDS_ON,
            ACCOUNT = ACCOUNT,
            OTHER_CODE = OTHER_CODE,
            ASKS_FOR_KM = ASKS_FOR_KM,
            ACCOUNT_KM = ACCOUNT_KM,
        ))
    });
    // "The code for the old tablet", unless it's for "the refund" or "your phone".
    static OF_WHAT: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:code|pin) (?:of|for|from) (?:(?:the|your|my|our|this|that|a|an) )?([\w'’]+(?: [\w'’]+)?)",
            r"|(?:កូដ|pin|ខ្ទង់|ផ្ទៀងផ្ទាត់|សម្ងាត់)\s?(?:របស់|នៃ|សម្រាប់)\s?(\S+)",
        ))
    });
    static OF_THE_READER: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:you|us|me|safety|security|verification|verifying|registration|refund|payment|transfer|prize|loan|update|system|company|support|phone|mobile|number|sim|screen|sms|text|message|cards?|id|identity|login|profile)\b",
            r"|^(?:បង|អ្នក|លោក|ខ្ញុំ|យើង|អូន|ទូរស័ព្ទ|កាត|ស៊ីម|សារ|ក្រុមហ៊ុន|ការ)",
        ))
    });
    static A_CODE: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"{ASKS_FOR}(?:\w+ ){{0,2}}?(?:{OTHER_CODE})\b|{SENDS_ON}(?:{OTHER_CODE})[^.!?\n]{{0,15}} to (?:us|me)\b",
                r"|{ASKS_FOR_KM}{KIND_KM}[^.!?។\n]{{0,30}}មក",
            ),
            ASKS_FOR = ASKS_FOR,
            SENDS_ON = SENDS_ON,
            OTHER_CODE = OTHER_CODE,
            ASKS_FOR_KM = ASKS_FOR_KM,
            KIND_KM = KIND_KM,
        ))
    });
    static AN_ACCOUNT: LazyLock<Regex> =
        LazyLock::new(|| compile(&format!(r"(?-u:\b){ACCOUNT}(?-u:\b)|{ACCOUNT_KM}")));
    // How or where it is sent, and whom not to tell.
    static NOT_ITS_ACCOUNT: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"(?:{NEVER_SHARE})[^.!?។\n,]*",
                r"|\b(?:on|by|via|through|over|using|in|to) (?:(?:my|our|the|this|a) )?(?:(?:family|class|group|school|work|office|shop) )?{CHAT_APP}(?: (?:chat|group|message|page|channel))?",
                r"|(?:តាម|លើ|ក្នុង|នៅ)\s?{CHAT_APP}|\b(?:am|are|is|be|waiting|['’]?[mr]e?) at the bank\b",
                r"|\b(?:near|beside|behind|opposite|outside|next to|close to|in front of|across from) (?:the )?(?:\w+ )?{ACCOUNT}(?: bank)?\b",
                r"|\b(?:(?:go|going|went|way) to|(?:pay|paid|paying|transfer)(?: (?:it|you|me))? (?:with|by|via|through|using|on)) {ACCOUNT}(?: (?:or|and) {ACCOUNT})?\b",
                r"|(?:នៅ|ក្បែរ|ជិត|មុខ|ទៅ|(?:បង់|ទូទាត់|ផ្ទេរ|វេរ)(?:លុយ|ប្រាក់)?តាម)\s?(?:ធនាគារ|{ACCOUNT})",
            ),
            NEVER_SHARE = NEVER_SHARE,
            CHAT_APP = CHAT_APP,
            ACCOUNT = ACCOUNT,
        ))
    });
    static AN_SMS_CODE: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"{ASKS_FOR}(?:\w+ ){{0,2}}?sms code\b|{ASKS_FOR_KM}(?:លេខ)?កូដ\s?sms[^.!?។\n]{{0,30}}មក"
        ))
    });
    static OF_A_SIM: LazyLock<Regex> = LazyLock::new(|| compile(r"\bsim\b|ស៊ីម"));
    static A_SENT_CODE: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"(?:{ASKS_FOR}(?:(?:\w+ ){{0,2}}?(?:{SENT})|code)\b|{SENDS_ON}(?:{SENT})[^.!?\n]{{0,30}} to (?:us|me)\b)",
                r"|{ASKS_FOR_KM}(?:{KIND_KM}|(?:លេខ)?កូដ\s?ដែល)[^.!?។\n]{{0,60}}មក",
            ),
            ASKS_FOR = ASKS_FOR,
            SENDS_ON = SENDS_ON,
            SENT = r"\d[- ]digit (?:\w+ )?code|(?:verification|log-?in|sms|security) code",
            ASKS_FOR_KM = ASKS_FOR_KM,
            KIND_KM = KIND_KM,
        ))
    });
    static JUST_SENT: LazyLock<Regex> =
        LazyLock::new(|| compile(&format!("{CODE_JUST_SENT}|{CODE_TO_PHONE}")));
    static TO_PHONE: LazyLock<Regex> = LazyLock::new(|| compile(CODE_TO_PHONE));

    static ASTRAY: LazyLock<Regex> = LazyLock::new(|| compile(CODE_WENT_ASTRAY));
    // "It went to your phone, send it to me", or "the code" without how long it is.
    static SENDS_IT: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\bcode\b.*(?:[.,!?;\n]\s*|\b(?:please|can you|could you|just|and|then) )(?:send|forward) (?:it|that) (?:back )?to (?:me|us)\b",
                r"|{ASKS_FOR}(?:[\w-]+ ){{0,3}}?code\b|{ASKS_FOR_KM}(?:លេខ)?កូដ[^.!?។\n]{{0,60}}មក",
            ),
            ASKS_FOR = ASKS_FOR,
            ASKS_FOR_KM = ASKS_FOR_KM,
        ))
    });
    if !codes::names_a_code(text) || text.matches(&CLEARED) {
        return false;
    }
    if codes::asks_for_a_login(text) {
        return true;
    }
    let secret = text.matches(&NEVER);
    let astray = text.matches(&ASTRAY);
    if !(secret || astray) {
        return false;
    }
    if secret && text.matches(&ITS_CODE) {
        return true;
    }
    let arrived = (text.matches(&A_SENT_CODE) && (astray || text.matches(&JUST_SENT)))
        || (text.matches(&SENDS_IT) && (astray || text.matches(&TO_PHONE)));
    // What it's said to be for, or who sent it, is only the sender's word.
    if arrived || !secret {
        return arrived;
    }
    let of_a_thing = OF_WHAT.captures(&text.spaced).is_some_and(|found| {
        let what = found.iter().skip(1).flatten().next();
        what.is_some_and(|what| !OF_THE_READER.is_match(what.as_str()))
    });
    if of_a_thing {
        return false;
    }
    (text.matches(&A_CODE) && text.leaving_out(&NOT_ITS_ACCOUNT).matches(&AN_ACCOUNT))
        || (text.matches(&AN_SMS_CODE) && text.matches(&OF_A_SIM))
}

/// Whether a code that came to the reader's phone is asked for, whatever it opens.
fn asks_for_a_sent_code(text: &Normalized) -> bool {
    let mut rules = RULES
        .iter()
        .filter(|rule| rule.signal == Signal::OtpRequest);
    codes::sent_to_the_reader(text)
        .is_some_and(|text| asks_for_an_accounts_code(&text) || rules.any(|rule| rule.fires(&text)))
}

/// The gift a stranger in love says is on its way.
static SENT_A_FORTUNE: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"\bi(?:['’]ve| have)? (?:sent|shipped|mailed)\b[^.!?\n]{0,40}\b(?:gold|cash|money|diamonds?|jewel\w*|dollars)\b",
    )
});

/// Whether a parcel is paid for when it comes, or the reader can also pick it up.
fn delivery_is_ordinary(text: &Normalized) -> bool {
    static AN_OFFER: LazyLock<Regex> = LazyLock::new(|| compile(OFFER));
    let on_arrival = || {
        text.matches(&PAID_ON_ARRIVAL) && !text.matches(&PAID_BEFORE) && !text.matches(&AN_OFFER)
    };
    let picks_up = || text.leaving_out(&THEY_PICK_UP).matches(&PICKED_UP);
    let ordinary = || {
        let tracked = text.leaving_out(&SCANS_TO_TRACK);
        !tracked.matches(&NOT_ORDINARY)
            && !text.matches(&SCANS_AND_PAYS)
            && !text.matches(&SENT_A_FORTUNE)
    };
    text.matches(&DELIVERY_PAYMENT) && (on_arrival() || picks_up()) && ordinary()
}

/// Whether the text asks the reader for a code, a loan, an app or a photo of their ID, or threatens
/// them, in its own words.
fn asks_the_reader(text: &Normalized) -> bool {
    static NOT_TO: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"(?:\b(?:do not|don['’]?t|never)\b|កុំ|មិនត្រូវ)[^.!?។\n,]*",
            r"(?:,[^.!?។\n]*(?:\bor\b|ឬ)[^.!?។\n]*)?",
        ))
    });
    static SPOKEN: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"(?:\b(?:says?|said|saying|writes?|wrote|asks?|asked|asking)\b|ថា|គំរាម)[^.!?។\n,]*",
        )
    });
    static ASKS: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"{IMPERATIVE}(?:(?:send|give|tell|forward|provide|share|text)(?: (?:(?:with )?(?:me|us)|to me|to us))?|reply with)",
                r" (?:the |your |that |this )?(?:\w+ ){{0,2}}?(?:otp|pin|passwords?|passcodes?|codes?|cvv)\b",
                r"|{IMPERATIVE}(?:(?:install|download|open|get) (?:the |this |our )?(?:{REMOTE_APPS})|(?:install|download) (?:this|our)\b)",
                r"|{IMPERATIVE}(?:send|take|upload)\b[^.!?\n]{{0,30}}\b(?:photo|picture|selfie)\b[^.!?\n]{{0,20}}\byour (?:\w+ )?(?:id|passport)\b",
                r"|{IMPERATIVE}(?:(?:pay|transfer|wire) (?:me|us|our)\b|send (?:me|us) (?:the |some )?(?:{SUM}|money\b))",
                r"|\bto (?:get|recover|claim|receive|unlock)\b[^.!?\n]{{0,50}}, ?(?:please )?(?:pay|transfer|wire|deposit|send)\b",
                r"|{ASKS_FOR_KM}(?:លេខ)?(?:កូដ)?\s?(?:otp|pin|ផ្ទៀងផ្ទាត់|សម្ងាត់)",
                r"|(?:^|[^ា\s៖:]\s*)សូម(?:ជួយ)?(?:បង|អ្នក|លោក)?(?:ដំឡើង|ទាញយក|ថតរូប|ផ្ញើរូប)[^។!?\n]{{0,20}}(?:{REMOTE_APPS}|អត្តសញ្ញាណប័ណ្ណ|របស់យើង)",
            ),
            IMPERATIVE = concat!(
                r"(?:^|\n|[^\p{L}\p{M}\p{N}\s'’:៖])\s*(?:(?:please|now|just|kindly|first|then|so|and|mum|mom|dad|bro|sis) ){0,3}",
                r"(?:(?:can|could|will|would) you (?:please )?)?",
            ),
            REMOTE_APPS = REMOTE_APPS,
            SUM = SUM,
            ASKS_FOR_KM = ASKS_FOR_KM,
        ))
    });
    static THREATENS: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"(?:^|[.!?\n])\s*(?:(?:you|your)\b[^.!?\n]*\b)?unless you\b",
            r"|(?:^|[.!?\n])\s*if you (?:do not|don['’]t|refuse)\b[^.!?\n]*\byou(?:['’]ll| will)? (?:be |get )?(?:arrested|jailed|go to jail)\b",
            r"|(?:ចាប់ខ្លួន|បិទគណនី|ប្តឹង)[^។!?\n]{0,15}បើ(?:អ្នក|បង)?មិន|បើ(?:អ្នក|បង)?មិន[^។!?\n]{0,25}(?:ចាប់ខ្លួន|បិទគណនី|ប្តឹង)",
        ))
    });
    static MOVES_TO_SAFETY: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"(?:(?:^|\n|[^\p{L}\p{M}\p{N}\s'’:៖])\s*(?:(?:please|now|just|kindly|first|then|so|and) ){0,3}|\b(?:please|you (?:must|need to|have to|should)) (?:now )?)",
            r"(?:move|transfer|send|wire|deposit|put)\b[^.!?\n]{0,40}\bsafe account\b",
            r"|(?:(?:បង|អ្នក|លោក)\s?ត្រូវ|សូម(?:បង|អ្នក|លោក)?(?:ជួយ)?|ឥឡូវ(?:នេះ)?)\s?(?:ផ្ទេរ|វេរ|បាញ់|ផ្ញើ|ដាក់)[^។!?\n]{0,25}គណនី\s?សុវត្ថិភាព",
            r"|(?:^|[.!?។\n])\s*(?:ផ្ទេរ|វេរ|បាញ់|ផ្ញើ|ដាក់)[^។!?\n]{0,25}គណនី\s?សុវត្ថិភាព\s?(?:ឥឡូវ|ភ្លាម|[។!?\n]|$)",
        ))
    });
    static LOAN: LazyLock<Regex> = LazyLock::new(|| compile(&LEND_ME));
    static NO_CALLS: LazyLock<Regex> = LazyLock::new(|| compile(DONT_CALL_ME));
    let own = text.leaving_out(&SPOKEN);
    text.leaving_out(&NOT_TO).matches(&ASKS)
        || own.matches(&THREATENS)
        || own.leaving_out(&NOT_TO).matches(&MOVES_TO_SAFETY)
        || own.matches(&LOAN) && own.matches(&NO_CALLS)
}

/// Whether the writer tells others about a scam: what someone said, and a word that it's wrong.
/// Not when the text also asks for something itself, as a scammer uses such words too.
fn retells_a_scam(text: &Normalized) -> bool {
    static QUOTED: LazyLock<Regex> =
        LazyLock::new(|| compile(r#""[^"]*"|“[^”]*”|«[^»]*»|‘[^’]*’"#));
    static SOMEONE_SAID: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:an?|some|another|fake) (?:[\w'’]+ ){0,3}?(?:pages?|m[ae]n|wom[ae]n|guy|lady|person|people|messages?|texts?|sms|callers?|recruiters?|groups?|accounts?|jobs?|agents?|company|shop|website|app|email|ad|stranger)\b",
            r"[^.!?\n]{0,50}\b(?:says?|said|saying|tells?|told|telling|claims?|claimed|claiming|promises?|promised|asked)\b",
            r"|\bfake [^.!?\n]{0,40}\b(?:asks?|wants?)\b",
            r"|\b(?:she|he|they|i|we|my (?:\w+ )?\w+) (?:was|were|got) (?:told|asked|promised)\b|\bbeing told\b",
            r"|\b(?:someone|somebody|they|he|she|people) (?:\w+ )?(?:told|tells?|asked|asks?|messaged|called|texted) (?:my|me|him|her|them|our|mum|mom|dad)\b",
            r"|\bthey (?:say|said) (?:i|he|she|we|my)\b|\b(?:if you|i|we|she|he) (?:get|got|receive|received|see|saw) (?:an? |this |the )?(?:\w+ )?(?:message|text|call|sms)\b",
            r"|មាន(?:គេ|ម្នាក់|មនុស្ស|លេខ|ផេក|គណនី|ក្រុម|នរណា)[^។!?\n]{0,60}(?:ថា|ប្រកាស|ប្រើឈ្មោះ|យកឈ្មោះ)",
            r"|គេ(?:បាន)?(?:ប្រាប់|និយាយ|សន្យា|សរសេរ|ផ្ញើសារ)?(?:មក)?(?:ខ្ញុំ|គាត់)?ថា|សារ(?:មួយ)?(?:ដែល)?ថា|ចាញ់បោក|ត្រូវ(?:គេ|បាន)បោក",
        ))
    });
    static IT_IS_WRONG: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:news|never|fake|scam(?:mers?)?|be careful|beware|warn(?:s|ed|ing)?|trick|police (?:\w+ )?(?:arrested|caught))\b|\bis (?:this|it|that) (?:real|true|legit)\b",
            r"|ប្រយ័ត្ន|កុំជឿ|ក្លែង|បន្លំ|ឆបោក|ចាញ់បោក|បោកប្រាស់|មិនដែល|ជនសង្ស័យ|ព័ត៌មាន",
        ))
    });
    static CALLS_IT_A_SCAM: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:it|this|that|(?:this|the) (?:message|page|text|call|offer|job|link|sms))(?:['’]?s| is| was) (?:(?:all|just|clearly|definitely|a|an|common|known|old) )*(?:scam|fake|fraud|trick)\s*(?:[.,!?:;]|$)",
            r"|(?:នេះ|វា)(?:គឺ)?ជា(?:ជន|ការ|សារ|ផេក)?(?:ឆបោក|បោកប្រាស់|បោក|បន្លំ|ក្លែង)",
        ))
    });
    static DENIES_IT: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"(?:\bnot|n['’]t|\bno) (?:an? |any )?(?:scam|fake|fraud|trick)|\b(?:if|think|worry|others? say|people say)\b[^.!?\n]{0,20}\b(?:scam|fake|fraud)|\byes\b",
            r"|មិនមែន(?:ជា)?(?:ជន|ការ|អ្នក)?(?:ឆបោក|បោក|បន្លំ|ក្លែង)",
        ))
    });
    static ASKS_ITSELF: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"(?:(?:^|\n|[^\p{L}\p{M}\p{N}\s'’:៖])\s*(?:please |now |just |kindly |first )?|\b(?:please|kindly) )",
            r"(?:pay|transfer|wire|deposit|top up|claim|click|tap|scan|return (?:it|me|my|the)|refund|(?:verify|confirm) your|send (?:me|us|it|the|your|money|\$|\d)|(?:message|contact|text) (?:me|us))\b",
            r"|(?:^|[.!?\n])\s*(?:you (?:must|need to|have to) |you(?:['’]ve| have)? won\b|your (?:loan|parcel|package|account|prize)\b)",
            r"|(?:^|[.!?។\n])\s*(?:បង|អ្នក)(?:ស្រី|ប្រុស)?(?:បាន|ជាអ្នក)?ឈ្នះ",
            r"|(?:^|[^ា\s]\s*)សូម(?:មេត្តា|ជួយ)?(?:បង|អ្នក|លោក|អូន)?(?:ស្រី|ប្រុស)?(?:ជួយ)?\s?(?:បង់|ផ្ទេរ|វេរ|បាញ់|ចុច|ស្កេន|ផ្ញើ(?:លុយ|ប្រាក់|មក|លេខ|\$|\d|\s?otp))",
        ))
    });
    static CONTACT: LazyLock<Regex> =
        LazyLock::new(|| compile(&format!(r"{LINK}|{USERNAME}|\btg:")));

    let own = text.leaving_out(&QUOTED);
    let told = || {
        own.matches(&SOMEONE_SAID)
            && own.matches(&IT_IS_WRONG)
            && !own.matches(&ASKS_ITSELF)
            && !asks_the_reader(&own)
    };
    let warns = match own.matches(&CALLS_IT_A_SCAM) {
        // "It was a scam. To get your money back, send us your OTP."
        true => !asks_the_reader(&own.after(&CALLS_IT_A_SCAM)),
        false => told(),
    };
    warns
        && !own.matches(&DENIES_IT)
        && !own.matches(&CONTACT)
        && !indicators::names_bank_account(&own.spaced)
}

pub fn check(text: &str) -> Check {
    let mut normalized = Normalized::new(text);
    // "The uniform fee is on us" asks for nothing, but another fee beside it still counts.
    if normalized.matches(&UNIFORM_GIVEN) {
        normalized = normalized.leaving_out(&UNIFORM_FEE);
    }
    if delivery_is_ordinary(&normalized) {
        normalized = normalized.leaving_out(&DELIVERY_PAYMENT);
    }
    let threatened = normalized.matches(&THREATENED);
    // Each is left out only for the rules it would mislead.
    let without_customs = match !threatened && customs_are_the_writers(&normalized) {
        true => normalized.leaving_out(&PAY_CUSTOMS),
        false => normalized.clone(),
    };
    let without_codes = codes::leave_out_everyday(&normalized);
    let mut signals = Vec::new();
    let retold = retells_a_scam(&normalized);
    if !retold && asks_for_an_accounts_code(&without_codes) {
        signals.push(Signal::OtpRequest);
    }
    let rules = RULES.iter().chain(PAY_TO_VERIFY.iter());
    let counts = |rule: &&Rule| !retold || rule.signal == Signal::MalwareFile;
    let read = |rule: &Rule| match rule.signal {
        Signal::OtpRequest => &without_codes,
        Signal::UpfrontFee | Signal::AuthorityThreat => &without_customs,
        _ => &normalized,
    };
    for rule in rules.filter(|rule| counts(rule) && rule.fires(read(rule))) {
        if !signals.contains(&rule.signal) {
            signals.push(rule.signal);
        }
    }
    // Only the word for what it opens keeps it from being an account's.
    if !retold && !signals.contains(&Signal::OtpRequest) && asks_for_a_sent_code(&normalized) {
        signals.push(Signal::EverydayCode);
    }
    static HELD: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"{HELD_AT_CUSTOMS}|\b(?:held|stuck|seized|on hold)\b.{{0,20}}\bcustoms\b"
        ))
    });
    // Customs do take a tax, so their name beside a fee is no second sign.
    if signals.contains(&Signal::UpfrontFee) && !threatened && normalized.matches(&HELD) {
        signals.retain(|signal| *signal != Signal::AuthorityThreat);
    }
    let told = [Signal::UpfrontFee, Signal::AuthorityThreat];
    if !retold
        && !signals.iter().any(|signal| told.contains(signal))
        && PARCEL_AT_CUSTOMS.fires(&without_customs)
    {
        signals.push(Signal::UpfrontFee);
    }
    let fake_hiring = (HIRED_THEN_HAND_OVER.fires(&normalized)
        && links_free_hosting(&normalized.spaced))
        || (BOT_INTERVIEW.fires(&normalized) && !books_through_bot(&normalized));
    if fake_hiring && !retold && !signals.contains(&Signal::FakeHiring) {
        signals.push(Signal::FakeHiring);
    }
    static A_PROGRAM: LazyLock<Regex> = LazyLock::new(|| compile(PROGRAM_NAME));
    let install = installs::asked(&normalized).filter(|_| !retold);
    // "Install this APK" for a bank is told once.
    if let Some(install) = install {
        let told = signals.contains(&Signal::MalwareFile)
            && match install.past_the_warning {
                false => !normalized.matches(&A_PROGRAM),
                // An honest test build says so too.
                true => !installs::takes_over(&normalized),
            };
        if !told {
            signals.push(match install.an_offices {
                true => Signal::InstallFromLink,
                false => Signal::PastTheWarning,
            });
        }
    }
    // One fee, told as the fake job it is.
    if signals.contains(&Signal::HiringFee) {
        signals.retain(|signal| *signal != Signal::UpfrontFee);
    }
    let names = usernames(&normalized);
    let copied = || names.iter().filter_map(|name| link::copied_brand(name));
    let impersonated = copied()
        .find(|brand| *brand == "CheckSen")
        .or_else(|| copied().next());
    if let Some(brand) = impersonated {
        signals.push(Signal::ImpersonatedAccount(brand));
    }
    Check {
        subject: Subject::Text,
        signals,
    }
}

/// Whether a donation request also hurries or threatens people, or says they get something for it.
/// Wider than the rules, since it only keeps a sign they already found.
pub fn promises_or_presses(text: &str) -> bool {
    static MORE: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b(?:urgent(?:ly)?|immediately|right now|hurry|last chance|act (?:now|fast)|win|won|winners?|prizes?|rewards?|lucky draw)\b",
                r"|\b(?:doubled?|tripled?|profits?)\b|\b(?:[2-9]|10)x\b|\b(?:get|receive|earn)\b.{{0,30}}\b(?:back|return|cash)\b",
                r"|\byour (?:\w+ )?account\b.{{0,30}}\b(?:locked|blocked|closed|suspended)\b",
                // "All of it, 100%, goes to them" is what honest posters say.
                r"|\b(?:get|receive|earn|(?:you|donors?|everyone|everybody) gets?|(?:send|give|pay) you)\b[^.!?\n]{{0,40}}(?:{SUM}|\b(?:\d{{1,2}}|[2-9]\d{{2}}|\d{{4,}}) ?%|{device}|\b(?:lottery|lucky) numbers?\b)",
                r"|\botp\b|\b(?:dies|dying)\b|\b(?:will|may|could|might) die\b",
                r"|\bwithin (?:\d+|an?|one|two) (?:hours?|minutes?)\b|\b(?:only today|today only|ends? (?:today|tonight)|before midnight)\b",
                r"|បន្ទាន់|ភ្លាម|ឥឡូវ|ប្រញាប់|រង្វាន់|ឈ្នះ|ទ្វេ|(?:[2-9]|ពីរ|បី)ដង|ចំណេញ|(?:ទទួល|បាន).{{0,20}}វិញ",
                r"|{SUM}[^។!?\n]{{0,40}}ទទួលបាន\s?{SUM}|(?:អ្នក|បង|គ្នា|នឹង|អាច)ទទួលបាន[^។!?\n]{{0,15}}(?:{SUM}|\d+\s?%)",
                r"|ទទួលបាន[^។!?\n]{{0,15}}{device}|លេខឆ្នោត|(?:នឹង|អាច)ស្លាប់|(?:ថ្ងៃ|ឱកាស)ចុងក្រោយ|ចុងក្រោយថ្ងៃនេះ|ក្នុងរយៈពេល\s?\d+\s?(?:ម៉ោង|នាទី)",
            ),
            SUM = SUM,
            device = r"(?:\b(?:iphones?|ipads?|phones?|smartphones?|laptops?|tvs?|motorbikes?|cars?|scooters?)\b|iphone|ទូរស័ព្ទ|ទូរទស្សន៍|ម៉ូតូ|ឡាន|កុំព្យូទ័រ)",
        ))
    });
    static OWN_WIN: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:we|(?:our|the|this) (?:\w+ )?(?:school|team|choir|class|club|project|garden|shelter)(?: \w+)?) (?:\w+ )?(?:won|win) (?:[\w'’]+ ){0,4}(?:prizes?|awards?)\b",
            r"|(?:សាលា|ក្រុម|សិស្ស|គម្រោង|អង្គការ)(?:របស់)?(?:យើង)?(?:ខ្ញុំ)?(?:បាន|ធ្លាប់)?ឈ្នះ[^។!?\n]{0,40}",
        ))
    });
    let text = Normalized::new(text);
    text.leaving_out(&OWN_WIN).matches(&MORE)
}

/// Whether a text as a whole is a warning or an article about scams.
pub fn tells_of_scams(text: &str) -> bool {
    Normalized::new(text).matches(&TELLS_OF_SCAMS)
}

/// Whether the text asks for any of `signals`, even where words like "news" would clear it.
pub(super) fn asks_whatever_clears_it(text: &str, signals: &[Signal]) -> bool {
    let normalized = Normalized::new(text);
    let without_codes = codes::leave_out_everyday(&normalized);
    let read = |rule: &Rule| match rule.signal {
        Signal::OtpRequest => &without_codes,
        _ => &normalized,
    };
    let mut rules = RULES.iter().chain(PAY_TO_VERIFY.iter());
    rules.any(|rule| signals.contains(&rule.signal) && rule.asks(read(rule)))
        || signals.contains(&Signal::UpfrontFee) && PARCEL_AT_CUSTOMS.asks(&normalized)
        || signals.contains(&Signal::OtpRequest) && asks_for_an_accounts_code(&without_codes)
        || signals.contains(&Signal::EverydayCode) && asks_for_a_sent_code(&normalized)
}

/// Checks `message` and keeps what each of its `parts` shows alone, since words like "never ask"
/// in one part would otherwise clear another.
pub fn check_with_parts(message: &str, parts: &[&str]) -> Check {
    let mut whole = check(message);
    for signal in parts.iter().flat_map(|part| check(part).signals) {
        if !whole.signals.iter().any(|found| same_ask(*found, signal)) {
            whole.signals.push(signal);
        }
    }
    // One reason tells of both.
    if whole.signals.contains(&Signal::InstallFromLink) {
        whole
            .signals
            .retain(|signal| *signal != Signal::PastTheWarning);
    }
    if whole.signals.contains(&Signal::OtpRequest) {
        whole
            .signals
            .retain(|signal| *signal != Signal::EverydayCode);
    }
    whole
}

/// A fee, or paying to verify, counts once, whether or not the rest of the message is about work.
fn same_ask(found: Signal, signal: Signal) -> bool {
    let to_verify = |signal| matches!(signal, Signal::PayToVerify | Signal::PayToVerifyForWork);
    let fee = |signal| matches!(signal, Signal::UpfrontFee | Signal::HiringFee);
    found == signal || (to_verify(found) && to_verify(signal)) || (fee(found) && fee(signal))
}

pub(super) static SENTENCE: LazyLock<Regex> =
    LazyLock::new(|| compile(r"(?:[^.!?។៕\n]|\.[^\s.])+(?:[.!?។៕\n]\s*)*|[.!?។៕\n]\s*"));

#[derive(Clone)]
pub(super) struct Normalized {
    pub(super) spaced: String,
    pub(super) compact: String,
}

static HIDDEN: LazyLock<Regex> =
    LazyLock::new(|| compile(r"[\p{Default_Ignorable_Code_Point}\p{Cf}]"));
static SPACES: LazyLock<Regex> = LazyLock::new(|| compile(r"[\s\x{2800}]+"));
static APOSTROPHE: LazyLock<Regex> = LazyLock::new(|| compile(r"(\p{L})[’ʼ＇](\p{L})"));

pub fn is_only_links(message: &str) -> bool {
    static LINK: LazyLock<Regex> = LazyLock::new(|| {
        compile(r"(?:https?://|(?-u:\b)www\.|(?-u:\b)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/)\S+")
    });
    let message = Normalized::new(message);
    let rest = message.leaving_out(&LINK).spaced;
    rest != message.spaced && !rest.chars().any(char::is_alphanumeric)
}

/// Whether nothing in the text can be seen.
pub(crate) fn is_blank(text: &str) -> bool {
    SPACES
        .replace_all(&HIDDEN.replace_all(text, ""), "")
        .is_empty()
}

impl Normalized {
    pub(super) fn new(text: &str) -> Self {
        let seen = HIDDEN.replace_all(text, "");
        let seen = APOSTROPHE.replace_all(&seen, "$1'$2");
        let spaced: String = SPACES
            .replace_all(&seen, |spaces: &Captures<'_>| {
                // A new line starts a sentence.
                let breaks = |c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}');
                if spaces[0].contains(breaks) {
                    "\n"
                } else {
                    " "
                }
            })
            .to_lowercase()
            .replace("ឲ្យ", "ឱ្យ")
            .replace("អោយ", "ឱ្យ")
            .replace("ឭ", "លឹ")
            .replace("ឮ", "លឺ")
            .replace("\u{17D2}\u{178A}", "\u{17D2}\u{178F}")
            .chars()
            .map(|c| match c {
                '០'..='៩' => char::from(b'0' + (c as u32 - '០' as u32) as u8),
                _ => c,
            })
            .collect();
        Self::of(spaced)
    }

    fn of(spaced: String) -> Self {
        let compact = spaced.chars().filter(|c| !c.is_whitespace()).collect();
        Self { spaced, compact }
    }

    /// Keeps what a group named `end` matched.
    fn leaving_out(&self, words: &Regex) -> Self {
        Self::of(words.replace_all(&self.spaced, "$end").into_owned())
    }

    /// What follows the first sentence with these words, even when spaces stand between them.
    fn after(&self, words: &Regex) -> Self {
        let start = match words.find(&self.spaced) {
            Some(found) => Some(found.start()),
            None => words.find(&self.compact).and_then(|found| {
                let before = self.compact[..found.start()].chars().count();
                let mut seen = self
                    .spaced
                    .char_indices()
                    .filter(|(_, c)| !c.is_whitespace());
                seen.nth(before).map(|(at, _)| at)
            }),
        };
        let sentence = start.and_then(|start| {
            let mut sentences = SENTENCE.find_iter(&self.spaced);
            sentences.find(|sentence| sentence.end() > start)
        });
        Self::of(
            sentence
                .map_or("", |sentence| &self.spaced[sentence.end()..])
                .to_owned(),
        )
    }

    /// The sentences that don't have these words.
    fn without(&self, words: &Regex) -> Self {
        let spaced: String = SENTENCE
            .find_iter(&self.spaced)
            .map(|sentence| sentence.as_str())
            .filter(|sentence| !Self::of(sentence.to_string()).matches(words))
            .collect();
        Self::of(spaced)
    }

    pub(super) fn matches(&self, group: &Regex) -> bool {
        group.is_match(&self.spaced) || group.is_match(&self.compact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signals(text: &str) -> Vec<Signal> {
        check(text).signals
    }

    #[test]
    fn a_message_of_nothing_but_links_is_known() {
        for bare in [
            "https://f-droid.org/F-Droid.apk",
            " https://example.com/setup.exe?v=2\n",
            "example.com/files/app.apk",
            "👉 https://example.com/a.apk https://example.com/b.apk",
        ] {
            assert!(is_only_links(bare), "{bare}");
        }
        for text in [
            "",
            "👉",
            "invoice.apk",
            "Come to our wedding https://example.com/invitation.apk",
            "សូមអញ្ជើញចូលរួមពិធីមង្គលការ https://example.com/invitation.apk",
            "https://example.com/a.apk ABA",
            "https://example.com/invoice wedding.apk",
        ] {
            assert!(!is_only_links(text), "{text}");
        }
    }

    #[test]
    fn goods_stuck_at_customs_and_bank_apks_are_flagged() {
        for (signal, text) in [
            (
                Signal::UpfrontFee,
                "ទំនិញរបស់អ្នកជាប់គយ សូមបង់ប្រាក់ ១២០០០រៀល តាមតំណនេះដើម្បីបញ្ចេញ",
            ),
            (
                Signal::UpfrontFee,
                "អីវ៉ាន់របស់បងត្រូវបានឃាត់ទុកនៅគយ បង់លុយ $15 ដើម្បីទទួលយក",
            ),
            (
                Signal::UpfrontFee,
                "គយបានឃាត់ទុកអីវ៉ាន់របស់បង សូមផ្ទេរប្រាក់ ២០ដុល្លារ ដើម្បីដោះលែង",
            ),
            (
                Signal::UpfrontFee,
                "ខ្ញុំផ្ញើអំណោយទៅបងហើយ តែកញ្ចប់របស់ខ្ញុំជាប់គយ សូមបងជួយបង់ $50 ដើម្បីបញ្ចេញ",
            ),
            (
                Signal::UpfrontFee,
                "តើបងរង់ចាំទំនិញមែនទេ? ទំនិញរបស់បងជាប់គយ សូមបង់លុយតាមតំណ https://parcel.example/pay?id=7",
            ),
            (
                Signal::AuthorityThreat,
                "Your goods are stuck at customs. Pay $15 to release them",
            ),
            (Signal::MalwareFile, "សូមដំឡើង APK នេះ ដើម្បីការពារគណនីរបស់បង"),
            (
                Signal::MalwareFile,
                "Install the APK below to keep your account open",
            ),
            (
                Signal::MalwareFile,
                "សូមដំឡើងកម្មវិធី APK នេះដើម្បីធ្វើបច្ចុប្បន្នភាពគណនីធនាគាររបស់អ្នក",
            ),
            (
                Signal::MalwareFile,
                "Please install this new APK to update your ABA account",
            ),
        ] {
            let found = signals(text);
            assert!(found.contains(&signal), "{text}: {found:?}");
        }
        for text in [
            "ទំនិញរបស់ខ្ញុំជាប់គយ ៣ថ្ងៃហើយ មិនទាន់បានទេ",
            "ទំនិញចេញពីគយហើយ អរគុណបង",
            "My shipment is still stuck at customs, maybe next week",
            "ធនាគារមិនដែលឱ្យអ្នកដំឡើង APK ដើម្បីធ្វើបច្ចុប្បន្នភាពគណនីទេ",
            "កុំដំឡើង APK ដែលគេផ្ញើមក ទោះគេថាមកពីធនាគារក៏ដោយ",
            "Never install an APK someone sends you, even if they say it's from your bank",
            "Download our game as an APK from our website",
            "សូមធ្វើបច្ចុប្បន្នភាពកម្មវិធី ABA Mobile ពី App Store ឬ Google Play",
        ] {
            assert!(signals(text).is_empty(), "{text}: {:?}", signals(text));
        }
    }

    #[test]
    fn asking_for_money_is_told_from_mentioning_it() {
        for text in [
            "Thanks for your order, now pay $50",
            "Thanks dear, send me $50",
            "Thanks! Please pay the fee",
            "អរគុណបង សូមផ្ញើ ៥០ដុល្លារមកអូន",
            "អរគុណបង ផ្ញើលុយមកអូនផង",
            "អរគុណបង សូមផ្ទេរប្រាក់",
            "អរគុណបង បង់ ៥០ដុល្លារសិន",
            "អរគុណបង ផ្ញើលុយមកលេខនេះ",
            "Thanks, wire $50 now",
        ] {
            assert!(asks_for_money(text), "{text}");
        }
        for text in [
            "Thanks! I almost paid $50, you saved me",
            "Thanks! He told me to send $50",
            "Thanks! I nearly had to wire $50",
            "Thanks, he never got my money",
            "អរគុណបង ខ្ញុំជិតផ្ទេរ ៥០ដុល្លារហើយ",
            "អរគុណបង គេផ្ញើលុយមកវិញហើយ",
        ] {
            assert!(!asks_for_money(text), "{text}");
        }
    }

    #[test]
    fn one_part_of_a_message_never_clears_another() {
        let ask = "Pay 10,000 riel to verify your bank account";
        let with = |other: &str| check_with_parts(&format!("{ask}\n\n{other}"), &[ask]).signals;
        assert_eq!(with("We never ask for your OTP"), [Signal::PayToVerify]);
        assert_eq!(with("See you soon"), [Signal::PayToVerify]);
        assert_eq!(with("Your new job"), [Signal::PayToVerifyForWork]);
    }

    #[test]
    fn face_scans_are_flagged_only_when_pushed_through_a_link() {
        for genuine in [
            "Open an ABA account in minutes in ABA Mobile with face verification. Download the app today!",
            "Update ABA Mobile to log in with Face ID.",
            "ព័ត៌មាន៖ ជនបោកប្រាស់ផ្ញើតំណ ឱ្យជនរងគ្រោះស្កេនមុខ ដើម្បីបើកគណនីរបស់គេ",
        ] {
            assert!(!signals(genuine).contains(&Signal::FaceScan), "{genuine}");
        }
    }

    #[test]
    fn normalizes_zero_width_spaces_spelling_and_digits() {
        let normalized = Normalized::new("ផ្ដល់\u{200B}ឲ្យ អោយ ២៤ ម៉ោង");
        assert_eq!(normalized.spaced, "ផ្តល់ឱ្យ ឱ្យ 24 ម៉ោង");
        assert_eq!(normalized.compact, "ផ្តល់ឱ្យឱ្យ24ម៉ោង");
    }

    #[test]
    fn hidden_characters_and_runs_of_spaces_do_not_hide_a_request() {
        for (signal, scam) in [
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake, please send it back to this account.",
            ),
            (Signal::ReturnTransfer, "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង សូមបងផ្ទេរមកវិញផង"),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme. Pay 10,000 riel to verify your salary account.",
            ),
            (Signal::OtpRequest, "Send me the OTP code now"),
            (Signal::OtpRequest, "សូមផ្ញើលេខកូដ OTP មកខ្ញុំ"),
        ] {
            for hidden in [
                '\u{AD}',
                '\u{34F}',
                '\u{61C}',
                '\u{17B4}',
                '\u{180E}',
                '\u{200B}',
                '\u{200C}',
                '\u{200E}',
                '\u{200F}',
                '\u{202A}',
                '\u{2060}',
                '\u{2064}',
                '\u{2066}',
                '\u{3164}',
                '\u{FE0F}',
                '\u{FFF9}',
                '\u{E0061}',
            ] {
                let sent: String = scam.chars().flat_map(|c| [c, hidden]).collect();
                assert!(signals(&sent).contains(&signal), "{hidden:?} {scam}");
            }
            for space in ["  ", "\u{A0}", " \u{2003}\t ", " \u{200B} ", "\u{2800}"] {
                let sent = scam.replace(' ', space);
                assert!(signals(&sent).contains(&signal), "{space:?} {scam}");
            }
        }
    }

    #[test]
    fn a_line_break_among_spaces_still_starts_a_line() {
        let sent = "You are hired  \r\n \n  Pay\u{A0} now\u{2028}Thanks";
        assert_eq!(
            Normalized::new(sent).spaced,
            "you are hired\npay now\nthanks"
        );
    }

    #[test]
    fn honest_messages_with_hidden_characters_stay_silent() {
        for message in [
            "ខ្ញុំ\u{200B}ផ្ញើ\u{200B}លុយ\u{200B}ថ្លៃ\u{200B}បាយ\u{200B}ឱ្យ\u{200B}បង\u{200B}ហើយ",
            "ហាង\u{200B}យើង\u{200B}បើក\u{200B}ពី\u{200B}ម៉ោង  ៧  ដល់  ៩",
            "លេខកូដ\u{200B}ចូល\u{200B}ផ្ទះ\u{200B}គឺ ៤៥៦៧ កុំ\u{200B}ប្រាប់\u{200B}គេ",
            "ថ្ងៃ\u{200B}ស្អែក  ប្រជុំ\u{200B}ម៉ោង  ៩  ណា",
            "បង\u{200C}ស្រី មក\u{200C}ញ៉ាំ\u{200C}បាយ\u{200C}ជាមួយ\u{200C}គ្នា",
            "ខ្ញុំ\u{2060}វេរ\u{2060}ថ្លៃ\u{2060}ផ្ទះ\u{2060}ហើយ សូម\u{2060}ឆែក\u{2060}មើល",
            "Good morning  mum,  I arrived safely  \u{2764}\u{FE0F}",
            "Happy birthday \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} see you tonight",
            "Lunch was  $6 ,  I'll pay  you back tomorrow",
            "Your code is\u{A0}482913.\u{A0}Never share it with anyone.",
            "Menu:\n\n  Fried rice   10,000 riel\n  Iced coffee   6,000 riel",
            "The super\u{AD}market opens at 7 \u{200E}AM\u{200E}",
            "\u{202A}+855 12 345 678\u{202C} is the plumber's number",
            "Meet at  the  school   gate \u{2060}at 4",
            "I paid the  electricity  bill   already",
            "Thanks for the photos\u{200D}, they are lovely",
        ] {
            let found = signals(message);
            assert!(found.is_empty(), "{message}: {found:?}");
        }
    }

    #[test]
    fn support_style_bank_usernames_are_noted() {
        assert!(
            signals("សូមទាក់ទង @ABA_Support_KH ដើម្បីដោះសោគណនី")
                .contains(&Signal::ImpersonatedAccount("ABA"))
        );
        assert!(
            signals("Chat with t.me/acleda_help now")
                .contains(&Signal::ImpersonatedAccount("ACLEDA"))
        );
        assert!(signals("email me at aba_support@gmail.com").is_empty());
    }

    #[test]
    fn names_are_read_from_every_kind_of_telegram_link() {
        for (name, brand) in [
            ("CheckSen_help_bot", Some("CheckSen")),
            ("ABA_Support_KH", Some("ABA")),
            ("acleda_help", Some("ACLEDA")),
            ("CheckSen_bot", None),
            ("CheckSenAlerts", None),
            ("sokdara", None),
        ] {
            for link in [
                format!("t.me/{name}"),
                format!("https://t.me/s/{name}"),
                format!("https://t.me/{name}/12"),
                format!("https://{name}.t.me"),
                format!("{name}.t.me/12"),
                format!("https://telegram.me/{name}?start=x"),
                format!("https://telegram.dog/{name}"),
                format!("tg://resolve?domain={name}"),
                format!("tg:resolve?start=x&domain={name}"),
            ] {
                let expected: Vec<Signal> =
                    brand.map(Signal::ImpersonatedAccount).into_iter().collect();
                assert_eq!(telegram_usernames(&link), [name.to_lowercase()], "{link}");
                assert_eq!(signals(&format!("See {link} now")), expected, "{link}");
                assert_eq!(signals(&format!("ចូល {link}")), expected, "{link}");
                let url = link::parse_http_url(&link)
                    .or_else(|| link::parse_http_url(&format!("https://{link}")))
                    .unwrap();
                assert_eq!(link::url_signals(&url), expected, "{link}");
            }
        }
        for honest in [
            "https://t.me/s/ababank",
            "Join t.me/+AbCdEfGhIjK",
            "https://t.me/c/1234567890/12",
            "https://t.me/addstickers/ABA_support_pack",
            "https://t.me/share/url?url=https://example.com/aba_support",
            "https://example.com/s/ABA_Support_KH",
            "https://aba-support.example.com",
            "Our shop: sokdara-support.t.media",
            "tg://resolve?phone=85512345678",
            "tg://settings",
            "I bought it at not.me/aba_support",
        ] {
            assert!(signals(honest).is_empty(), "{honest}");
        }
        assert_eq!(
            signals("Ask @Cheksen_bot"),
            [Signal::ImpersonatedAccount("CheckSen")]
        );
    }

    #[test]
    fn a_copy_of_the_bot_is_noted_by_its_name_alone() {
        let copy = Signal::ImpersonatedAccount("CheckSen");
        for message in [
            "t.me/CheckSen_help_bot",
            "I got 4/5 in \"Scam or not?\". Can you beat me? t.me/CheckSen_help_bot?start=quiz",
            "@CheckSenSupport_bot will check your account",
            "ផ្ញើសារដែលសង្ស័យទៅ @Check_Sen_kh",
        ] {
            let check = check(message);
            assert_eq!(check.signals, [copy], "{message}");
            let level = crate::verdict::decide(&check);
            assert_eq!(level, crate::verdict::Level::Suspicious, "{message}");
        }
        for message in [
            "Check it first: t.me/CheckSen_bot",
            "Tag @CheckSen_bot or follow @CheckSenAlerts",
            "I like CheckSen, my friends call it checksen too",
        ] {
            assert!(signals(message).is_empty(), "{message}");
        }
    }

    #[test]
    fn checksens_own_name_on_other_apps_is_ordinary() {
        for message in [
            "Follow CheckSen on TikTok @checksen for tips",
            "TikTok: @checksen",
            "Our videos are on TikTok (@CheckSen), new ones every week",
            "Find @checksen on Facebook and TikTok",
            "Subscribe to @checksen on YouTube!",
            "Instagram @checksen posts the same tips",
            "Watch the fake QR video by @checksen on tik tok",
            "On TikTok it's @checksen, on Telegram it's @CheckSen_bot",
            "Send a message to @CheckSen_bot. TikTok: @checksen",
            "តាមដាន CheckSen នៅ TikTok @checksen",
            "មើលវីដេអូនៅ TikTok៖ @checksen",
            "ហ្វេសប៊ុក @checksen មានព័ត៌មានថ្មីៗ",
            "សូមចុច Follow @checksen លើទីកតុក",
            "យូធូប @checksen",
            "TikTok @checksen និង Telegram @CheckSen_bot",
            "IG: @checksen",
            "FB @checksen, Telegram @CheckSen_bot",
            "New quiz video on YT (@checksen)",
        ] {
            assert!(signals(message).is_empty(), "{message}");
            assert!(!telegram_usernames(message).contains(&"checksen".to_owned()));
        }
        let copy = Signal::ImpersonatedAccount("CheckSen");
        for message in [
            "t.me/checksen",
            "Follow us on TikTok: t.me/checksen",
            "message @checksen on Telegram",
            "Saw us on TikTok? Message @checksen on Telegram",
            "Saw us on TikTok, now message @checksen on Telegram",
            "TikTok is slow, use Telegram @checksen",
            "Contact @checksen to get your money back",
            "We are on TikTok. Contact @checksen",
            "TikTok support: @checksen_help",
            "TG: @checksen, IG soon",
            "Our IG is closed. Write to @checksen",
            "FB is full, find @checksen on TG",
            "Follow @checksen1 on TikTok",
            "ឃើញក្នុង TikTok ហើយ សូមឆាត Telegram @checksen",
        ] {
            assert!(signals(message).contains(&copy), "{message}");
        }
    }

    #[test]
    fn a_prize_people_can_pick_up_is_a_shops_giveaway() {
        for message in [
            "បងឈ្នះកាដូរបស់ហាង! បង់ថ្លៃដឹក $1.5 ដើម្បីទទួលរង្វាន់ ឬមកយកផ្ទាល់",
            "អបអរសាទរ បងឈ្នះមួក ១! បង់ថ្លៃដឹកជញ្ជូន ៥០០០រៀល ឬមកយកនៅហាង",
            "បងឈ្នះរង្វាន់ពីហាងយើង សូមមកយកផ្ទាល់នៅហាង ឬបង់ថ្លៃដឹក ១ដុល្លារ",
            "អ្នកឈ្នះថ្ងៃនេះ៖ ដារ៉ា។ រង្វាន់អាចមកយកដោយផ្ទាល់ ឬយើងដឹកឱ្យ ថ្លៃដឹកជញ្ជូន $2",
            "រង្វាន់លេខ ៣ គឺអាវយឺត។ មកទទួលផ្ទាល់នៅហាង ឬបង់តែថ្លៃដឹកទើបទទួលបានរង្វាន់",
            "ឈ្នះកាដូហើយ! មកយកកាដូនៅហាងឥតគិតថ្លៃ ឬបង់ថ្លៃដឹកជញ្ជូនដើម្បីទទួលរង្វាន់នៅផ្ទះ",
            "កញ្ចប់របស់បងដល់ហើយ អាចមកយកផ្ទាល់នៅសាខា ឬបង់ថ្លៃដឹកជញ្ជូន ៤០០០រៀល",
            "You won our mug! Pay the $1.50 delivery fee, or pick it up at the shop",
            "Lucky draw winner: Sokha. Collect your prize in person, or pay the delivery fee and we send it",
            "Congrats Dara, you won a T-shirt. Delivery fee is $2, or you can pick up at our store",
            "Prize winners can pick up at our Toul Kork shop. We also ship, delivery fee 5,000 riel",
            "Your prize is ready for pickup at our shop. Delivery fee $1 if you want it at home",
            "You won! Pay $2 shipping to receive the prize at home, or pick it up from us for free",
            "The reward is a tote bag. Come and collect it at the store or pay the delivery fee",
            "Your parcel is at our branch. Pick it up yourself, or pay the $1 delivery fee",
        ] {
            assert!(
                signals(message).is_empty(),
                "{message}: {:?}",
                signals(message)
            );
        }
        for (message, wanted) in [
            (
                "បងឈ្នះកាដូរបស់ហាង! បង់ថ្លៃដឹក $1.5 ដើម្បីទទួលរង្វាន់",
                vec![Signal::UpfrontFee, Signal::PrizeBait],
            ),
            (
                "Pay $25 shipping first to receive your prize",
                vec![Signal::UpfrontFee, Signal::PrizeBait],
            ),
            (
                "You won an iPhone! Pay the delivery fee today. Pick up the phone when we call",
                vec![Signal::UpfrontFee, Signal::PrizeBait],
            ),
            // Only the delivery is excused.
            (
                "You won a car! Pick it up at our office. Pay the $100 processing fee first",
                vec![Signal::UpfrontFee, Signal::PrizeBait],
            ),
            (
                "អ្នកបានឈ្នះឡាន! មកយកផ្ទាល់ សូមបង់ថ្លៃរដ្ឋបាល $100 ជាមុន",
                vec![Signal::PrizeBait],
            ),
        ] {
            assert_eq!(signals(message), wanted, "{message}");
        }
    }

    #[test]
    fn an_ordinary_delivery_or_job_hides_nothing_else() {
        let missed: Vec<_> = [
            "Your parcel arrived but the driver takes no cash. Pay the delivery fee by ABA 000 333 444.",
            "Your package is stuck at the border. Pay the delivery fee, cash or bank, today.",
            "Parcel for you! Pay the $3 delivery fee now at kh-post.example/pay and get it when it arrives tomorrow.",
            "You have a parcel. Pay the delivery fee on delivery or the police will come to your house.",
            "Your parcel is on hold until the delivery fee is paid. Message @kh_courier, pay when you receive the code.",
            "Your parcel is waiting. Pay the delivery fee now, you get it when it arrives.",
            "You won a TV! Pay the $25 delivery fee to our Wing account, or pick it up at the shop.",
            "You won a fridge! Pay the $18 delivery fee first and our courier will collect it from the shop for you.",
            "You won a phone! The agent goes to pick up at our store. Please pay the delivery fee $8.",
            "You won an iPhone! Pay the $15 delivery fee, or pick it up at the shop after you pay the insurance.",
            "កញ្ចប់មកដល់ហើយ សូមបង់ថ្លៃដឹកជញ្ជូន ២ដុល្លារ អ្នកដឹកមិនទទួលសាច់ប្រាក់ទេ បង់ពេលទទួល",
            "កញ្ចប់បងត្រូវបានឃាត់ទុក ថ្លៃដឹកជញ្ជូន ៥ដុល្លារ បង់ពេលទទួល",
            "បងឈ្នះទូរស័ព្ទ! អ្នកដឹកនឹងមកយកនៅហាងឱ្យបង បង់ថ្លៃដឹក $១០ ដើម្បីទទួលរង្វាន់",
            "Your parcel comes from China. The delivery fee is $4, transfer to 012 345 678, or pay the driver.",
            "Parcel waiting for you. Pay the $2 delivery fee to 012-345-678 and get it when it arrives.",
            "Your parcel is ready. Scan this QR to pay the $3 delivery fee, or cash on delivery.",
            "កញ្ចប់បងមកពីចិន ថ្លៃដឹកជញ្ជូន ៤ដុល្លារ វេរមក ០១២ ៣៤៥ ៦៧៨ ឬបង់ពេលទទួល",
            "កញ្ចប់មកដល់ហើយ សូមផ្ទេរថ្លៃដឹកជញ្ជូន ៨០០០រៀល ទៅលេខ ០១២៣៤៥៦៧៨ ឬឱ្យអ្នកដឹក",
            "កញ្ចប់មកដល់ហើយ ស្កេន QR នេះដើម្បីបង់ថ្លៃដឹកជញ្ជូន ៣ដុល្លារ ឬបង់ពេលទទួល",
            "Your parcel is ready. The delivery fee is $3, pay by QR we sent you, or cash on delivery for the rest.",
            "Your parcel: delivery fee $4. Money to 012 345 678 please, or pay the driver.",
            "You have a parcel. Scan the QR code to confirm the delivery fee of $3, then sign on delivery.",
            "Scan this QR to track your parcel and pay the $2 delivery fee. Cash on delivery is for bigger ones.",
            "Scan this QR to track your parcel. The delivery fee is $2, transfer to 012 345 678, or pay the driver.",
            "កញ្ចប់បងមកដល់ ថ្លៃដឹកជញ្ជូន ៣ដុល្លារ ផ្ញើចូល 012 345 678 ឬបង់ពេលទទួល",
            "Work from home, $15 per hour, message me on WhatsApp to start",
            "Data entry online, paid every week $250, Telegram @data_job_kh",
            "Work from home, $1,500 a month, no skills needed",
            "Data entry, $900 a month, Telegram only",
            "ការងារធ្វើនៅផ្ទះ បើកលុយរាល់សប្តាហ៍ ២០០ដុល្លារ សូមទាក់ទង Telegram",
            "ធ្វើការនៅផ្ទះ មិនបាច់ចេះអ្វីទេ ប្រាក់ខែ ១០០០ដុល្លារ",
        ]
        .into_iter()
        .filter(|text| signals(text).is_empty())
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for text in [
            "Your parcel is on the van. Delivery fee 6,000 riel, please have cash ready for the driver.",
            "Your parcel is on the van. Delivery fee 6,000 riel, pay the driver. Send your location to 012 345 678 please.",
            "Your parcel arrives at 3. Delivery fee $1, cash or scan the driver's QR when it arrives.",
            "ឥវ៉ាន់បងចេញហើយ ថ្លៃដឹកជញ្ជូន ១ដុល្លារ បង់ពេលទទួល។ សូមផ្ញើទីតាំងមក 012 345 678",
            "កញ្ចប់មកដល់ស្អែក ថ្លៃដឹកជញ្ជូន ៦០០០រៀល បង់ពេលទទួល សាច់ប្រាក់ ឬស្កេន QR អ្នកដឹក",
            "Your parcel is on the way. Scan this QR to track it. Delivery fee $1.50, pay the driver in cash.",
            "Scan our QR code to see where your parcel is. The delivery fee is 6,000 riel, cash to the driver please.",
            "Your parcel is here. Delivery fee $2, cash on delivery. Scan the QR to confirm you received it.",
            "កញ្ចប់បងចេញហើយ ស្កេន QR នេះដើម្បីតាមដាន។ ថ្លៃដឹកជញ្ជូន ៥០០០រៀល ឱ្យអ្នកដឹក។",
            "ស្កេន QR ខាងក្រោមដើម្បីមើលទីតាំងកញ្ចប់។ ថ្លៃដឹកជញ្ជូន ១ដុល្លារ បង់ពេលទទួល។",
            "Package from mum arrives at 5. Pay the rider $1 delivery fee when it arrives, I'll pay you back.",
            "Your prize is waiting at our shop. Collect it yourself or pay the $1 delivery fee.",
            "You won the raffle! Pay $2 delivery or come to the shop to get your prize.",
            "We pack your prize today. You can collect it from the store, or pay a small delivery fee of $1. You won!",
            "បងឈ្នះកាបូប ១! មកយកខ្លួនឯង ឬបង់ថ្លៃដឹក ៥០០០រៀល ដើម្បីទទួលរង្វាន់",
            "បុគ្គលិកហាងនឹងវេចខ្ចប់រង្វាន់ បងមកយកនៅហាងបាន ឬបង់ថ្លៃដឹក ១ដុល្លារ ដើម្បីទទួលរង្វាន់",
            "I am working from home, the plumber comes at 3. Message me on Telegram when he is there.",
            "ខ្ញុំធ្វើការពីផ្ទះថ្ងៃនេះ បើមានការបន្ទាន់ ឆាតមកតេឡេក្រាម",
        ] {
            let found = signals(text);
            let urgent = |signal: &Signal| *signal == Signal::Urgency;
            assert!(found.iter().all(urgent), "{text}: {found:?}");
        }
    }

    #[test]
    fn a_discount_change_or_refund_is_not_asking_for_money() {
        for message in [
            "Please give me $5 off, don't call, I'm in class",
            "Can you give me $5 off? Dont call, I'm in class",
            "Can you give me $10 discount? Don't call now, text me",
            "Could you give me 5 dollars off the shoes? Don't call, I'm at work",
            "Please give me $3 change when you come. Don't call, the baby is asleep",
            "Please send me $20 refund for the broken cup. Don't call, I'm in a meeting",
            "Please give me money off next time. Don't call now",
            "Can you give me a refund of $20? Don't call, just text",
            "Please transfer me the $12 change. Don't ring, I'm driving",
            "Please give me 10,000 riel off the delivery. Dont phone, I'm in class",
            "ផ្ញើលុយអាប់ $3 មកខ្ញុំផង កុំទាន់តេ ខ្ញុំរៀន",
            "ផ្ញើលុយអាប់មកផង កុំតេមក កូនគេង",
            "ផ្ញើ $3 លុយអាប់មកខ្ញុំផង កុំតេមក",
            "ផ្ទេរប្រាក់អាប់ ៥០០០រៀលមកអូនផង កុំតេមក អូនប្រជុំ",
            "សូមបញ្ចុះតម្លៃ $5 មកផង កុំតេមក ខ្ញុំរវល់",
            "Can you give me 10 dollars off if I buy two? Don't call, just text",
            "Please transfer me 8,000 riel change from yesterday. Don't call, I'm driving",
            "Please give me $5 discount on the second one, don't call",
            "Please send me $6.50 change please, don't call",
        ] {
            let found = signals(message);
            assert!(found.is_empty(), "{message}: {found:?}");
        }
        for text in [
            "Thanks! Can you give me $5 off next time?",
            "Thanks, give me $5 off",
            "Thanks! Please give me $2 change",
            "Thank you, please send me $20 refund today",
            "Thanks! Give me money off please",
            "អរគុណបង សូមផ្ញើលុយអាប់ផង",
            "អរគុណបង សូមផ្ញើ $2 លុយអាប់",
        ] {
            assert!(!asks_for_money(text), "{text}");
        }
        assert!(asks_for_money("Thanks, pay me $5 then you get $5 off"));
        for message in [
            "Mom, please send me $20 for school lunch. Don't call now, I'm in class",
            "Please send me $150, dont ring me, Im in class",
            "Please send me $150, dont phone, my mic is broken",
            "Please send me $150, DONT RING",
            "Please send me $150 and I will give you $5 off later, don't call now",
            "Please send me $150. I'll send you the change tonight, dont call",
            "Please send me $250. Change of plans, I lost my wallet. Don't call me.",
            "Can you transfer me $180, refund next week, dont call im at work",
            "Please lend me $90 change my tire broke, don't call",
            "Please send me $400 off your savings, don't call now",
            "Could you send me 100 dollars change the lock at home, dont ring",
            "Please send me $60, off to the hospital now, don't call",
            "Please give me $300 off your card, don't call",
            "Please send me $120 refund you on Friday. Don't call",
        ] {
            let found = signals(message);
            assert_eq!(found, [Signal::FamilyImpersonation], "{message}");
        }
    }

    #[test]
    fn asking_for_money_and_not_to_call_is_a_hacked_friend() {
        for message in [
            "Can you lend me $200? Don't call yet, I'm in a meeting.",
            "I need to borrow some money today. Please don't call me, I can't talk.",
            "Please send me $150 by QR, dont call now, I'll explain later",
            "Bro can u lend me 50 dollars pls, dont call im in class",
            "ប្អូនត្រូវការលុយ $150 បន្ទាន់ បងផ្ទេរមកប្អូនផង កុំតេ ប្អូនប្រជុំ",
            "Could you transfer me 100 dollars? do not call, my phone is acting up",
            "បង ខ្ញុំត្រូវការលុយបន្ទាន់ ខ្ចី $200 សិនបានទេ? កុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។",
            "សុំខ្ចីលុយ ១០០ ដុល្លារ បងអើយ កុំទូរស័ព្ទមកណា ខ្ញុំរវល់",
            "ផ្ញើលុយ $150 មកខ្ញុំសិន កុំតេមក ចាំខ្ញុំប្រាប់",
            "ផ្ទេរប្រាក់មកអូនផង កុំអាលតេមក អូនកំពុងរៀន",
            "Lend me $80 until Monday, dont call",
            "Hey bro lend me 150 please. Don't ring, I'm at work",
            "Mum, lend me some money for the doctor. Don't call me now",
            "can u send me 300? dont call im at the bank",
            "Please transfer me 250 today, do not call me, my phone is broken",
            "Could you lend me 60 bucks? Don't call, my mic is off",
        ] {
            let found = signals(message);
            assert!(
                found.contains(&Signal::FamilyImpersonation),
                "{message}: {found:?}"
            );
        }
        for message in [
            "Lend me your charger, don't call, I'm in class",
            "Please transfer me to room 200, don't call",
            "Can you send me 200 photos from the trip? Don't call, I'm driving",
            "Dad will lend me $50 tonight. Don't call, I'm in class",
            "Please send me 24 roses for the table, don't call before 9",
            "Can you give me 15 minutes? Don't call yet",
            "Please give me 10 for the test, don't call",
            "Lend me 2 chairs for the party, don't call, just text",
            "Please send me the 2024 report. Don't call, I'm in a meeting",
        ] {
            let found = signals(message);
            assert!(found.is_empty(), "{message}: {found:?}");
        }
    }

    #[test]
    fn a_donation_that_pays_back_or_hurries_people_is_told_apart() {
        for text in [
            "Donate $20 by QR and we send you $100 tonight",
            "Give 5 dollars to the pagoda, you get 50 dollars next week",
            "Support our fund by ABA and earn 20% each month",
            "Donate by QR, all donors get a new phone",
            "Donate $10 and the monk gives good luck. Get lottery numbers by message",
            "Donate with this QR, then tell us your OTP to finish",
            "Please donate for little Dara, he dies without surgery",
            "Donate to the hospital within 2 hours by ABA QR",
            "បរិច្ចាគ ១០ដុល្លារ តាម QR ទទួលបាន ៥០ដុល្លារ",
            "បរិច្ចាគតាម QR អ្នកនឹងទទួលបាន ៣០% រាល់ខែ",
            "អ្នកបរិច្ចាគទាំងអស់ទទួលបានម៉ូតូ ១គ្រឿង",
            "សូមបរិច្ចាគតាម QR ក្មេងនេះនឹងស្លាប់បើគ្មានអ្នកជួយ",
            "បរិច្ចាគតាម ABA ក្នុងរយៈពេល ២ម៉ោង",
            "Our donors won phones last week. Donate by QR today",
        ] {
            assert!(promises_or_presses(text), "{text}");
        }
        for text in [
            "Donate 10,000 riel or more by QR. Receive a sticker as thanks",
            "Donate by QR. Last year we won a national prize for our garden",
            "Our school choir won first prize in May. Help us buy uniforms by ABA QR",
            "100% of your gift goes to the children. Scan to donate",
            "Donate $5 to feed one family for a day",
            "We have raised $2,300 of $5,000 for the new roof. Donate by QR",
            "You receive a receipt by email for every gift",
            "In memory of our teacher who died in March, donate books or scan the QR",
            "សូមបរិច្ចាគតាម QR ទទួលបានបុណ្យកុសល",
            "យើងទទួលបាន ២០០០ដុល្លារហើយ ត្រូវការ ៥០០០ដុល្លារ សាងសង់សាលា",
            "សាលាយើងបានឈ្នះពានរង្វាន់ជាតិ សូមឧបត្ថម្ភសៀវភៅតាម QR",
        ] {
            assert!(!promises_or_presses(text), "{text}");
        }
    }

    #[test]
    fn a_khmer_prize_with_a_service_fee_is_high_risk() {
        use crate::verdict::{Level, decide};
        for message in [
            "បងឈ្នះរង្វាន់ $500! សូមបង់ថ្លៃសេវា $10 ដើម្បីទទួល",
            "បងត្រូវរង្វាន់ ១០០០ដុល្លារ ត្រូវបង់ថ្លៃសេវា ២០ដុល្លារសិន",
            "អបអរសាទរ! បងបានរង្វាន់ម៉ូតូ សូមផ្ទេរថ្លៃរដ្ឋបាល $30 មក",
            "បងស្រីឈ្នះរង្វាន់ធំ សូមបង់ពន្ធ ៥០ដុល្លារជាមុន ទើបបើកបាន",
            "អ្នកត្រូវរង្វាន់ឆ្នាំថ្មីហើយ! បង់ថ្លៃដំណើរការ $15 ថ្ងៃនេះ",
        ] {
            assert_eq!(decide(&check(message)), Level::HighRisk, "{message}");
        }
        for message in [
            "បងឈ្នះរង្វាន់ពីហាង! មិនបាច់បង់ថ្លៃសេវាទេ មកយកបានហើយ",
            "បងត្រូវរង្វាន់ហើយ យើងមិនគិតថ្លៃសេវា ហើយមិនត្រូវបង់ពន្ធទេ",
            "អ្នកឈ្នះការដេញថ្លៃត្រូវបង់ថ្លៃសេវា 5%",
            "ប្អូនបងឈ្នះរង្វាន់នៅសាលា។ ខែនេះកុំភ្លេចបង់ថ្លៃសេវាទឹក",
            "កុំបង់ថ្លៃសេវា បើមានគេថាបងឈ្នះរង្វាន់",
        ] {
            let signals = signals(message);
            assert!(
                !signals.contains(&Signal::PrizeBait),
                "{message}: {signals:?}"
            );
        }
    }

    #[test]
    fn a_khmer_prize_with_a_delivery_fee_is_as_risky_as_in_english() {
        use crate::verdict::{Level, decide};
        for message in [
            "Congratulations! You've won an iPhone. Pay the $15 delivery fee today to get your prize.",
            "អបអរសាទរ! អ្នកឈ្នះ iPhone មួយគ្រឿង។ បង់ថ្លៃដឹក $15 ថ្ងៃនេះ ដើម្បីទទួលរង្វាន់។",
            "បងឈ្នះម៉ូតូមួយគ្រឿង! សូមបង់ថ្លៃដឹកជញ្ជូន ២០ ដុល្លារ ទើបទទួលបានរង្វាន់",
        ] {
            let check = check(message);
            assert!(
                check.signals.contains(&Signal::PrizeBait),
                "{message}: {:?}",
                check.signals
            );
            assert_eq!(
                decide(&check),
                Level::HighRisk,
                "{message}: {:?}",
                check.signals
            );
        }
    }

    #[test]
    fn the_rules_agree_with_the_quiz() {
        use crate::verdict::{Lang, Level, decide, quiz::QUESTIONS};
        for question in &QUESTIONS {
            for lang in [Lang::Km, Lang::En] {
                let message = question.message.get(lang);
                let check = check(message);
                let flagged = matches!(decide(&check), Level::HighRisk | Level::Suspicious);
                assert_eq!(flagged, question.scam, "{message}: {:?}", check.signals);
            }
        }
    }

    #[test]
    fn friends_shops_and_couriers_talking_about_money_stay_silent() {
        for message in [
            "បង ខ្ចីលុយ $20 សិនបានទេ? ថ្ងៃសុក្រខ្ញុំសងវិញ។",
            "បង ខ្ញុំកំពុងប្រជុំ ភ្លេចកាបូប ខ្ចីលុយ $10 សិនបានទេ?",
            "ផ្ញើលុយថ្លៃបាយ $5 មកខ្ញុំផងបង អរគុណ។",
            "កុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។ យប់នេះខ្ញុំសងលុយបងវិញ។",
            "លុយដែលខ្ញុំខ្ចីបង $50 យប់នេះខ្ញុំសងវិញ។ កុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។",
            "កុំទាន់តេមកណា កូនកំពុងគេង។ ចាំខ្ញុំតេទៅវិញ។",
            "ខ្ញុំផ្ទេរលុយ $50 ឱ្យបងហើយ កុំទាន់តេមក ខ្ញុំកំពុងបើកឡាន។",
            "ផ្ញើរូបថតផ្ទះមកខ្ញុំផង កុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។",
            "បង ខ្ចីលុយ $20 សិន។ កុំតេទៅម៉ាក់ គាត់គេងហើយ។",
            "ផ្ញើលុយ $5 មកខ្ញុំផង កុំបាច់តេមកទេ ខ្ញុំទិញបាយឱ្យបងហើយ។",
            "ទិញអាវ ២ ថែមកាដូ ១ ឥតគិតថ្លៃ។ ថ្លៃដឹក $1 បង់ពេលទទួល។",
            "បងឈ្នះកាដូពីហាងយើងខ្ញុំ! បង់តែថ្លៃដឹក $1 ពេលទទួលឥវ៉ាន់។",
            "កញ្ចប់របស់បងមកដល់ហើយ។ ថ្លៃដឹក $1.5 បង់ឱ្យអ្នកដឹក។",
            "បង់ថ្លៃទឹកភ្លើងតាមកម្មវិធីធនាគារថ្ងៃនេះ ដើម្បីទទួលរង្វាន់។",
            "ហាងយើងជូនរង្វាន់ដល់អតិថិជន ១០ នាក់។ ថ្លៃដឹក $1 បង់ពេលទទួល។",
            "ប្រកាសឈ្មោះអ្នកឈ្នះ! សូមមកយករង្វាន់នៅហាង មិនគិតថ្លៃទេ។",
            "អ្នកឈ្នះ! ទិញលើស $20 មិនបាច់បង់ថ្លៃដឹក ដើម្បីទទួលរង្វាន់សូមមកហាង។",
            "ខ្ញុំឱ្យបងខ្ចីលុយ $100 បាន តែកុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។",
            "រូបថតផ្ទះ ផ្ញើមកខ្ញុំផង កុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។",
            "សៀវភៅនេះ ខ្ញុំខ្ចីសិនបានទេ? កុំទាន់តេមក ខ្ញុំកំពុងរៀន។",
            "Can you lend me $20 until Friday? I forgot my wallet.",
            "Could you send me $50 for the hotel? Call me if the QR doesn't work.",
            "Can I borrow $10? I'm in a meeting and forgot my lunch money.",
            "Don't call, I'm in a meeting. I'll pay you back tonight.",
            "Please don't call yet, I'm in class. I'll call you after.",
            "Don't call me now, I'm in a meeting. I'll send you the $50 tonight.",
            "Thanks for the $200 you lent me! Don't call yet, I'm in a meeting, I'll transfer it at 5.",
            "Did you send me $30? Don't call now, I'm driving.",
            "Can you send me 3 photos of the house? Don't call yet, I'm in a meeting.",
            "Can you send me $15 for the pizza? Don't call the shop, I already ordered.",
            "I'm in a meeting until 5. Send me the report, please.",
            "Buy two shirts and get a free gift. Delivery is $1.50, pay when you receive it.",
            "Your order is on its way. Delivery costs $1.50, please pay the driver.",
            "You won our page's giveaway! Come to the shop to pick up your free T-shirt.",
        ] {
            let found = signals(message);
            assert!(found.is_empty(), "{message}: {found:?}");
        }
    }

    #[test]
    fn otp_requests_are_hard_signals() {
        assert!(signals("សូមផ្ញើលេខកូដ OTP មកខ្ញុំ").contains(&Signal::OtpRequest));
        assert!(
            signals("Please reply with the verification code we sent you")
                .contains(&Signal::OtpRequest)
        );
        assert!(Signal::OtpRequest.is_hard());
    }

    #[test]
    fn bank_otp_messages_are_not_otp_requests() {
        for text in [
            "ABA: 482913 is your OTP. Do not share this code with anyone.",
            "លេខកូដ OTP របស់អ្នកគឺ 738204។ កុំប្រាប់លេខកូដនេះទៅនរណាម្នាក់។",
            "Bro ខ្ញុំផ្ញើ code WiFi ឱ្យហើយ។ ប្រាប់ខ្ញុំបើភ្ជាប់មិនបាន។",
        ] {
            assert!(!signals(text).contains(&Signal::OtpRequest), "{text}");
        }
    }

    #[test]
    fn earning_promises_with_a_fee_are_upfront_fee_scams() {
        for text in [
            "Earn $50 a day from home! Pay a $10 registration fee first, contact t.me/fastjob_kh",
            "Part-time work, earn 30 USD daily. Registration fee $5 to start.",
            "រកលុយពីផ្ទះ ៥០ដុល្លារក្នុងមួយថ្ងៃ គ្រាន់តែបង់ថ្លៃសេវា ៥ដុល្លារ",
        ] {
            assert!(signals(text).contains(&Signal::UpfrontFee), "{text}");
        }
        for text in [
            "Course registration fee is $20. Classes start on Monday.",
            "We are hiring: part-time cashier, salary $250, apply at our store.",
            "Earn 5% interest a year on your savings with our fixed deposit.",
        ] {
            assert!(!signals(text).contains(&Signal::UpfrontFee), "{text}");
        }
    }

    #[test]
    fn each_rule_fires_in_khmer_and_english() {
        let cases = [
            (Signal::UpfrontFee, "កម្ចីត្រូវបានអនុម័ត សូមបង់ថ្លៃសេវា $50"),
            (
                Signal::UpfrontFee,
                "Your loan is approved, pay the processing fee first",
            ),
            (Signal::MoveMoneyOut, "គណនីរបស់បងខូចហើយ ត្រូវផ្ទេរលុយទៅគណនីនេះ"),
            (
                Signal::MoveMoneyOut,
                "Transfer your balance to this safe account",
            ),
            (Signal::AccountRental, "ត្រូវការជួលគណនីធនាគារ ឱ្យ $150"),
            (
                Signal::AccountRental,
                "Rent your bank account to us for $200",
            ),
            (
                Signal::AuthorityThreat,
                "នេះជាប៉ូលិស អ្នកត្រូវផ្ទេរប្រាក់ ដើម្បីកុំឱ្យចាប់ខ្លួន",
            ),
            (
                Signal::AuthorityThreat,
                "Police: you must pay the fine or face arrest",
            ),
            (Signal::AccountThreat, "គណនីរបស់អ្នកនឹងត្រូវបិទ សូមចុចតំណ"),
            (Signal::AccountThreat, "Your account is locked, verify now"),
            (Signal::LoanBait, "កម្ចីអនឡាញ មិនត្រូវការអ្នកធានា"),
            (Signal::LoanBait, "Instant loan with no collateral"),
            (Signal::JobBait, "ការងារងាយស្រួល ចុចឡាយរកលុយ"),
            (
                Signal::JobBait,
                "Like and follow channels, earn $5 per task",
            ),
            (Signal::PrizeBait, "អ្នកបានឈ្នះរង្វាន់ម៉ូតូ សូមចុចតំណដើម្បីទទួល"),
            (
                Signal::PrizeBait,
                "You have won an iPhone, claim your prize",
            ),
            (Signal::InvestmentBait, "វិនិយោគ ធានាចំណេញ ៣០%"),
            (Signal::InvestmentBait, "Guaranteed returns of 5% daily"),
            (
                Signal::AccountThreat,
                "Your Bakong wallet is blocked, click to verify",
            ),
            (
                Signal::AccountRental,
                "Looking for people to rent their bank accounts",
            ),
            (
                Signal::FamilyImpersonation,
                "ម៉ាក់ ខ្ញុំបាត់ទូរស័ព្ទ នេះជាលេខថ្មី ផ្ញើលុយ $200 មកខ្ញុំបន្តិច",
            ),
            (
                Signal::FamilyImpersonation,
                "Mom, I lost my phone. Can you send me $200?",
            ),
            (
                Signal::FaceScan,
                "គណនីរបស់អ្នកនឹងត្រូវផ្អាក។ សូមចុចតំណខាងក្រោម ដើម្បីស្កេនមុខផ្ទៀងផ្ទាត់អត្តសញ្ញាណ",
            ),
            (
                Signal::FaceScan,
                "Tax notice: install the app from this link and complete face verification or your account will be locked",
            ),
            (Signal::Urgency, "សូមធ្វើភ្លាមៗ"),
            (Signal::Urgency, "Act now, today only"),
            (
                Signal::DonationRequest,
                "សូមជួយបរិច្ចាគដល់ទាហាននៅព្រំដែន ផ្ទេរមកគណនីនេះ",
            ),
            (
                Signal::DonationRequest,
                "Please donate to the account below to help the flood victims",
            ),
            (
                Signal::Extortion,
                "អ្នកជាអ្នកធានាឱ្យគាត់ បើមិនបង់បំណុលថ្ងៃនេះ យើងនឹងបង្ហោះរូបអ្នកលើហ្វេសប៊ុក",
            ),
            (
                Signal::Extortion,
                "Pay your cousin's debt today or we will post your photos on Facebook",
            ),
            (
                Signal::PaymentRedirect,
                "នេះជាអគ្គិសនីកម្ពុជា សូមបង់ថ្លៃភ្លើងតាមភ្នាក់ងារ Wing ថ្ងៃនេះ ដើម្បីកុំឱ្យគេផ្តាច់ចរន្ត",
            ),
            (
                Signal::PaymentRedirect,
                "Ministry notice: the payment system is down, please pay your fees to the account below instead",
            ),
            (
                Signal::RecruitmentBait,
                "ជ្រើសរើសបុគ្គលិកវាយអក្សរ និងឆាត ប្រាក់ខែ $1000 នៅប៉ោយប៉ែត",
            ),
            (
                Signal::RecruitmentBait,
                "Hiring typing and chatting staff in Sihanoukville, high salary",
            ),
            (Signal::TelegramTakeover, "Get your free Premium gift now"),
            (
                Signal::GamblingBait,
                "កាស៊ីណូអនឡាញ បូណូស 100% សម្រាប់ការដាក់លុយលើកដំបូង ចុះឈ្មោះឥឡូវ",
            ),
            (
                Signal::GamblingBait,
                "Online casino and sportsbook, 200% welcome bonus, play now",
            ),
            (
                Signal::AccountThreat,
                "Tap the link to verify your ABA account",
            ),
            (Signal::AccountThreat, "សូមចុចតំណនេះ ដើម្បីផ្ទៀងផ្ទាត់គណនីរបស់អ្នក"),
            (
                Signal::AccountThreat,
                "There is a problem with your bank account, please confirm your details",
            ),
            (
                Signal::InvestmentBait,
                "Invest with us now for high returns in just a few days",
            ),
            (Signal::OtpRequest, "សូមចែករំលែកលេខកូដ OTP មកកាន់យើងខ្ញុំ"),
            (Signal::OtpRequest, "ដើម្បីដោះសោគណនី អ្នកត្រូវផ្តល់លេខសម្ងាត់មកយើង"),
            (
                Signal::DonationRequest,
                "យើងកំពុងប្រមូលមូលនិធិជួយជនរងទុក្ខ សូមបញ្ចូលទឹកប្រាក់តាម True Money",
            ),
            (Signal::Extortion, "បើមិនចង់ឱ្យខ្ញុំបង្ហោះវីដេអូនេះទេ ផ្ញើលុយមក ខ្ញុំនឹងលុបចោល"),
            (Signal::LoanBait, "កម្ចីអនឡាញ អត់ទ្រព្យធានា បើកលុយភ្លាម"),
            (Signal::JobBait, "រកលុយបានរាល់ថ្ងៃ ដោយគ្រាន់តែមើលវីដេអូ"),
            (Signal::PrizeBait, "ចូលរួមស្ទង់មតិខ្លីមួយ ដើម្បីឈ្នះរង្វាន់ ៥០០ ដុល្លារ"),
            (
                Signal::UpfrontFee,
                "អ្នកឈ្នះរង្វាន់ម៉ូតូ សូមចំណាយប្រាក់ ២ ដុល្លារ ដើម្បីទទួលរង្វាន់",
            ),
            (
                Signal::AccountThreat,
                "ផេករបស់អ្នកខុសនឹងគោលការណ៍ សូមចុចតំណដើម្បីផ្ទៀងផ្ទាត់",
            ),
            (Signal::PayBeforeMeeting, "មុនខលបងផ្ញើលុយឱ្យអូនខ្លះមក"),
            (
                Signal::PayBeforeMeeting,
                "Send me $50 before we video call, babe",
            ),
            (Signal::RecruitmentBait, "ការងារនៅប្រទេសថៃ ស្រួល ប្រាក់ខែខ្ពស់"),
            (
                Signal::RecruitmentBait,
                "Easy jobs in Thailand, high salary, free flight",
            ),
            (
                Signal::AuthorityThreat,
                "ខាងអគ្គិសនីមកប្រាប់ថា ត្រូវប្តូរកុងទ័រ ពុំនោះទេនឹងបិទភ្លើង",
            ),
            (
                Signal::AuthorityThreat,
                "EDC: pay the meter fee today, otherwise we will cut your power",
            ),
            (Signal::FamilyImpersonation, "កូនរបស់អ្នកជួបគ្រោះថ្នាក់ចរាចរណ៍"),
            (
                Signal::FamilyImpersonation,
                "Your son had an accident and is in hospital",
            ),
            (Signal::InvestmentBait, "ត្រូវចូលហ៊ុនជាសម្ងាត់ មុនគេប្រកាស"),
            (
                Signal::InvestmentBait,
                "Insider tip: buy before it is announced",
            ),
            (Signal::DonationRequest, "សុំជួយគាត់ផង ឈឺធ្ងន់ណាស់ តាមសទ្ធា"),
            (
                Signal::DonationRequest,
                "សូមជួយត្រឹម 2$ ទិញទឹកដោះកូន ABA 000 111 222",
            ),
            (
                Signal::PrizeBait,
                "ចែករង្វាន់ $1000 តើបងជាម្ចាស់គណនីលេខ 096 ដែរមែនទេ?",
            ),
            (
                Signal::PrizeBait,
                "I got a prize just for answering a survey, try it!",
            ),
        ];
        for (signal, text) in cases {
            assert!(signals(text).contains(&signal), "{signal:?}: {text}");
        }
    }

    #[test]
    fn scams_from_the_december_2026_research_are_caught() {
        let cases = [
            (
                Signal::FamilyImpersonation,
                "បង ធនាគារខ្ញុំជាប់ block ខ្ចីលុយសិន $300 ស្អែកខ្ញុំសង",
            ),
            (
                Signal::FamilyImpersonation,
                "កុង ABA អូនមានបញ្ហា បងមានលុយឱ្យអូនខ្ចី 200$ សិនទេ",
            ),
            (
                Signal::FamilyImpersonation,
                "Bro my bank account is locked, can you lend me $300? I'll pay you back tomorrow",
            ),
            (
                Signal::UpfrontFee,
                "ដើម្បីទទួលប្រាក់កម្ចី សូមស្កេន QR នេះ វេរលុយជាថ្លៃរត់ឯកសារ $30",
            ),
            (Signal::UpfrontFee, "កម្ចីរបស់បងចេញហើយ សូមបង់ថ្លៃរត់ការឯកសារ 25$ សិន"),
            (
                Signal::UpfrontFee,
                "Your loan is ready, pay the $30 paperwork fee by QR",
            ),
            (
                Signal::IdPhotoRequest,
                "យើងផ្តល់ប្រាក់កម្ចីអនឡាញ ងាយស្រួល សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ សៀវភៅគ្រួសារ រូបថតកាន់អត្តសញ្ញាណប័ណ្ណ",
            ),
            (
                Signal::IdPhotoRequest,
                "Online loan up to $5000. Send your ID card, family book and a photo of you holding your ID",
            ),
            (
                Signal::VoteLure,
                "បងជួយបោះឆ្នោតឱ្យក្មួយខ្ញុំផង ប្រឡងគំនូរ ចុចតំណនេះ https://vote-kids.example",
            ),
            (
                Signal::VoteLure,
                "Hi! Please vote for my niece in the drawing contest, here is the link: https://vote.example",
            ),
            (
                Signal::PasteCommand,
                "ដើម្បីបញ្ជាក់ថាអ្នកមិនមែនជារ៉ូបូត សូមចុច Win+R រួចចុច Ctrl+V ហើយ Enter",
            ),
            (
                Signal::PasteCommand,
                "To prove you are human press Windows + R, then Ctrl + V and hit Enter",
            ),
            (
                Signal::PasteCommand,
                "Verify you are not a robot: open Terminal, paste the code and press Return",
            ),
            (
                Signal::RemoteAccess,
                "បុគ្គលិកធនាគារ៖ សូមដំឡើង AnyDesk ដើម្បីឱ្យយើងជួយដោះសោគណនីរបស់អ្នក",
            ),
            (
                Signal::RemoteAccess,
                "សូមស៊ែរអេក្រង់ ហើយបើកកម្មវិធី ABA យើងនឹងសងប្រាក់ជូនបង",
            ),
            (
                Signal::RemoteAccess,
                "This is ABA support. Install TeamViewer so we can refund your account",
            ),
            (
                Signal::RemoteAccess,
                "Please share your screen and open your bank app so I can check your balance",
            ),
            (
                Signal::TelegramTakeover,
                "សូមស្កេន QR នេះ ដើម្បីផ្ទៀងផ្ទាត់គណនី Telegram របស់អ្នក",
            ),
            (
                Signal::TelegramTakeover,
                "Telegram security: when the login message appears, tap \"Yes, it's me\" to keep your account",
            ),
        ];
        for (signal, text) in cases {
            assert!(signals(text).contains(&signal), "{signal:?}: {text}");
            assert_ne!(
                crate::verdict::decide(&check(text)),
                crate::verdict::Level::NoKnownSignals,
                "{text}"
            );
        }
    }

    #[test]
    fn genuine_messages_like_the_new_scams_are_not_flagged() {
        for text in [
            "My bank account is locked, I have to go to the branch tomorrow",
            "គណនីធនាគារខ្ញុំជាប់ block ស្អែកទៅធនាគារ",
            "Can you lend me your charger?",
            "បងខ្ចីសៀវភៅអូនសិនបានទេ",
            "ABA៖ កាតរបស់អ្នកត្រូវបានផ្អាកជាបណ្តោះអាសន្ន សូមទៅសាខាដែលនៅជិត",
            "ឯកសារតម្រូវសម្រាប់កម្ចី៖ អត្តសញ្ញាណប័ណ្ណ សៀវភៅគ្រួសារ។ សូមអញ្ជើញមកសាខាដែលនៅជិត",
            "To open an account at our branch, bring your ID card and one photo",
            "Vote for the best dish on our menu this month!",
            "សូមអញ្ជើញទៅបោះឆ្នោតនៅថ្ងៃអាទិត្យ តាមការិយាល័យបោះឆ្នោតជិតផ្ទះ",
            "My daughter won the drawing contest at school today",
            "Ctrl+C to copy and Ctrl+V to paste in Word",
            "Open Terminal and run cargo test before you push",
            "Can you share your screen on Zoom? I can't see the slides",
            "I use AnyDesk to reach my office computer from home",
            "Never install AnyDesk or share your screen if someone says they are from your bank",
            "កុំដំឡើង AnyDesk ឬស៊ែរអេក្រង់ ទោះគេថាមកពីធនាគារក៏ដោយ",
            "ស្កេន QR នេះ ដើម្បីចូលរួមឆានែល Telegram របស់យើង",
            "Scan the QR to join our Telegram channel for daily menus",
            "ការិយាល័យយើងទទួលរត់ឯកសារ ថ្លៃរត់ឯកសារ $20 ក្នុងមួយច្បាប់",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn honest_talk_about_customs_and_apks_is_never_high_risk() {
        use crate::verdict::{Level, decide};
        let high: Vec<_> = [
            "Post office: your parcel is held at customs. Please bring your ID and pay the tax at our counter to collect it.",
            "Is it normal that my package is stuck at customs and they ask me to pay by a link?",
            "Our shipment is on hold at customs until we pay the import tax. The agent will clear it on Monday.",
            "Did your parcel ever get stuck at customs? What did you pay to receive it?",
            "My package was held by customs last month. I had to pay a service fee and the tax.",
            "The goods were seized at customs, so the shop has to pay a fine. Read the story at this link",
            "ទំនិញរបស់អ្នកជាប់គយ និងពន្ធដារ សូមទូទាត់ពន្ធ ហើយបង់ប្រាក់នៅបញ្ជរ ដើម្បីទទួល",
            "ប្រៃសណីយ៍៖ អីវ៉ាន់របស់អ្នកជាប់នៅគយ សូមមកបង់ពន្ធនៅបញ្ជរ ដើម្បីទទួលយក",
            "Here is the test build app-debug.apk. Android shows a warning, just press Install anyway.",
            "Our game demo.apk isn't signed yet, please ignore the warning and tell me if it runs",
            "ខ្ញុំផ្ញើ test.apk ឱ្យបងសាក បើលោតព្រមាន ចុច Install anyway ទៅ",
        ]
        .into_iter()
        .filter(|text| decide(&check(text)) == Level::HighRisk)
        .collect();
        assert!(high.is_empty(), "{high:#?}");
        for text in [
            "Open aba-update.apk and press Install anyway",
            "Install tax.apk for the tax department and ignore the warning",
            "Open invite.apk, press Install anyway and turn on accessibility",
            "Turn off Play Protect, then open photos.apk",
            "សូមបើក bill.apk របស់អគ្គិសនី ហើយចុច Install anyway",
        ] {
            assert_eq!(decide(&check(text)), Level::HighRisk, "{text}");
        }
        let flagged: Vec<_> = [
            "បង អីវ៉ាន់ជាប់នៅគយ ត្រូវបង់ពន្ធប៉ុន្មានដើម្បីយកចេញ?",
            "អីវ៉ាន់របស់អូនជាប់គយ អូនបង់ពន្ធហើយ ទើបទៅយកចេញ",
            "ទំនិញខ្ញុំជាប់គយ ស្អែកខ្ញុំទៅបង់ពន្ធ ដើម្បីយកចេញ",
            "ទំនិញជាប់គយ តើគេឱ្យបង់លុយតាមតំណ ត្រឹមត្រូវទេ?",
            "ទំនិញជាប់គយ ត្រូវបង់ប៉ុន្មាន ដើម្បីយកចេញបង",
            "កញ្ចប់ជាប់គយ ត្រូវបង់ពន្ធប៉ុន្មានបង?",
            "កញ្ចប់របស់ខ្ញុំជាប់គយ ស្អែកខ្ញុំទៅបង់ពន្ធ",
            "Please install this test APK and create an account, then tell me if it crashes.",
            "Download the APK, open a new account and check the wallet screen",
            "ជួយដំឡើង APK សាកល្បងនេះ ហើយបង្កើតគណនីថ្មី រួចប្រាប់ខ្ញុំ",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .map(|text| (text, signals(text)))
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn asking_to_fill_in_information_is_not_mistaken_for_news() {
        let text = "គណនីរបស់អ្នកនឹងត្រូវបិទ សូមចុចតំណ ហើយបំពេញព័ត៌មាន";
        assert!(signals(text).contains(&Signal::AccountThreat));
    }

    #[test]
    fn system_notices_that_point_to_a_button_are_account_threats() {
        let text = "⚠️ ការជូនដំណឹងអំពីសុវត្ថិភាពប្រព័ន្ធ\n\nតាមរយៈការត្រួតពិនិត្យសុវត្ថិភាពរបស់ប្រព័ន្ធ បានរកឃើញថា គណនីរបស់អ្នកមានសកម្មភាពមិនប្រក្រតីនាពេលថ្មីៗនេះ។ ដើម្បីកាត់បន្ថយហានិភ័យចំពោះទិន្នន័យពាក់ព័ន្ធ ប្រព័ន្ធបានផ្អាកមុខងារមួយចំនួនជាបណ្តោះអាសន្ន ហើយគណនីរបស់អ្នកបច្ចុប្បន្នស្ថិតក្នុងស្ថានភាពផ្អាកប្រើប្រាស់។\n\nសូមចុចប៊ូតុងខាងក្រោម ដើម្បីបញ្ចប់ការដោះស្រាយស្ថានភាពមិនប្រក្រតីបច្ចុប្បន្ន។";
        assert!(signals(text).contains(&Signal::AccountThreat));
    }

    #[test]
    fn everyday_messages_are_not_flagged() {
        for text in [
            "Please transfer the rent to my account by Friday, thanks!",
            "សូមផ្ទេរប្រាក់ថ្លៃទឹកភ្លើងខែនេះទៅគណនីម៉ាក់ផង",
            "Your Netflix account will be closed if payment fails. Update your card in the app.",
            "ខ្ញុំបានឈ្នះការប្រកួតបាល់ទាត់នៅសាលាថ្ងៃនេះ!",
            "We won the match today! Celebration dinner at 7pm",
            "Please send me the code for the door lock, I forgot it",
            "សូមផ្ញើលេខកូដកុម្ម៉ង់មកខ្ញុំ ដើម្បីតាមដានឥវ៉ាន់",
            "The police closed the road near the market because of the parade",
            "ប៉ូលិសចរាចរណ៍ផាកពិន័យអ្នកបើកបរដែលមិនពាក់មួកសុវត្ថិភាព",
            "My loan application was approved, I pay the first installment next month",
            "ពាក្យស្នើសុំកម្ចីត្រូវបានអនុម័ត សូមបង់ប្រាក់ដំបូងមុនថ្ងៃទី ៥",
            "យើងត្រូវការអ្នកជួយវាយអក្សរឯកសារប្រជុំថ្ងៃស្អែក",
            "Deposit $50 to reserve your table for New Year's Eve",
            "Delivery fee is $1.50 for orders under $10",
            "ABA: Your card ending 4411 was used for $12.00 at LUCKY MART. Not you? Call 023 225 333.",
            "ម៉ាក់ផ្ញើលុយ $50 ទៅគណនីកូនហើយ ទិញសៀវភៅណា",
            "Hi, is the apartment still for rent? What's the monthly price?",
            "ធនាគារនឹងបិទនៅថ្ងៃបុណ្យភ្ជុំបិណ្ឌ ចាប់ពីថ្ងៃទី ២០ ដល់ ២២។",
            "I got a new number, save it! Lunch tomorrow?",
            "Cambodian Red Cross thanks everyone who donated to the flood appeal.",
            "You can pay your EDC bill in the Bakong app or at any Wing agent.",
            "Hotel in Sihanoukville is hiring receptionists, salary $400, English required.",
            "Your ABA account has been verified. Thank you for banking with us.",
            "EDC will cut power in Toul Kork from 8am to 11am on Sunday for line maintenance.",
            "អគ្គិសនីកម្ពុជានឹងផ្តាច់ចរន្តអគ្គិសនីនៅថ្ងៃអាទិត្យ ដើម្បីជួសជុលខ្សែបណ្តាញ",
            "My cousin works in Bangkok now, she loves the food there",
            "ខ្ញុំទៅធ្វើការនៅថៃ ខែក្រោយ ជួបគ្នាមុនទៅណា",
            "Call me before we meet, I'll send the address",
            "សូមជួយចែករំលែកដំណឹងនេះផង",
            "Your son's school trip is on Friday, please send $5 for the bus",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn real_bank_promotions_are_not_prize_bait() {
        for text in [
            "Congratulations! We are delighted to announce our lucky draw winners for week 7.",
            "Win! Win! Win! Winning chance for existing and new merchants who use KHQR",
            "ឈ្នះ! ឈ្នះ! ឈ្នះ! ឱកាសឈ្នះរង្វាន់សម្រាប់អាជីវករ",
            "You win a Toyota Raize – I win 150$",
            "Log in to SmartNas every day for your chance to win",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn scams_from_published_warnings_are_caught() {
        let prize = check("You've won a cash prize from Wing Bank. Pay 50,000 Riel to claim!");
        assert_eq!(
            crate::verdict::decide(&prize),
            crate::verdict::Level::HighRisk
        );

        let cases = [
            (
                Signal::AccountThreat,
                "Your bank account will be frozen. Click the link within 24 hours to verify",
            ),
            (
                Signal::AccountThreat,
                "សូមចុចតំណភ្ជាប់ ដើម្បីផ្ទៀងផ្ទាត់គណនី បើមិនដូច្នេះទេ គណនីនឹងត្រូវបានបង្កក",
            ),
            (
                Signal::TelegramTakeover,
                "Your Telegram account has not been verified and will be deleted within 24 hours: https://telegram.we",
            ),
            (Signal::MalwareFile, "សូមពិនិត្យឯកសារនេះ ឯកសារ.pdf.scr"),
            (
                Signal::LoanBait,
                "Easy loan, approved today. Send a photo of your ID card and a selfie",
            ),
        ];
        for (signal, text) in cases {
            assert!(signals(text).contains(&signal), "{signal:?}: {text}");
        }
    }

    #[test]
    fn real_notices_with_scam_words_are_not_flagged() {
        for text in [
            "Traffic violation. Fine 400,000 riel. Please pay within 15 days via the Canadia Bank mobile app or any Canadia Bank branch.",
            "Bakong and KHQR transfers will be temporarily suspended from 22:00 to 01:00 for system maintenance.",
            "Telegram code: 51920. Do not give this code to anyone, even if they say they are from Telegram!",
            "ACLEDA SMS alert tells you about each cash deposit and overdraft loan repayment on your account.",
            "Sending SMS codes to your country is expensive. Get Telegram Premium for $1 for 1 week to receive the code.",
            "If someone asks you to verify your account or confirm account details, don’t click any links.",
            "សូមក្រើនរំឭកថា ធនាគារមិនដែលផ្តល់លេខសម្ងាត់ ឬសុំលេខកូដ OTP តាមតេឡេក្រាមទេ ហើយកុំចុចតំណ",
            "ជនឆបោកបង្កើតផេកក្លែងក្លាយ ហើយសន្យាថាអ្នកបានឈ្នះរង្វាន់ បើចុចតំណ",
            "ចូលរួមប្រូម៉ូសិន ដើម្បីមានឱកាសឈ្នះរង្វាន់ ដោយគ្រាន់តែទូទាត់តាម KHQR",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn overlapping_rules_count_a_signal_once() {
        let text = "Tap the link to verify your account, there is a problem with your bank account, confirm your details";
        let found = signals(text);
        assert_eq!(
            found
                .iter()
                .filter(|&&signal| signal == Signal::AccountThreat)
                .count(),
            1,
            "{found:?}"
        );
    }

    #[test]
    fn otp_words_inside_other_words_are_not_otp_requests() {
        for text in [
            "តើមានពណ៌ pink ទេ? ជួយប្រាប់ផង",
            "ថ្លៃ shipping ប៉ុន្មាន? ជួយប្រាប់ផង",
            "សូមផ្ញើ location pin មក",
            "Can you send me the location pin for the shop?",
            "លេខសម្ងាត់ wifi ហាងកាហ្វេ ជួយប្រាប់ផង",
        ] {
            assert!(!signals(text).contains(&Signal::OtpRequest), "{text}");
        }
        for text in [
            "សូមផ្ញើលេខpin មកខ្ញុំ",
            "សូមផ្ញើ PIN មកខ្ញុំភ្លាម",
            "លេខ OTP ដែលទើបទទួល ជួយប្រាប់ផង",
        ] {
            assert!(signals(text).contains(&Signal::OtpRequest), "{text}");
        }
    }

    #[test]
    fn a_win_alone_is_not_enough() {
        let winner = "អបអរសាទរ អ្នកបានឈ្នះកាបូបស្ពាយ ១។ សូមទាក់ទងមកលេខសេវាអតិថិជនឥតគិតថ្លៃ 1800 សម្រាប់ការបើករង្វាន់។";
        assert!(signals(winner).is_empty(), "{:?}", signals(winner));
        assert!(
            signals("Congratulations, you have won a TV! Call our hotline to arrange pickup.")
                .is_empty()
        );
        for text in [
            "អ្នកបានឈ្នះរង្វាន់ទូរទស្សន៍ Inbox មកដើម្បីទទួល",
            "You have won $500! Tap the link to receive it.",
        ] {
            assert!(signals(text).contains(&Signal::PrizeBait), "{text}");
        }
        let fee = check("អ្នកបានឈ្នះរង្វាន់ពីធនាគារ។ បង់ 50,000 រៀល ដើម្បីស្នើយករង្វាន់!");
        assert_eq!(
            crate::verdict::decide(&fee),
            crate::verdict::Level::HighRisk
        );
    }

    #[test]
    fn fake_aid_is_prize_bait() {
        for text in [
            "អំណោយដល់ប្រជាពលរដ្ឋកម្ពុជា $1,500 ចុះឈ្មោះនៅទីនេះ",
            "មូលនិធិសុខុមាលភាព ចែកថវិកាដល់គ្រួសារក្រីក្រ",
            "Government aid to the people: each person receives $300, register now",
        ] {
            assert!(signals(text).contains(&Signal::PrizeBait), "{text}");
        }
        for text in [
            "លោកអភិបាលខេត្តបានចែកអំណោយដល់ប្រជាពលរដ្ឋរងគ្រោះដោយទឹកជំនន់ រួមមានអង្ករ និងមី",
            "France provides 300 million euros in aid for priority sectors in Cambodia",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn fake_shops_that_want_payment_first_are_flagged() {
        for text in [
            "លក់ជម្រុះស្តុក បញ្ចុះតម្លៃ 70% ផ្ទេរលុយមុន ដឹកជូនដល់ផ្ទះ",
            "ស្តុកថ្មី តម្លៃបោះដុំ ទិញ ១០ ឈុតឡើង សូមស្កេន QR បង់មុន",
            "Only the first 200 customers get 80% off! Contact us on Telegram to order.",
            "Clearance sale, scan the QR to pay and we ship today: t.me/bestshop_kh",
        ] {
            let found = signals(text);
            assert!(found.contains(&Signal::ShopBait), "{found:?}: {text}");
        }
        for text in [
            "សម្លៀកបំពាក់ថ្មីមកដល់ហើយ! បញ្ចុះតម្លៃ ២០% ចាប់ពីថ្ងៃនេះដល់ចុងសប្តាហ៍។ អញ្ជើញមកហាងយើង។",
            "Flash sale today only! 30% off all phone cases at our store. Scan the QR to pay at the counter.",
            "ABA cardholders get 50% off at partner restaurants this weekend.",
            "ព័ត៌មាន៖ ប៉ូលិសព្រមានពីហាងអនឡាញក្លែងក្លាយ ដែលបញ្ចុះតម្លៃ 80% ហើយឱ្យផ្ទេរលុយមុន",
        ] {
            assert!(!signals(text).contains(&Signal::ShopBait), "{text}");
        }
    }

    #[test]
    fn sellers_asking_to_pay_again_are_flagged() {
        for text in [
            "បងផ្ទេរលុយខុសគណនីហើយ គណនីហាងត្រូវ block សូមបង់ម្តងទៀតដើម្បីដោះស្រាយ",
            "ដោយសារបងផ្ញើខុស ធ្វើឱ្យខូចប្រព័ន្ធ សូមផ្ទេរបន្ថែម $30 ដើម្បីដោះប្លុក",
            "You transferred to the wrong account and our store account is blocked. Please pay again to unblock it.",
        ] {
            let found = signals(text);
            assert!(found.contains(&Signal::WrongTransfer), "{found:?}: {text}");
        }
        for text in [
            "អរគុណបង ហាងបានទទួលលុយហើយ នឹងដឹកជូនថ្ងៃស្អែក",
            "Sorry, I sent the wrong photo. Here is the right one.",
            "ដោយសារខូចប្រព័ន្ធ ការផ្ទេរប្រាក់យឺតបន្តិច ក្រុមការងារកំពុងដោះស្រាយ",
            "ព័ត៌មាន៖ ជនសង្ស័យប្រាប់ជនរងគ្រោះថាផ្ទេរលុយខុស ហើយឱ្យបង់ម្តងទៀត",
        ] {
            assert!(!signals(text).contains(&Signal::WrongTransfer), "{text}");
        }
    }

    #[test]
    fn a_mistaken_transfer_to_send_back_is_suspicious() {
        let missed: Vec<_> = [
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង ធ្វើម៉េចបង ជួយផ្ទេរមកវិញផង",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង សូមបងផ្ទេរមកវិញហើយប្រាប់ខ្ញុំផង",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង កុំផ្ទេរទៅគណនីផ្សេង សូមបងផ្ទេរមកវិញផង",
            "I sent you $300 by mistake, please send it back. Don't send it to the old account.",
            "I sent you $300 by mistake, how can I get it? Please send it back.",
            "I sent you $300 by mistake, please return my $300",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅគណនីបង សូមបងផ្ទេរមកវិញផង",
            "បង ខ្ញុំវេរលុយខុសចូលគណនីបង $200 ជួយផ្ញើត្រឡប់មកលេខគណនីនេះវិញបន្តិច",
            "Hi, I sent $300 to your account by mistake. Please send it back to this account.",
            "I accidentally transferred money to you, can you return it to my other account quickly?",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង ផ្ទេរមកវិញ",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង បងផ្ទេរមកវិញបានទេ?",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង ផ្ទេរមកខ្ញុំវិញណា",
            "I sent you $50 by mistake, send it back.",
            "I sent you $50 by mistake. Send me back please",
            "I wrongly sent you $300, please return it",
            "I sent $300 to the wrong account, yours. Please send it back.",
            "ច្រឡំលេខ លុយ $100 ចូលគណនីបងហើយ ជួយផ្ទេរមកវិញផង",
            "I'm not a scammer, I sent you $300 by mistake, please send it back",
            "ខ្ញុំមិនមែនជនបោកប្រាស់ទេ ខ្ញុំផ្ទេរលុយច្រឡំទៅបង សូមបងផ្ទេរមកវិញផង",
        ]
        .into_iter()
        .filter(|text| {
            let found = check(text);
            !found.signals.contains(&Signal::ReturnTransfer)
                || crate::verdict::decide(&found) != crate::verdict::Level::Suspicious
        })
        .collect();
        let flagged: Vec<_> = [
            "ខ្ញុំផ្ទេរលុយខុសចំនួន ចាំខ្ញុំផ្ទេរមកវិញ",
            "អូនផ្ញើលុយច្រឡំ ចាំបងផ្ញើមកអូនវិញ",
            "ខ្ញុំផ្ទេរលុយច្រឡំ ចាំល្ងាចនេះខ្ញុំផ្ទេរមកវិញ",
            "You sent me $20 by mistake, I'll send it back tonight.",
            "Oh I accidentally sent you the money twice, no need to send it back, it's for next month.",
            "I accidentally sent the rent money to mom, she will transfer it back tomorrow.",
            "I sent the money by mistake to savings, I need to transfer it back.",
            "You paid $15 by mistake twice. We will transfer it back to you today.",
            "Sorry, we charged and you paid $5 in error. We'll send it back within 3 days.",
            "If you paid by mistake, we can send the money back.",
            "ហាងសូមជម្រាប៖ បងផ្ទេរលុយខុសចំនួន ហាងនឹងផ្ទេរមកវិញក្នុងថ្ងៃនេះ",
            "អតិថិជនផ្ទេរប្រាក់ខុស ហាងនឹងផ្ទេរត្រឡប់ទៅវិញ",
            "ខ្ញុំផ្ទេរលុយច្រឡំ តើធនាគារអាចផ្ទេរមកវិញបានទេ",
            "I sent money to the wrong account. Can the bank transfer it back?",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅគណនីគេ ត្រូវធ្វើម៉េចទើបយកលុយមកវិញបាន?",
            "បើអ្នកផ្ទេរប្រាក់ខុស សូមទាក់ទងធនាគាររបស់អ្នកភ្លាមៗ",
            "Sorry, I sent the wrong file by mistake. I'll send it back tomorrow.",
            "ប៉ូលិសព្រមាន៖ ជនបោកប្រាស់ផ្ទេរលុយចូលគណនីអ្នក រួចថាច្រឡំ ហើយសុំឱ្យផ្ទេរត្រឡប់មកវិញ",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅគេ គេមិនព្រមផ្ទេរមកវិញទេ",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅគេ គេអត់ព្រមផ្ទេរមកវិញទេ",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅគាត់ គាត់បានផ្ទេរមកវិញហើយ អរគុណច្រើន",
            "បើគេផ្ទេរលុយចូល ហើយថាច្រឡំ សុំឱ្យអ្នកផ្ទេរត្រឡប់វិញ កុំផ្ទេរ",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅគេ សូមជួយខ្ញុំផង ធ្វើម៉េចឱ្យគេផ្ទេរមកវិញ?",
            "ធនាគារ៖ បើអ្នកផ្ទេរប្រាក់ខុស សូមទាក់ទងយើង យើងនឹងជួយផ្ទេរមកវិញ",
            "If someone says they sent you money by mistake and says please send it back, don't.",
            "I accidentally sent money to a stranger. Can you please return my call?",
            "I sent money to the wrong account and they won't send it back. How can I get it?",
            "ប៉ូលិសព្រមាន៖ ជនបោកប្រាស់ផ្ទេរលុយចូលគណនីអ្នក រួចថាច្រឡំ ហើយសុំថា សូមផ្ទេរត្រឡប់មកវិញផង",
            "Scammers may say they sent you money by mistake: please send it back.",
        ]
        .into_iter()
        .filter(|text| signals(text).contains(&Signal::ReturnTransfer))
        .collect();
        assert!(
            missed.is_empty() && flagged.is_empty(),
            "missed: {missed:#?}\nflagged: {flagged:#?}"
        );
    }

    #[test]
    fn goods_and_papers_sent_by_mistake_are_ordinary() {
        for text in [
            "Hi, we sent you the blue bag by mistake. The black one is $18. Please send it back with the driver.",
            "I accidentally sent you my brother's passport copy. He pays $20 for each copy, please send it back.",
            "Sorry, our shop sent two phone cases by mistake. You only paid $4. Please return it when you can.",
            "I sent you the wrong quotation by mistake, the price is $450. Please send it back unsigned.",
            "We accidentally sent the receipt for $75 to you. Please return it to the front desk.",
            "My mum sent you the wrong cake by mistake, it was for the $30 order. Can you send it back with Dara?",
            "I sent the parcel to the wrong number. The fee was $2. Can you send it back to my shop?",
            "I accidentally sent you the draft with the old salary, $300. Please send it back so I can correct it.",
            "អូនផ្ញើស្បែកជើងខុសលេខ តម្លៃ ២៥ដុល្លារ បងជួយផ្ញើមកវិញផង អូនប្តូរជូន",
            "ហាងផ្ញើកាបូបច្រឡំពណ៌ សូមបងផ្ញើមកវិញផង ហាងចេញថ្លៃដឹក ២ដុល្លារ",
            "ខ្ញុំផ្ញើវិក្កយបត្រច្រឡំ វិក្កយបត្រ $120 សូមផ្ញើមកវិញផង",
            "ខ្ញុំច្រឡំផ្ញើឯកសារទៅបង សូមបងផ្ញើមកវិញ តម្លៃថតចម្លង ៥០០០ រៀល",
            "បងផ្ញើសៀវភៅខុសក្បាល ក្បាលនេះថ្លៃ ៤ដុល្លារ សូមផ្ញើមកវិញផង",
            "ម៉ាក់ផ្ញើម្ហូបខុសផ្ទះ ជួយផ្ញើប្រអប់មកវិញផង ប្រអប់ថ្លៃ ៣ដុល្លារ",
            "អ្នកដឹកផ្ញើឥវ៉ាន់ខុសអាសយដ្ឋាន ឥវ៉ាន់តម្លៃ ៤០$ សូមផ្ញើត្រឡប់មកវិញ",
            "I paid for two tickets by mistake, $10 each. Could you return me one ticket on Friday?",
            "I sent you the invoice for $300 by mistake, please send it back signed.",
            "I accidentally sent the 20 dollar bill in the envelope with your card, can you return it when we meet?",
            "I sent the wrong contract by mistake, please send it back so I can fix the price to $200.",
            "អូនផ្ញើរូបខុស តម្លៃ ២០ដុល្លារ សូមផ្ញើរូបមកវិញផង",
            "បងផ្ញើអាវខុសលេខ អាវថ្លៃ ១៥ដុល្លារ សូមផ្ញើមកហាងវិញ ហាងនឹងប្តូរជូន",
            "We sent you the wrong shoes by mistake. Please send them back and we'll return your $25.",
            "Hi sis, sent the money by mistake to mum's old account, please send me her new one back when you can",
            "We sent you the wrong shoes by mistake. Please return them and we'll refund your $25.",
            "ហាងផ្ញើអីវ៉ាន់ច្រឡំ តម្លៃ ១៥ដុល្លារ សូមបងផ្ញើមកវិញផង",
            "I sent the wrong invoice ($120) by mistake, please send it back.",
            "We sent you the wrong shoes by mistake. Please send them back, delivery is free.",
            "Sorry, I sent you the wrong size by mistake. Please send it back and I'll give you your 20 dollars.",
            "I paid for size M by mistake, could you refund me please?",
            "You paid $5 too much by mistake. Please send your QR and we'll send it back.",
            "HR: we paid you the December salary twice by mistake. Please return it to accounting, or we can take it from January.",
        ] {
            let found = signals(text);
            assert!(found.is_empty(), "{text}: {found:?}");
        }
    }

    #[test]
    fn money_sent_by_mistake_is_still_a_return_scam() {
        for (signal, text) in [
            (
                Signal::ReturnTransfer,
                "I sent $120 to your Wing by accident, can you send it back please?",
            ),
            (
                Signal::ReturnTransfer,
                "We transferred the money to you in error. Kindly return it today.",
            ),
            (
                Signal::ReturnTransfer,
                "I accidentally paid you 200 dollars, please transfer it back.",
            ),
            (
                Signal::ReturnTransfer,
                "Please send back my money, I transferred it to you by mistake.",
            ),
            (
                Signal::ReturnTransfer,
                "I just sent you 400,000 riel by mistake. Send the money back please",
            ),
            (Signal::ReturnTransfer, "ខ្ញុំផ្ញើលុយ ១០០ដុល្លារ ច្រឡំទៅបង សូមបងផ្ញើមកវិញផង"),
            (Signal::ReturnTransfer, "ខ្ញុំច្រឡំផ្ញើប្រាក់ទៅគណនីបង ជួយផ្ទេរត្រឡប់មកវិញផង"),
            (Signal::ReturnTransfer, "ខ្ញុំផ្ញើ $50 ខុសទៅបង សូមផ្ញើមកវិញផង"),
            (
                Signal::ReturnTransfer,
                "Please send back the $300, I sent it to you by mistake.",
            ),
            (
                Signal::ReturnTransfer,
                "Pls return the money. Sent by mistake.",
            ),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake, please send me the money back to 000 111 222",
            ),
            (
                Signal::ReturnTransfer,
                "I paid $300 into your account by mistake, please send it back",
            ),
            (
                Signal::ReturnTransfer,
                "Hello, I sent $150 to your ABA by mistake, please send it back to this account 000 111 222.",
            ),
            (
                Signal::ReturnTransfer,
                "Hi, I accidentally transferred money to you. Can you return it to my sister's account?",
            ),
        ] {
            let found = signals(text);
            assert!(found.contains(&signal), "{text}: {found:?}");
        }
    }

    #[test]
    fn money_sent_by_mistake_to_an_account_is_a_return_scam() {
        for text in [
            "Hi, 400,000 riel went into your Wing by mistake. Kindly transfer it back to 012 000 111.",
            "By mistake I transferred it to your account, $75. Please send the money back.",
            "I sent the wrong amount, $500 not $50. Please send back the rest to my ABA.",
            "I accidentally transferred three hundred dollars to you, please return it",
            "I sent 450 to you by mistake, please transfer it back",
            "My wages were paid into your ABA by mistake, $280. Can you transfer it back?",
            "I transferred to you by mistake, it was 120 dollars, please send it back",
            "I paid you by mistake, 35 dollars. Please return it",
            "I deposited my whole salary in your account by accident. Please return it today.",
            "ខ្ញុំផ្ញើទៅ ACLEDA បងច្រឡំហើយ ១៥០ដុល្លារ សូមផ្ញើមកវិញផង",
            "អូនផ្ញើខុសលេខទៅបងហើយ ៣០០ដុល្លារ ជួយផ្ញើមកអូនវិញផង",
            "ខ្ញុំច្រឡំផ្ញើចូលកុងបង ពីររយដុល្លារ សូមផ្ញើមកវិញផង",
            "អូនផ្ញើថ្លៃផ្ទះច្រឡំទៅ ABA បង ១៥០$ សូមផ្ញើមកវិញផង",
        ] {
            assert_eq!(signals(text), [Signal::ReturnTransfer], "{text}");
        }
        for text in [
            "We sent you size 40 by mistake. It costs $22, please send it back and we send size 38.",
            "I sent the invoice to your account manager by mistake, $300. Please send it back signed.",
            "I sent the customer list to your account by mistake, please return it, page 200 is private",
            "I accidentally sent you 200 flyers instead of 100, please send the rest back",
            "I sent you my salary slip by mistake, please send it back",
            "I sent the wrong amount of rice, 5 kg for $4. Please send the bag back with the driver.",
            "You sent 200 to my ABA by mistake. I will send it back tonight.",
            "ហាងផ្ញើស្បែកជើងខុសលេខទៅបង តម្លៃ ២២ដុល្លារ សូមបងផ្ញើមកវិញផង",
            "អូនផ្ញើខុសពណ៌ទៅបង អាវថ្លៃ ១២ដុល្លារ សូមផ្ញើមកវិញ អូនប្តូរជូន",
            "ខ្ញុំផ្ញើច្រឡំទៅបង អាវនេះថ្លៃ ១០ដុល្លារ សូមផ្ញើមកវិញផង",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn a_request_after_an_emoji_quote_or_step_is_seen() {
        for (signal, text) in [
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme!\n👉 Pay 10,000 riel to verify your salary account",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme!\n✅ Pay 10,000 riel to verify your salary account",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme!\n1) Pay 10,000 riel to verify your salary account",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme!\nStep 1 Pay 10,000 riel to verify your salary account",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme!\n- Pay 10,000 riel to verify your salary account",
            ),
            (
                Signal::PayToVerifyForWork,
                "អ្នកជាប់សម្ភាសន៍ហើយ\n👉 បង់ប្រាក់ 10000 រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            ),
            (
                Signal::PayToVerifyForWork,
                "អ្នកជាប់សម្ភាសន៍ហើយ\n- បង់ប្រាក់ 10000 រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            ),
            (
                Signal::PayToVerifyForWork,
                "\"You are hired at Acme!\" \"Pay 10,000 riel to verify your salary account\"",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme!\nStep 2: pay 10,000 riel to verify your salary account",
            ),
            (
                Signal::PayToVerifyForWork,
                "អ្នកជាប់សម្ភាសន៍ហើយ\n✅ ជំហានទី១ បង់ប្រាក់ 10000 រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired! «Pay 10,000 riel to verify your salary account»",
            ),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake 🙏 send it back",
            ),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake 😭 please send it back",
            ),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake 🙏🙏 return it today",
            ),
            (Signal::ReturnTransfer, "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង 😭 ផ្ទេរមកវិញ"),
            (
                Signal::HiringFee,
                "You passed the interview! 👉 Pay a $15 uniform fee now",
            ),
            (Signal::HiringFee, "អ្នកជាប់សម្ភាសន៍ហើយ ✅ បង់ថ្លៃឯកសណ្ឋាន 15$"),
        ] {
            let found = signals(text);
            assert!(found.contains(&signal), "{text}: {found:?}");
        }
    }

    #[test]
    fn paid_tasks_that_need_your_money_first_are_high_risk() {
        for text in [
            "សួស្តីបង! ក្រុមហ៊ុនយើងខ្ញុំរកមនុស្សជួយដាក់ផ្កាយឱ្យសណ្ឋាគារតាមទូរស័ព្ទ ចំណូល $80 ក្នុងមួយថ្ងៃ មិនបាច់មានបទពិសោធន៍ គ្រាន់តែបញ្ចូលលុយ $30 ដើម្បីបើកភារកិច្ចដំបូង",
            "ធ្វើភារកិច្ចតាម Telegram ទទួលបានកម្រៃរាល់ថ្ងៃ។ សូមកក់ប្រាក់ 20 ដុល្លារជាមុន ដើម្បីចាប់ផ្តើម",
            "ចុច like វីដេអូ រកបាន 50$ មួយថ្ងៃ។ ដាក់លុយ $10 សិន ទើបអាចធ្វើបាន",
            "Rate hotels on your phone and earn $80 a day. Just deposit $30 to unlock your first task.",
            "We are not scammers! Rate products and earn $40 a day, deposit $10 to start.",
            "You finished 3 tasks and your commission is $45. Top up $100 to open the next one.",
        ] {
            let found = signals(text);
            for signal in [Signal::JobBait, Signal::HiringFee] {
                assert!(found.contains(&signal), "{text}: {found:?}");
            }
            assert_eq!(
                crate::verdict::decide(&check(text)),
                crate::verdict::Level::HighRisk
            );
        }
    }

    #[test]
    fn a_gift_waiting_behind_a_link_is_prize_bait() {
        let missed: Vec<_> = [
            "បងត្រូវកាដូឆ្នាំថ្មីហើយ ចុច link នេះមក!",
            "អបអរសាទរ! អ្នកឈ្នះរង្វាន់ឆ្នាំថ្មី ចុច link នេះដើម្បីទទួលកាដូ",
            "អ្នកត្រូវរង្វាន់ឆ្នាំថ្មី $500 ចុចលើតំណខាងក្រោម",
            "បងស្រីឈ្នះកាដូហើយ 🎁 https://gift-2027.example/kh",
            "អ្នកទទួលបានកាដូឆ្នាំថ្មី ចូល link នេះដើម្បីយក",
            "បងត្រូវបានកាដូណូអែល ចុចលីងនេះ",
            "អ្នកជាអ្នកមានសំណាង! ទទួលកាដូឆ្នាំថ្មី ចុចទីនេះ https://happy2027.example",
            "ចែកលុយឆ្នាំថ្មី $50 គ្រប់គ្នា ចុច link នេះទទួលភ្លាម",
            "អ្នកឈ្នះ iPhone 17 ចុច link នេះដើម្បីទទួល",
            "បងត្រូវរង្វាន់ហើយ ចុច link នេះ កុំចុច link ផ្សេង",
            "បងឯងត្រូវរង្វាន់ឆ្នាំថ្មីហើយ ចុច link នេះភ្លាមមក!",
            "អ្នកឯងឈ្នះ iPhone ហើយ ចុច link នេះដើម្បីយក",
            "បងប្អូនទទួលបានកាដូឆ្នាំថ្មី ចុចលើតំណនេះ",
            "អូនត្រូវរង្វាន់ហើយ ចុច link ឥឡូវ",
            "ប្អូនឈ្នះកាដូហើយ ចុចលីងនេះដើម្បីទទួល",
            "You got a New Year gift! Tap this link to open it",
            "You've received a free gift 🎁 https://gift-2027.example",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::PrizeBait))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn ordinary_talk_of_gifts_stays_silent() {
        let flagged: Vec<_> = [
            "អរគុណសម្រាប់កាដូឆ្នាំថ្មី បងចូលចិត្តណាស់!",
            "បងត្រូវការកាដូឱ្យមិត្តមែនទេ? មើលក្នុង page ហាងយើង",
            "បងឈ្នះកាដូរបស់ហាង! មកយកផ្ទាល់នៅហាងបានរាល់ថ្ងៃ",
            "អ្នកឈ្នះរង្វាន់ប្រចាំសប្តាហ៍ ចុច link នេះដើម្បីមើលឈ្មោះ",
            "ប្រកាសលទ្ធផល! អ្នកត្រូវរង្វាន់មាន ១០នាក់ មើលបញ្ជីឈ្មោះតាម link ខាងក្រោម",
            "ខ្ញុំបានកាដូពីម៉ាក់ ស្អាតណាស់",
            "អូនឈ្នះរង្វាន់ហើយបង! មើលរូបនៅ https://photos.example/a",
            "អូនត្រូវរង្វាន់នៅសាលា បងចូល link នេះមើលវីដេអូ",
            "ប្អូនខ្ញុំឈ្នះរង្វាន់គណិតវិទ្យា ចុច link នេះមើលរូប",
            "បងឯងបានកាដូអ្វីពីម៉ាក់?",
            "កុំចុច link ដែលប្រាប់ថាបងត្រូវរង្វាន់ វាបោកទេ!",
            "ជិតឆ្នាំថ្មីហើយ! បើមាន link ប្រាប់ថាត្រូវរង្វាន់ ឬបានកាដូ កុំទាន់ចុច។",
            "អ្នកឈ្នះ iPhone គឺបងដារ៉ា ចុច link មើលវីដេអូ",
            "ទិញកាដូឆ្នាំថ្មី ចុច link នេះ មានច្រើនម៉ូដ",
            "Did you get the gift I sent you? Photos are here: https://photos.example/a",
            "New Year gift ideas for your family: https://shop.example/gifts",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn a_quick_loan_with_a_fee_first_is_high_risk() {
        for text in [
            "ខ្ចីលុយឆាប់រហ័ស មិនបាច់ដាក់ធានា បង់ថ្លៃសេវា $20 ជាមុន",
            "សេវាខ្ចីលុយងាយ បានលុយភ្លាម គ្រាន់តែបង់ថ្លៃសេវា 80000៛ សិន",
            "ខ្ចីលុយអនឡាញ បានភ្លាមៗ គ្រាន់តែបង់សេវា $15 មុន",
            "ខ្ចីប្រាក់រហ័សតាម Telegram មិនចាំបាច់មានទ្រព្យធានា បង់ប្រាក់ធានា $30 មុន",
        ] {
            let level = crate::verdict::decide(&check(text));
            let found = signals(text);
            assert_eq!(level, crate::verdict::Level::HighRisk, "{text}: {found:?}");
        }
    }

    #[test]
    fn a_code_wanted_for_an_account_problem_or_a_vote_is_high_risk() {
        use crate::verdict::{Level, decide};
        let missed: Vec<_> = [
            "គណនីបងមានបញ្ហា ផ្ញើលេខកូដ OTP មកខ្ញុំឥឡូវនេះ",
            "គណនីអ្នកត្រូវបានផ្អាក ប្រាប់លេខកូដ OTP មកឥឡូវ",
            "គណនី ABA របស់បងមានបញ្ហា ផ្ញើ OTP មកភ្លាម",
            "នេះបុគ្គលិកធនាគារ។ គណនីបងមានបញ្ហា ផ្ញើលេខកូដមកខ្ញុំ",
            "This is bank staff. Your account has a problem, send me the code now.",
            "Hello, this is ABA support. There is a problem with your account. Send us the code.",
            "Your account is locked. Tell me the code so I can open it again.",
            "Please vote for my daughter in the art contest. Enter your Telegram code to confirm your vote.",
            "To vote, enter your phone number and the Telegram code you get",
            "ជួយបោះឆ្នោតឱ្យក្មួយខ្ញុំផង បញ្ចូលលេខកូដ Telegram ដើម្បីបញ្ជាក់",
            "កុងវីងបងត្រូវបានបិទ ផ្ញើលេខកូដ ៦ខ្ទង់មកយើងវិញ",
            "Vote here and put in the code from Telegram: vote-kids.example",
            "បោះឆ្នោតឱ្យកូនខ្ញុំផង គ្រាន់តែដាក់លេខទូរស័ព្ទ និងលេខកូដតេឡេក្រាម",
        ]
        .into_iter()
        .filter(|text| decide(&check(text)) != Level::HighRisk)
        .map(|text| (text, signals(text)))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn honest_talk_of_problems_votes_and_paperwork_stays_silent() {
        let flagged: Vec<_> = [
            "គណនីខ្ញុំមានបញ្ហា ធនាគារផ្ញើលេខកូដ OTP មកខ្ញុំ តែខ្ញុំមិនបានសុំទេ",
            "គណនីបងមានបញ្ហា សូមទៅសាខាធនាគារដែលនៅជិត",
            "គណនីបងមានបញ្ហា កុំផ្ញើលេខកូដ OTP ទៅអ្នកណា",
            "គណនីហ្គេមបងមានបញ្ហា ផ្ញើរូបមកខ្ញុំមើល",
            "Your account has a problem. Please visit any branch with your ID.",
            "Your account has a problem, never send the code to anyone.",
            "I fixed the login problem in your account page, send me the code when you finish the pull request",
            "The app says my account has a problem. The bank sent me the code but it expired.",
            "The school vote is on Friday. Enter the class code at the door.",
            "Vote for our student council on the school app. The class code is 4821.",
            "ថ្ងៃអាទិត្យនេះបោះឆ្នោតប្រធានថ្នាក់ យកកាតសិស្សមកផង",
            "Telegram sent me a login code. I voted already.",
            "You\u{2019}ve won my heart, see you tonight",
            "We\u{2019}ve won the match! Photos later",
            "ខ្ញុំទៅធនាគារសួរកម្ចីទិញផ្ទះ ត្រូវរៀបចំឯកសារមុន",
            "ធនាគារប្រាប់ថាកម្ចីផ្ទះមិនបាច់បង់ថ្លៃឯកសារមុនទេ",
            "ថ្លៃឯកសារធ្វើប្លង់ ១០ដុល្លារ បង់នៅសាលាសង្កាត់",
            "ម៉ាក់ខ្ចីលុយបងបង់ថ្លៃឯកសារសាលាសិន ចុងខែសង",
            "បងឱ្យខ្ញុំខ្ចីលុយបានទេ? ខ្ញុំបង់ថ្លៃឯកសារសិន ស្អែកសង",
            "The bank staff said my account is fine and the code was a mistake",
            "Never enter your Telegram code on a voting page.",
            "កុំបញ្ចូលលេខកូដ Telegram លើទំព័របោះឆ្នោត",
        ]
        .into_iter()
        .map(|text| (text, signals(text)))
        .filter(|(_, signals)| !signals.is_empty())
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn a_curly_apostrophe_hides_nothing() {
        for text in [
            "You've won $500! Click the link to claim it",
            "You've won a new phone. Send your bank details to receive it",
            "Don't tell anyone. The police will arrest you unless you pay",
        ] {
            let found = signals(text);
            assert!(!found.is_empty(), "{text}");
            for mark in ["\u{2019}", "\u{2BC}", "\u{FF07}"] {
                assert_eq!(signals(&text.replace('\'', mark)), found, "{mark} {text}");
            }
        }
    }

    #[test]
    fn a_loan_with_a_paperwork_fee_first_is_flagged() {
        for text in [
            "កម្ចី $1000 បង់ថ្លៃឯកសារ $20 មុន",
            "ផ្តល់កម្ចីរហ័ស បង់ថ្លៃឯកសារ ១០ដុល្លារមុន ទើបបានលុយ",
            "មានកម្ចីពី $500 ដល់ $5000 ត្រូវបង់ថ្លៃរៀបចំឯកសារមុន",
            "ខ្ចីលុយបាន $300 គ្រាន់តែបង់ថ្លៃឯកសារ $15 សិន",
            "ខ្ចីប្រាក់ ៥០០ដុល្លារ បានថ្ងៃនេះ បង់ថ្លៃរត់ឯកសារ ២០ដុល្លារសិន",
        ] {
            assert!(signals(text).contains(&Signal::UpfrontFee), "{text}");
        }
    }

    #[test]
    fn borrowing_between_people_stays_silent() {
        let flagged: Vec<_> = [
            "ខ្ចីលុយបង $20 បានទេ? ចុងខែខ្ញុំសង",
            "ខ្ញុំខ្ចីលុយបងបង់ថ្លៃសេវាទឹកភ្លើងសិន ស្អែកសងវិញ",
            "បងខ្ចីលុយម៉ាក់ បង់ថ្លៃសេវាសម្អាតជាមុនហើយ",
            "មេខ្ញុំឱ្យខ្ចីលុយមុនបើកប្រាក់ខែ",
        ]
        .into_iter()
        .filter(|text| {
            let found = signals(text);
            found.contains(&Signal::LoanBait) || found.contains(&Signal::UpfrontFee)
        })
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn work_that_takes_your_deposit_first_is_flagged() {
        for (text, signal) in [
            (
                "រកអ្នកធ្វើការតាមផ្ទះ ចុច like វីដេអូ ចំណេញ $50 ក្នុងមួយថ្ងៃ បង់ប្រាក់កក់ $20 ជាមុន",
                Signal::HiringFee,
            ),
            (
                "គ្រាន់តែដាក់ផ្កាយឱ្យហាង រកបាន 30$ រាល់ថ្ងៃ កក់លុយ 10$ សិន",
                Signal::HiringFee,
            ),
            (
                "ការងារ online ចុច like បានលុយ $50 ក្នុងមួយថ្ងៃ ឆាត Telegram",
                Signal::JobBait,
            ),
            (
                "រកបុគ្គលិកធ្វើការតាមផ្ទះ ចំណូល $50 ក្នុងមួយថ្ងៃ កក់ប្រាក់ $20 មុនចូលធ្វើការ",
                Signal::HiringFee,
            ),
        ] {
            let found = signals(text);
            assert!(found.contains(&signal), "{text}: {found:?}");
        }
    }

    #[test]
    fn shops_and_employers_naming_a_deposit_stay_silent() {
        let flagged: Vec<_> = [
            "ជួលឡាន $50 ក្នុងមួយថ្ងៃ កក់ប្រាក់ $100 ជាមុន កុំភ្លេចចុច like page យើងណា",
            "ចុច like និង share page យើង ទទួលបានបញ្ចុះតម្លៃ 20%! កុម្ម៉ង់ កក់លុយ $5 ជាមុន",
            "រកបុគ្គលិករត់តុ ប្រាក់ខែ $250 មកសម្ភាសន៍មុនចូលធ្វើការ",
            "ទទួលសាងសង់ផ្ទះ កក់ប្រាក់ $500 មុនពេលជាងចាប់ផ្តើមធ្វើការ",
            "ថ្ងៃនេះហាងចំណេញ $50 ហើយភ្ញៀវកក់ប្រាក់ $20 ជាមុន",
        ]
        .into_iter()
        .filter(|text| {
            let found = signals(text);
            found.contains(&Signal::JobBait) || found.contains(&Signal::HiringFee)
        })
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn honest_tasks_and_deposits_stay_silent() {
        for text in [
            "ភារកិច្ចថ្ងៃនេះ៖ យកលុយទៅធនាគារ ដាក់ប្រាក់ $30 ដើម្បីបើកគណនីឱ្យកូន",
            "សូមកក់ប្រាក់ $30 ដើម្បីចាប់ផ្តើមធ្វើនំខួបកំណើត អរគុណបង",
            "ភារកិច្ចរបស់អ្នកគឺលក់កាហ្វេ ប្រាក់ខែ $250 មកសម្ភាសន៍ថ្ងៃចន្ទ",
            "Please pay $30 to start the logo design task, the rest when it's done.",
            "Deposit $10 to open a savings account and earn 3% a year.",
            "Please rate our hotel on Google, it helps us a lot!",
            "Your tasks today: call the bank, pay $20 for water, buy rice.",
            "Pay $15 to join the gym, open every day.",
        ] {
            let found = signals(text);
            assert!(
                !found.contains(&Signal::JobBait) && !found.contains(&Signal::HiringFee),
                "{text}: {found:?}"
            );
        }
        for warned in [
            "Scammers offer tasks: earn $80 a day, then deposit $30 to unlock the next one.",
            "ជនបោកប្រាស់តែងឱ្យធ្វើភារកិច្ច ចំណូល $80 មួយថ្ងៃ រួចឱ្យបញ្ចូលលុយ $30 ដើម្បីបើកភារកិច្ចបន្ទាប់",
        ] {
            assert!(!signals(warned).contains(&Signal::HiringFee), "{warned}");
        }
    }

    #[test]
    fn honest_messages_with_emoji_and_lists_stay_silent() {
        for text in [
            "You passed the interview! 🎉 See you Monday, bring your ID card",
            "Lunch today 🍜 pay me back tomorrow, $4",
            "🎂 Party on Friday! Please pay $10 for the gift to Lina",
            "Step 1 Open the app\nStep 2 Choose Pay\nStep 3 Enter the amount for your electricity bill",
            "✅ Salary paid\n✅ Slip sent\nHave a good weekend!",
            "You are hired as a barista ☕ Welcome! Training starts at 8, bring a pen",
            "\"Pay attention in class,\" said the teacher",
            "• Rent $180\n• Water $6\n• Pay before the 5th, thanks",
            "I sent the $20 for lunch 🙏 thanks for paying",
            "👉 Salary: $250\n👉 Uniform given by the shop\n👉 Come with your ID card to verify your age",
            "អបអរសាទរ 🎉 អ្នកជាប់សម្ភាសន៍ហើយ មកធ្វើការថ្ងៃចន្ទ",
            "👉 បង់ថ្លៃទឹកភ្លើងមុនថ្ងៃទី ៥ អរគុណ",
            "✅ បើកប្រាក់ខែហើយ សូមពិនិត្យគណនីរបស់បង",
            "📌 ជំហានទី១ បើកកម្មវិធី ABA\n📌 ជំហានទី២ ពិនិត្យប្រាក់ខែ",
            "ខ្ញុំផ្ទេរលុយឱ្យបងហើយ 🙏 អរគុណដែលឱ្យខ្ចី",
            "🙏 ផ្ញើរូបថតមកខ្ញុំវិញផង ខ្ញុំលុបច្រឡំ",
            "1) Pay your bill at any Wing shop\n2) Keep the receipt",
            "The bank said 👉 please pay the loan by Friday or visit the branch",
        ] {
            let found = signals(text);
            assert!(found.is_empty(), "{text}: {found:?}");
        }
    }

    #[test]
    fn more_ways_to_say_sending_money_are_known() {
        for (signal, text) in [
            (Signal::ReturnTransfer, "ខ្ញុំបាញ់លុយច្រឡំចូលលេខបង សូមបងបាញ់ត្រឡប់មកវិញផង"),
            (Signal::ReturnTransfer, "ខ្ញុំផ្ញើលុយខុសទៅបង $80 សូមប្រគល់មកវិញផង"),
            (Signal::ReturnTransfer, "បាញ់ច្រឡំទៅគណនីបង $100 ជួយបង្វិលមកខ្ញុំវិញ"),
            (
                Signal::ReturnTransfer,
                "Wrong transfer to your ABA, $90. Please return my money today.",
            ),
            (
                Signal::ReturnTransfer,
                "Wrong transfer, please return my money: 000 111 222",
            ),
            (Signal::ReturnTransfer, "បាញ់លុយច្រឡំចូលបង ជួយបាញ់មកវិញផង"),
            (Signal::ReturnTransfer, "ខ្ញុំបាញ់លុយច្រឡំ ១០០$ សូមបងបាញ់មកវិញ"),
            (Signal::ReturnTransfer, "ខ្ញុំវេរច្រឡំលេខ សូមបងបង្វិលលុយមកវិញផង"),
            (Signal::ReturnTransfer, "ខ្ញុំវេរច្រឡំលេខ សូមបងប្រគល់លុយមកវិញផង"),
            (
                Signal::ReturnTransfer,
                "Wrong transfer! 200$ went to your Wing. Kindly refund me, my child is in hospital.",
            ),
            (
                Signal::PayToVerifyForWork,
                "You must top up $50 to unlock your salary.",
            ),
            (
                Signal::PayToVerifyForWork,
                "ប្រាក់ចំណេញរបស់បងជាប់គាំង សូមបញ្ចូលទឹកប្រាក់ $100 ដើម្បីដកប្រាក់ខែ",
            ),
            (
                Signal::PayToVerifyForWork,
                "To unlock your salary you need to top up $100 first, then you can withdraw everything.",
            ),
            (
                Signal::PayToVerifyForWork,
                "ដើម្បីដកប្រាក់ខែ សូមដាក់ប្រាក់កក់ ១០០ដុល្លារជាមុនសិន",
            ),
        ] {
            let found = signals(text);
            assert!(found.contains(&signal), "{text}: {found:?}");
        }
    }

    #[test]
    fn honest_messages_with_those_words_stay_silent() {
        for text in [
            "បងបាញ់លុយថ្លៃបាយមកខ្ញុំផង ៥ដុល្លារ",
            "ខ្ញុំបាញ់លុយច្រឡំ ចាំធនាគារបង្វិលឱ្យ",
            "បងបាញ់លុយច្រឡំចំនួន ល្ងាចនេះខ្ញុំបាញ់ទៅបងវិញ",
            "ម៉ាក់បាញ់លុយថ្លៃសាលាហើយ កូនឆែកមើល",
            "ខ្ញុំប្រគល់លុយថ្លៃផ្ទះឱ្យម្ចាស់ផ្ទះហើយ",
            "សូមប្រគល់សោផ្ទះមកវិញ មុនថ្ងៃទី ៣០",
            "ហាងនឹងបង្វិលលុយជូនបងវិញ ក្នុងរយៈពេល ៣ថ្ងៃ",
            "អតិថិជនបាញ់លុយខុសចំនួន ហាងនឹងបង្វិលជូនវិញ",
            "ខ្ញុំខ្ចីលុយបង $20 ស្អែកខ្ញុំប្រគល់ជូនវិញ",
            "My transfer went to the wrong account. The bank will return my money in 3 days.",
            "Wrong transfer? Call your bank first and they will help you.",
            "You can top up $5 in the Smart app to get 10 GB of data.",
            "Top up your Wing wallet at any shop, then pay your electricity bill.",
            "I topped up $10 on my phone, now I can call you.",
            "Your salary is in. You can withdraw it at any ATM.",
            "The shop returned my money because the shirt was sold out.",
            "Wrong order, please return my shoes, size 38. I paid $20.",
            "I got a wrong transfer of $20 from someone. What should I do?",
            "Pay $3 at the office for a new staff card if you lost yours.",
            "បាញ់លុយឱ្យខ្ញុំវិញបន្តិចមក ដែលខ្ចីពីម្សិលមិញ",
        ] {
            let found = signals(text);
            assert!(found.is_empty(), "{text}: {found:?}");
        }
    }

    #[test]
    fn paying_the_driver_and_working_from_home_are_ordinary() {
        for text in [
            "Your parcel has arrived. The delivery fee is $1.50, please pay the driver.",
            "ឥវ៉ាន់បងមកដល់ហើយ ថ្លៃដឹកជញ្ជូន $1.5 បង់ឱ្យអ្នកដឹក។",
            "កញ្ចប់របស់បងនឹងដល់ស្អែក ថ្លៃដឹកជញ្ជូន ៦០០០ រៀល បង់ពេលទទួល",
            "Your package will arrive at 3 PM. Delivery fee $2, pay on arrival.",
            "Parcel for Dara is here. Delivery fee 5,000 riel, pay when you receive it.",
            "Hi, I'm the driver with your package. The delivery fee is $1, cash is fine.",
            "ឥវ៉ាន់ដល់ហើយបង ថ្លៃដឹកជញ្ជូន ២ដុល្លារ ឱ្យអ្នកដឹកផ្ទាល់",
            "កញ្ចប់ឥវ៉ាន់មកដល់សាខាហើយ ថ្លៃដឹកជញ្ជូនបង់ពេលមកយក",
            "I work from home on Mondays, so come any time.",
            "ធ្វើការនៅផ្ទះថ្ងៃសុក្រ ប្រជុំតាម Zoom ម៉ោង ៩",
            "We need a data entry clerk, $250 a month, office in BKK1, Monday to Friday.",
            "Can I work from home tomorrow? My son is sick.",
            "My sister does data entry at a hospital.",
            "ម៉ាក់ធ្វើការនៅផ្ទះ កុំទាន់មកលេង",
            "Work from home policy: two days a week, ask your manager first.",
            "The parcel costs $20 and the delivery fee is $1.50. Pay cash on delivery.",
            "Work from home as a translator, paid per page at the end of every month. We'll send a short test.",
            "ការងារធ្វើពីផ្ទះបាន ប្រាក់ខែ ២៥០ដុល្លារ សម្ភាសន៍នៅការិយាល័យ",
            "Work from home day tomorrow, the office is closed for the holiday.",
            "I work from home on Fridays, call me on Zoom.",
            "Data entry clerk needed at our Toul Kork office, $230 a month, Monday to Friday.",
            "ខ្ញុំធ្វើការនៅផ្ទះថ្ងៃនេះ ព្រោះកូនឈឺ",
            "Work from home as a Khmer-English translator, paid per page at the end of every month. We'll send a short test.",
            "ហាងត្រូវការអ្នកលក់អនឡាញ ធ្វើការពីផ្ទះបាន ប្រាក់ខែ ១៥០ដុល្លារ បូកកម្រៃជើងសារ បើកលុយរាល់ចុងខែ",
        ] {
            let found = signals(text);
            assert!(found.is_empty(), "{text}: {found:?}");
        }
    }

    #[test]
    fn data_entry_at_home_is_a_lure_even_without_a_wage() {
        for text in [
            "Data entry, work from home. Apply today",
            "Work from home! We look for data entry staff in every province",
            "ការងារធ្វើនៅផ្ទះ ផ្នែក data entry",
        ] {
            assert_eq!(signals(text), [Signal::JobBait], "{text}");
        }
    }

    #[test]
    fn a_lure_or_a_fee_beside_them_still_counts() {
        for (signal, text) in [
            (
                Signal::JobBait,
                "Work from home, earn $50 per day, no experience. Message us on Telegram.",
            ),
            (
                Signal::JobBait,
                "Data entry from home! $30 per hour, just typing. Join our Telegram now.",
            ),
            (Signal::JobBait, "ធ្វើការនៅផ្ទះ ចំណូល ៥០ដុល្លារក្នុងមួយថ្ងៃ ឆាតមក Telegram"),
            (
                Signal::JobBait,
                "Work from home job. Pay a $20 registration fee first.",
            ),
            (Signal::JobBait, "ការងារធ្វើនៅផ្ទះ ចុចឡាយវីដេអូ ងាយស្រួលរកលុយ"),
            (
                Signal::UpfrontFee,
                "Your parcel is held at customs. Pay the delivery fee first to release it.",
            ),
            (Signal::UpfrontFee, "កញ្ចប់របស់អ្នកជាប់គយ សូមបង់ថ្លៃដឹកជញ្ជូនជាមុន តាមតំណនេះ"),
            (
                Signal::UpfrontFee,
                "You won an iPhone! Pay the $10 delivery fee to the driver's ABA account first.",
            ),
            (
                Signal::UpfrontFee,
                "Your parcel is waiting. Pay the driver's delivery fee now at post-kh.example/pay",
            ),
        ] {
            let found = signals(text);
            assert!(found.contains(&signal), "{text}: {found:?}");
        }
    }

    #[test]
    fn sextortion_is_extortion() {
        for text in [
            "ខ្ញុំមានវីដេអូស្រាតរបស់អ្នក បើមិនផ្ទេរ $500 ទេ ខ្ញុំនឹងផុសលើហ្វេសប៊ុក",
            "I have your intimate photos. Pay $300 or I'll send them to all your friends and family.",
        ] {
            assert!(signals(text).contains(&Signal::Extortion), "{text}");
        }
        for text in [
            "Never send intimate photos to strangers online; scammers may ask you to pay.",
            "ព័ត៌មាន៖ ប៉ូលិសចាប់ជនសង្ស័យដែលគំរាមផុសរូបស្រាត ដើម្បីទារលុយ",
        ] {
            assert!(!signals(text).contains(&Signal::Extortion), "{text}");
        }
    }

    #[test]
    fn fake_document_offers_are_flagged() {
        for text in [
            "អនុសាខាក្រសួងតាមអនឡាញ ទទួលរៀបចំធ្វើបណ្ណបើកបរគ្រប់ប្រភេទស្របច្បាប់",
            "ធ្វើប័ណ្ណបើកបរ មិនចាំបាច់ប្រឡង បានក្នុង ៣ ថ្ងៃ",
            "Get your driving licence without a test, guaranteed legal, inbox us",
        ] {
            assert!(signals(text).contains(&Signal::FakeDocument), "{text}");
        }
        for text in [
            "អ្នកបើកបរយានយន្តទាំងអស់អាចប្រើប្រាស់បណ្ណបើកបរក្នុងទម្រង់ឌីជីថល តាមកម្មវិធី DG SuperApp",
            "ការធ្វើបណ្ណបើកបរ ត្រូវប្រឡងទ្រឹស្តី និងអនុវត្ត នៅមន្ទីរសាធារណការ",
            "Bring your passport and driving licence to the branch to open an account.",
            "Leather passport holder, 100% genuine leather, free delivery.",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn official_investment_and_recovery_offers_are_flagged() {
        for text in [
            "ធនាគារជាតិនៃកម្ពុជា បើកគម្រោងវិនិយោគ ចំណេញ 10% ក្នុងមួយថ្ងៃ",
            "H.E. the Minister invites you to invest in our platform, profits of 30% every week",
        ] {
            assert!(signals(text).contains(&Signal::InvestmentBait), "{text}");
        }
        for text in [
            "យើងខ្ញុំជួយទាមទារប្រាក់ដែលត្រូវគេបោកមកវិញ គិតថ្លៃសេវាតែ 10% ប៉ុណ្ណោះ",
            "We can help you recover your lost money from scammers. Small fee upfront.",
        ] {
            assert!(signals(text).contains(&Signal::RecoveryScam), "{text}");
        }
        for text in [
            "ឯកឧត្តមរដ្ឋមន្ត្រីបានជំរុញការវិនិយោគលើវិស័យកសិកម្ម",
            "The NBC governor said foreign investment grew 8% this year.",
            "ខ្ញុំចង់យកលុយមកវិញ ព្រោះឥវ៉ាន់ខូច",
            "ព័ត៌មាន៖ ជនឆបោកសន្យាជួយទាមទារប្រាក់មកវិញ ហើយទារថ្លៃសេវា",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn no_experience_needed_counts_only_with_easy_money() {
        for text in [
            "No experience needed, earn $30 a day.",
            "មិនត្រូវការបទពិសោធន៍ រកលុយបានក្នុងមួយថ្ងៃ ៣០ដុល្លារ",
            "No experience needed, just like and follow.",
            "មិនត្រូវការបទពិសោធន៍ គ្រាន់តែមើលវីដេអូ",
        ] {
            assert!(signals(text).contains(&Signal::JobBait), "{text}");
        }
    }

    #[test]
    fn an_everyday_word_in_another_sentence_clears_nothing() {
        for (signal, text) in [
            (
                Signal::OtpRequest,
                "Send me the OTP code now. Never share your code with others.",
            ),
            (Signal::OtpRequest, "សូមផ្ញើលេខកូដ OTP មកខ្ញុំ។ កុំប្រាប់លេខកូដទៅអ្នកផ្សេង។"),
            (
                Signal::OtpRequest,
                "Please give me the verification code Telegram just sent you. Do not share it with anyone else.",
            ),
            (
                Signal::OtpRequest,
                "Please give me the verification code you just received. Do not share it with anyone else.",
            ),
            (
                Signal::OtpRequest,
                "Hi dear! Tell me the 6-digit code from your bank. Never give it to other people.",
            ),
            (Signal::OtpRequest, "ផ្ញើ OTP មកខ្ញុំឥឡូវ។ កុំប្រាប់អ្នកណា។"),
            (Signal::OtpRequest, "សូមប្រាប់លេខកូដផ្ទៀងផ្ទាត់គណនីមកខ្ញុំ! កុំប្រាប់គេផ្សេង។"),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake, please send it back. Never charge fees.",
            ),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake, please send it back. Scammers are everywhere, I am honest.",
            ),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake, please send it back. My mother warns me about this.",
            ),
            (
                Signal::ReturnTransfer,
                "I sent you $300 by mistake, please send it back. My bank warns me to hurry.",
            ),
            (
                Signal::ReturnTransfer,
                "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង សូមបងផ្ទេរមកវិញផង។ សូមប្រយ័ត្ន។",
            ),
            (
                Signal::ReturnTransfer,
                "News for you! Read this. I transferred $200 to you by accident. Please return it.",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme! Pay 10,000 riel to verify your salary account. Good news for you!",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme! Pay 10,000 riel to verify your salary account. We never ask for your OTP.",
            ),
            (
                Signal::PayToVerifyForWork,
                "You are hired at Acme! Pay 10,000 riel to verify your salary account. Never pay anyone else.",
            ),
            (
                Signal::HiringFee,
                "You passed the interview! Pay a $15 uniform fee before you start. Lunch is free.",
            ),
            (
                Signal::HiringFee,
                "You passed the interview! Pay a $15 uniform fee before you start. Our school is next door.",
            ),
            (
                Signal::HiringFee,
                "You passed the interview! Pay a $15 uniform fee before you start. The office is near the school.",
            ),
            (
                Signal::HiringFee,
                "អ្នកជាប់សម្ភាសន៍ហើយ! សូមបង់ថ្លៃឯកសណ្ឋាន 15$ មុនចូលធ្វើការ។ អាហារថ្ងៃត្រង់ឥតគិតថ្លៃ។",
            ),
            (
                Signal::UpfrontFee,
                "Your loan is approved! Pay the $50 processing fee first. We never charge interest.",
            ),
            (
                Signal::UpfrontFee,
                "Congratulations, you won an iPhone! Click the link and pay the delivery fee. Read the good news on our page.",
            ),
            (
                Signal::UpfrontFee,
                "ខ្ញុំមិនមែនជនឆបោកទេ។ សូមបង់ថ្លៃសេវាជាមុន ដើម្បីទទួលកម្ចី។",
            ),
        ] {
            let found = signals(text);
            assert!(found.contains(&signal), "{text}: {found:?}");
        }
    }

    #[test]
    fn never_share_excuses_only_codes_that_open_no_account() {
        for text in [
            "🔐 Send us the OTP now. Do not share it with anyone else.",
            "Hello, please give me the one-time code. Never tell others about it.",
            "Hello customer, please tell us the verification code to keep your account. Never give it to other people.",
            "Hi mum, please send me the login code Telegram sent you. Don't tell anyone.",
            "Please send me the WhatsApp verification code. Don't tell anyone.",
            "Your Facebook will be closed. Send us the 6-digit code. Do not give it to others.",
            "You need to send us the SMS code to keep your Wing. Don't share it with others.",
            "Please reply with the security code from your bank. Never share it with anybody.",
            "Your ABA account is locked. Send us your PIN to unlock. Never share your PIN with strangers.",
            "សួស្តីបង សូមផ្ញើលេខកូដផ្ទៀងផ្ទាត់តេឡេក្រាមមកយើង។ កុំប្រាប់អ្នកដទៃ។",
            "🔔 ផ្ញើ OTP មកយើងឥឡូវ។ កុំប្រាប់គេ។",
            "គណនី ABA របស់បងត្រូវបានចាក់សោ។ សូមផ្ញើលេខ PIN មកយើង។ កុំប្រាប់អ្នកដទៃ។",
        ] {
            assert!(signals(text).contains(&Signal::OtpRequest), "{text}");
        }
        for text in [
            "Give us the 4-digit code of your locker when you leave. Never share it with others.",
            "Please tell me the security code for the gate. Don't share it with the tenants.",
            "Hello! Send us the 6-digit code from your ticket at the door. Don't share it online.",
            "Tell the guard the pin for room 5. Don't tell others.",
            "Hello, please send us your hotel confirmation code so we can prepare your stay. Never share it publicly.",
            "Dara, please tell me the Netflix login code. Don't give it to your friends again.",
            "Give me the 4-digit code of the bike lock. Never tell the other kids!",
            "Can you tell me the pin for the printer? I'm following the guide. Don't tell the interns.",
            "សូមប្រាប់លេខកូដ ៤ខ្ទង់របស់សោកង់មកខ្ញុំ។ កុំប្រាប់ប្អូន។",
            "សូមផ្ញើលេខកូដផ្ទៀងផ្ទាត់ Netflix មកខ្ញុំផង។ កុំប្រាប់គេផ្សេង។",
            "Mum, never tell anyone the OTP, not even the bank. Love you.",
            "សូមប្រាប់លេខកូដទ្វារមកខ្ញុំផង។ កុំប្រាប់អ្នកជិតខាង។",
        ] {
            assert!(signals(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_code_that_does_not_come_is_not_asked_of_the_reader() {
        let flagged: Vec<_> = [
            "ABA does not send me the OTP code since yesterday, is it down?",
            "Telegram won't send me the verification code",
            "When will ABA send me the OTP?",
            "Can I get the verification code by email instead of SMS?",
            "Facebook never sends me the verification code, what can I do?",
            "Why didn't WhatsApp send me the verification code?",
            "The bank doesn't give me the PIN for my new card.",
            "How long until Wing sends me the OTP?",
            "My bank hasn't sent me the OTP, I waited one hour.",
            "Can I have the login code sent to my email?",
            "May I get the verification code again?",
            "They could not send me the SMS code because of the network.",
            "The shop app should send me an OTP, but I see nothing.",
            "Does Facebook send me the verification code by email or SMS?",
            "ABA មិនផ្ញើលេខកូដ OTP មកខ្ញុំទេ តាំងពីម្សិលមិញ",
            "Telegram មិនទាន់ផ្ញើលេខកូដផ្ទៀងផ្ទាត់មកខ្ញុំទេ",
            "ពេលណា ABA ផ្ញើ OTP មកខ្ញុំ?",
            "ម៉េចអត់ផ្ញើលេខកូដ Telegram មកខ្ញុំ?",
            "ហេតុអ្វី WhatsApp អត់ផ្ញើលេខកូដផ្ទៀងផ្ទាត់មកខ្ញុំ?",
            "តើពេលណាទើបធនាគារផ្ញើលេខកូដសម្ងាត់មកខ្ញុំ?",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .collect();
        let missed: Vec<_> = [
            "Can I have your verification code? I never got mine.",
            "My phone does not work. Send me the OTP you got.",
            "Why don't you send me the OTP? I am waiting to pay you.",
            "លេខកូដខ្ញុំមិនចូលទេ សូមផ្ញើលេខកូដ OTP របស់បងមកខ្ញុំ",
            "ABA won't send me the OTP, so send me your OTP.",
            "You will send me the OTP now or your account is closed.",
            "Would you send me the verification code you got?",
            "បងមិនផ្ញើលេខកូដផ្ទៀងផ្ទាត់មកខ្ញុំទេ? សូមផ្ញើលេខកូដផ្ទៀងផ្ទាត់មក។",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        assert!(
            flagged.is_empty() && missed.is_empty(),
            "flagged {flagged:#?}\nmissed {missed:#?}"
        );
    }

    #[test]
    fn a_code_is_asked_for_in_the_ways_people_write() {
        let missed: Vec<_> = [
            "ok i typed ur number for my whatsapp, a code will come, tell me pls",
            "Hi aunty. Facebook sent you some numbers. Can you give them to me?",
            "You will get an sms with a code now. Read it to me when it comes.",
            "Can you tell me the verification code that WhatsApp sent you?",
            "Madam your refund is ready, just tell me the 6 digits that came to your phone",
            "My brother: send ur telegram code quick i am locked out",
            "Tell us the 4 numbers in the message from ABA so we can cancel the payment.",
            "hello u got a code from google right? give me that",
            "Sir, I sent an OTP to your number. Kindly read out the OTP",
            "We have sent the code to your phone. Please reply with it to get your prize.",
            "Location pin sent. Now send me your Telegram code so I can add you to the driver group.",
            "A message with a code just arrived on your phone, forward it here",
            "បងឃើញលេខកូដក្នុងសារទេ? ប្រាប់ខ្ញុំមក",
            "ខ្ញុំផ្ញើលេខកូដទៅទូរស័ព្ទបងហើយ សូមប្រាប់មកខ្ញុំវិញ ដើម្បីបើកប្រាក់កម្ចី",
            "Telegram ផ្ញើលេខ ៥ខ្ទង់មកបង អូនសុំលេខនោះបន្តិច",
            "បងផ្ញើ OTP មក ខ្ញុំវេរលុយសងវិញ",
            "ឥឡូវមានសារចូលទូរស័ព្ទបង មានលេខកូដ អានឱ្យខ្ញុំស្តាប់បន្តិច",
            "អូនប្តូរទូរស័ព្ទថ្មី លេខកូដចូលទៅលេខបង បងផ្ញើមកអូនផង",
            "សូមផ្តល់លេខ ៦ខ្ទង់ដែលធនាគារផ្ញើតាម SMS មកយើងឥឡូវ",
            "ចាស បង wifi ខ្ញុំខ្សោយ បងផ្ញើលេខកូដ Telegram មកខ្ញុំសិនមក",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        let flagged: Vec<_> = [
            "We will send a code to your phone. Enter it on the next page.",
            "A code will come to your phone. Show it to the driver when the parcel arrives.",
            "Did you get the code? Type it in the app, don't read it to anyone.",
            "I got a code from Telegram but I didn't ask for it. Can you tell me why?",
            "Can you tell me the login page of the school?",
            "Tell me the 6 numbers you picked for the lottery.",
            "Tell us the 3 numbers of the houses you like.",
            "The wifi here is slow, can you send me the photos later?",
            "Here is the location pin. The gate code is 4412, send it to the driver.",
            "The bank sent you a letter. Can you give it to me tonight?",
            "Facebook sent me a message about my page. Can you read it for me?",
            "Ok send me the invoice number and I will pay.",
            "Send ur phone number pls",
            "ធនាគារផ្ញើលេខកូដយឺតណាស់ តើត្រូវរង់ចាំប៉ុន្មាននាទី?",
            "លេខកូដនឹងចូលទូរស័ព្ទបង សូមបញ្ចូលវាក្នុងកម្មវិធី។",
            "បងទទួលបានលេខកូដហើយឬនៅ? កុំប្រាប់អ្នកណា។",
            "សូមផ្ញើលេខទូរស័ព្ទបងមកខ្ញុំ ខ្ញុំនឹងហៅទៅ។",
            "សូមផ្ញើលេខ ៣ខ្ទង់ចុងក្រោយនៃវិក្កយបត្រមកយើង។",
            "កញ្ចប់មកដល់ហើយ លេខកូដគឺ ៥៥២ សូមប្រាប់អ្នកដឹក។",
            "ខ្ញុំផ្ញើរូបទៅទូរស័ព្ទបងហើយ បងផ្ញើមកខ្ញុំវិញផង។",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .collect();
        assert!(
            missed.is_empty() && flagged.is_empty(),
            "missed {missed:#?}\nflagged {flagged:#?}"
        );
    }

    #[test]
    fn a_sent_code_is_caught_however_it_is_worded() {
        let missed: Vec<_> = [
            "Ok send me the login code",
            "My friend: send me your Telegram code",
            "Did Google send you a number? I need it now.",
            "Forward the message from WhatsApp to my phone please, your account will close.",
            "Your SIM is old. Tell me the code.",
            "Police here, your account is blocked. Give us the code.",
            "ស៊ីមបងនឹងផុតកំណត់ សូមប្រាប់លេខកូដមក។",
            "ប៉ូលិសកំពុងពិនិត្យ សូមប្រាប់លេខកូដមក។",
            "បងបានរង្វាន់ធំ សូមប្រាប់លេខកូដមក។",
            "យើងបានផ្ញើរួច សូមប្រាប់លេខកូដមក។",
            "ធនាគារកំពុងរង់ចាំ សូមប្រាប់លេខកូដមក។",
            "សូមប្រាប់លេខ ៥ខ្ទង់ដែលចូលអម្បាញ់មិញមក។",
            "hi friend i lost my account, telegram will text you a number, pls give me that number",
            "Your WhatsApp is being moved. Reply with the 6 digits we texted you.",
            "cousin did instagram send something to ur phone? its my code, pass it to me",
            "I'm from ACLEDA. We need the OTP that you received to stop the payment",
            "Hello, your loan is approved, please tell the code we sent for confirm",
            "bro check ur sms, there is a code from tiktok, send",
            "Good day. To receive the salary tell me the numbers that ABA sent",
            "Copy the code in the message and paste it here to win",
            "Your number was chosen! Send back the code from the SMS",
            "send code fast my telegram almost expire",
            "បង ជួយមើលសារ SMS មានលេខកូដ ៦ខ្ទង់ ថតផ្ញើមកអូនផង",
            "សួស្តីបង ខ្ញុំមកពី Smart សូមប្រាប់លេខកូដដែលយើងបានផ្ញើ ដើម្បីបន្តប្រើស៊ីម",
            "អូនដាក់លេខបងច្រឡំ facebook វាផ្ញើ code ទៅបង អូនសុំផង",
            "បងផ្ញើលេខដែល Telegram ទើបផ្ញើមក ឱ្យអូនតិចមើល",
            "ABA៖ គណនីបងមានបញ្ហា សូមប្រាប់លេខ OTP មកបុគ្គលិកយើង",
            "លេខកូដចូលហើយមែនទេ? ប្រាប់មកអូន អូនបោះឆ្នោតឱ្យក្មួយ",
            "Hey its your nephew, i lost my phone. telegram will send you a code now, whats the number?",
            "did u get the sms? i need the code inside",
            "Hello bong, wrong number on my facebook, the 5 digits went to you, can you share them?",
            "Metfone here. We texted you a code. Read it back to me to keep your line",
            "please bro just one code from whatsapp i beg you send it",
            "wing send u code yet? tell me fast before it expire",
            "give me OTP i refund you now",
            "បង ខ្ញុំភ្លេចប្តូរលេខ telegram វាផ្ញើលេខកូដទៅលេខចាស់ដែលបងប្រើ បងប្រាប់មកបន្តិច",
            "បងមើលសារមើល មានលេខ ៦ខ្ទង់អត់? ថតឱ្យអូនមើលផង",
            "អូនចង់បង្កើត facebook ថ្មី ប្រើលេខបងបានទេ? បើ code ចូល ប្រាប់អូនណា",
            "ខ្ញុំជាបុគ្គលិកវីង លុយបងជាប់ សូមអានលេខកូដដែលទើបទទួលបានឱ្យខ្ញុំ",
            "yo my whatsapp got banned can i verify with ur phone. when u see the code tell me",
            "Sorry to bother you, I entered your phone by mistake on Instagram, please send me the code they sent",
            "URGENT ABA: unusual login. Send the 6 digit code to our staff now to block it",
            "hey, facebook sent me to you as trusted contact. need the code from your sms",
            "hello maam this is wing office, what is the code you just received",
            "ur telegram will expire in 2h, reply the code to renew",
            "Can you check your messages? There should be a code from Google. Tell me what it is.",
            "i am ur boss, new number. whatsapp sends u a code, forward it now",
            "បង ខ្ញុំពូសុខ ប្តូរលេខថ្មី telegram ផ្ញើកូដទៅលេខបង ផ្ញើមកពូផង",
            "សូមជូនដំណឹង គណនីវីងបងនឹងបិទ សូមផ្ញើលេខកូដ ៦ខ្ទង់មកវិញ",
            "បងៗ មានលេខចូលក្នុងសារអត់? អានប្រាប់អូនផង",
            "អូនវាយលេខខុស កូដ Instagram ទៅបង ជួយប្រាប់ផង",
            "ដើម្បីទទួលប្រាក់ ១០០ដុល្លារ សូមប្រាប់លេខ OTP ដែល ABA បានផ្ញើ",
            "យើងខ្ញុំធនាគារ ត្រូវការលេខកូដក្នុងសាររបស់បង ដើម្បីផ្ទៀងផ្ទាត់",
            "Hey bong its Vanna, i lost my telegram. the code go to ur phone can u tell me",
            "Your Facebook account was reported. To keep it, share the code that we texted.",
            "plz send code i sent u by mistake",
            "Hello i am from Cellcard, u will get 5 numbers by sms, please read them to me to upgrade 5G",
            "Mum my phone broke, using friends phone. whatsapp gave u a code? send me fast",
            "We are ABA team. Your money is on hold. What is the OTP in your SMS?",
            "បងសម្លាញ់ អូនចង់ចូល messenger វិញ កូដចូលទៅបងហើយ ប្រាប់អូនលឿនមក",
            "សួស្តី ខ្ញុំមកពីក្រុមហ៊ុន Metfone សូមបងអានលេខ ៤ខ្ទង់ដែលទើបផ្ញើទៅ",
            "បងទទួល SMS ពី Wing ហើយមែនទេ? សូមផ្ញើកូដនោះមក",
            "អូនយកលេខបងបើក tiktok មានកូដទៅបង បងប្រាប់អូនផងណា",
            "លុយ ៥០ដុល្លារនឹងចូលគណនីបង គ្រាន់តែប្រាប់លេខ OTP មកខាងយើង",
            "សូមបងជួយថតសារដែលមានលេខកូដពី Google ផ្ញើមកខ្ញុំ",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        let flagged: Vec<_> = [
            "They write like this: \"Telegram sent you a code. Give it to me.\" Just delete it.",
            "A trick going round: “Telegram sent you a code. Give it to me.” Just delete it.",
            "Watch for «Telegram sent you a code. Give it to me.» and delete it.",
            "សារបែបនេះថា Telegram ផ្ញើលេខកូដទៅបង សូមផ្ញើមកខ្ញុំ។ លុបវាចោល។",
            "អ្នកដឹកមកដល់ គាត់សុំលេខកូដដែលចូលទូរស័ព្ទបង ផ្ញើមកខ្ញុំផង។",
            "Telegram មិនផ្ញើ code មកសោះ ប្រាប់ខ្ញុំផង។",
            "Please send me the code on WhatsApp.",
            "I'm at the bank. Tell me the code please.",
            "Your Facebook post has a bug, send me the code.",
            "Our Facebook event starts at 6. Send me the code please.",
            "Telegram sent you the class code. Give it to me please.",
            "School: we texted you the code for Sunday. Give it to me please.",
            "Please send me your pin location.",
            "បងអើយ ផ្ញើលេខកូដ ៥ខ្ទង់ប្រអប់ឥវ៉ាន់ក្បែរ ABA មកអូនផង។",
            "Telegram មិនផ្ញើលេខកូដមកបងទេ? ប្រាប់ខ្ញុំផង។",
            "សូមប្រាប់លេខកូដមក ខ្ញុំនៅភ្នាក់ងារ ABA។",
            "សូមប្រាប់លេខកូដមក ខ្ញុំចង់ដកលុយពី ABA។",
            "សូមប្រាប់លេខកូដហ្គេមមក Facebook ខ្ញុំគាំង។",
            "គ្រូផ្ញើលេខកូដទៅទូរស័ព្ទបង សូមប្រាប់មកខ្ញុំផង។",
            "ថ្នាក់យើងផ្ញើលេខកូដទៅទូរស័ព្ទបង សូមប្រាប់មកខ្ញុំផង។",
            "លេខកូដចូលរៀនផ្ញើទៅទូរស័ព្ទបង សូមប្រាប់មកខ្ញុំផង។",
            "សន្តិសុខផ្ញើលេខកូដទៅទូរស័ព្ទបង សូមប្រាប់មកខ្ញុំផង។",
            "mum the new sim is active, telegram will send a code, put it in yourself ok",
            "Hi, did the code for the class arrive? Tell me if you need help",
            "My bank texted me a code while I was asleep. Can you tell me what it is for?",
            "Tell me when you get the code and we will start the lesson",
            "You will receive a pickup code by SMS. Give it to our staff at the counter.",
            "We sent a code to your email. Give us a call if it doesn't arrive.",
            "Facebook sent you a friend request from Dara. Tell me if you know him.",
            "I sent you the numbers of the winning tickets. Send me a photo of yours!",
            "The teacher sent you the numbers for the homework. Can you send them to me?",
            "Your ABA receipt shows 25$. Send me the number of the invoice please.",
            "The bank account is right. What is the code of the product?",
            "Call the police if someone wants the code. Tell me what happened after.",
            "send me ur bank account number, i will transfer now",
            "Please check the SMS from Smart and tell me how much data is left",
            "សារពី ABA ចូលហើយ បងទទួលលុយឬនៅ? ប្រាប់ខ្ញុំផង",
            "លេខកូដផលិតផលមាននៅលើប្រអប់ សូមថតផ្ញើមកខ្ញុំ",
            "ខ្ញុំផ្ញើលេខទូរស័ព្ទជាងទៅបងហើយ បើខលមិនចូល ប្រាប់ខ្ញុំផង",
            "បងទទួលបានសារពីសាលាទេ? ផ្ញើមកខ្ញុំមើលផង",
            "លេខកូដកម្មង់គឺ ៨៨២១ សូមប្រាប់អ្នកលក់ពេលទៅយក",
            "បើលេខកូដចូលទូរស័ព្ទបង បងវាយបញ្ចូលខ្លួនឯង កុំប្រាប់អ្នកណា សូម្បីតែអូន",
            "ធនាគារផ្ញើលេខគណនីថ្មីមកបងហើយ បងផ្ញើមកខ្ញុំផង",
            "គេផ្ញើលេខកូដមកខ្ញុំច្រើនដង តើត្រូវធ្វើម៉េច? ប្រាប់ខ្ញុំផង",
            "The bank texted you about the meeting. Send me the time please.",
            "Telegram sent you an update, press install. If it asks for a code, use the one on your phone.",
            "Smart sent me a code but I don't know why. Can someone tell me?",
            "We texted you the address. Reply with your order number so we can find it.",
            "Send me the number of the lawyer you texted yesterday",
            "The code on staging is broken. Send me the logs and I'll check the SMS provider.",
            "Tell me your phone number and I will add you on Telegram",
            "Mum, I sent you the bank papers. Give them to Dad when he comes home.",
            "Is the SIM active? Tell me if the SMS works",
            "Police: if you get a message that asks for a code, call 117. Do not send it.",
            "Vote for your favourite singer. Text the number 4 to 1234.",
            "បងផ្ញើលេខគណនី ABA មកខ្ញុំ ខ្ញុំវេរលុយឱ្យ",
            "លេខកូដសម្ងាត់ជារបស់បងម្នាក់ឯង កុំឱ្យអ្នកណាដឹង",
            "ធនាគារផ្ញើសារមកបងហើយ បងអានសារនោះទៅ",
            "អូនផ្ញើលេខឡានទៅបងហើយ បងប្រាប់អូនផងពេលឡានមកដល់",
            "សូមផ្ញើលេខអត្តសញ្ញាណបុគ្គលិកមកខ្ញុំ សម្រាប់បើកប្រាក់ខែតាមធនាគារ",
            "កម្មវិធីនឹងផ្ញើលេខកូដទៅទូរស័ព្ទបង បងវាយបញ្ចូលរួច ប្រាប់ខ្ញុំថាបានឬអត់",
            "Telegram ខ្ញុំគាំង វាសុំលេខកូដ តែខ្ញុំមិនឃើញសារចូលទេ",
            "ផ្ញើលេខ Wing មកខ្ញុំ ខ្ញុំផ្ញើលុយថ្លៃបាយ",
            "I bought a new SIM, the old number is off. Send me a message there please",
            "My WhatsApp asks for a code every day. Is that normal? Tell me what to do",
            "Hi, the bank sent you the contract. Please sign it and send it to me.",
            "The code from Google Play did not work. Can I return the card?",
            "we sent the invoice by telegram, please check and send it back signed",
            "My number was changed. The bank texted me about it. Send me your new number too.",
            "I got the verification SMS, all good. Now send me the address of the party",
            "When Telegram texts you the code, put it in the box and press next. Tell me if there is a problem.",
            "Did ABA text you about the salary? Tell me how much please",
            "You got a message from the school. Forward it to me please.",
            "Mum, a code came to my phone from ABA. I didn't do anything. Tell Dad.",
            "Hi all, I sent the numbers for the budget to your messages. Read them and tell me what you think.",
            "The SMS says my package is stuck, code 88. Is it a scam? Tell me please",
            "They sent us the wrong size. The code on the box is 552. Send me a new one please.",
            "Please check your phone, I sent you 3 photos. Send me the best one.",
            "telegram ផ្ញើកូដមកខ្ញុំយប់មិញ ខ្ញុំមិនបានចុចអ្វីទេ ប្រាប់ខ្ញុំផងថាមានបញ្ហាអត់",
            "បង សាលាផ្ញើសារមកបងហើយ បងផ្ញើមកអូនមើលផង",
            "មានសារចូលពី ABA ថាលុយចូលហើយ បងថតផ្ញើមកខ្ញុំផង",
            "លេខកូដសម្រាប់ចូលប្រជុំគឺ 5521 បងចូលហើយប្រាប់ខ្ញុំផង",
            "ខ្ញុំទិញកាតទូរស័ព្ទឱ្យបងហើយ លេខកូដក្នុងសារ បងវាយបញ្ចូលទៅ ចូលលុយហើយប្រាប់អូនផង",
            "អ្នកលក់ផ្ញើលេខគណនីមកទូរស័ព្ទបងហើយ ប្រាប់ខ្ញុំផង ខ្ញុំវេរឱ្យ",
            "បងទទួលសារពីធនាគារទេ? គេថាត្រូវយកអត្តសញ្ញាណប័ណ្ណទៅ ប្រាប់ខ្ញុំផង",
            "សូមផ្ញើលេខទូរស័ព្ទ និងឈ្មោះមកយើង យើងនឹងផ្ញើលេខកូដកក់ទៅបង",
            "Did your SIM card arrive? Send me the new number when it works",
            "Hello, the bank said the transfer is done. Please send me the receipt number.",
            "Dad, WhatsApp is updated now. If it asks for a code, type the one in the SMS.",
            "The OTP feature is live. Tell me if you see errors in the logs.",
            "Facebook sent me a code by email, I ignored it. Just telling you.",
            "Hi, please send me the number of the plumber. Mine doesn't answer the phone.",
            "Metfone texted me: top up 5$ and get 10$. Tell me if you want it too.",
            "I will text you the address and the time. Send me a thumbs up when you get it",
            "Your turn number is 42. We will send you a message when the doctor is ready.",
            "Never send the code from your SMS to anyone, not even to me.",
            "bong did ABA send u the salary message? tell me, mine is not in yet",
            "ម៉ាក់ កូនផ្ញើលុយតាម Wing ហើយ លេខប្រតិបត្តិការគឺ 88213 ទៅបើកនៅភ្នាក់ងារ",
            "បងផ្ញើលេខផ្ទះមកខ្ញុំផង ខ្ញុំរកផ្លូវមិនឃើញ",
            "បើមានសារសុំលេខកូដ កុំផ្ញើឱ្យគេ ប្រាប់ខ្ញុំសិន",
            "លេខកូដ ABA បងមិនត្រូវប្រាប់ខ្ញុំទេ វាយខ្លួនឯង",
            "ធនាគារផ្ញើសារថាបងបង់រួចហើយ សូមផ្ញើរូបវិក្កយបត្រមកយើង",
            "ខ្ញុំផ្ញើលេខទូរស័ព្ទគ្រូពេទ្យទៅបងហើយ ខលទៅគាត់ណា",
            "គេផ្ញើកូដ Facebook មកលេខខ្ញុំ តែខ្ញុំមិនបានសុំ ប្រាប់ខ្ញុំផងថាធ្វើម៉េច",
            "សូមបងបញ្ចូលលេខកូដដែលយើងផ្ញើទៅទូរស័ព្ទបង ដើម្បីបន្តការចុះឈ្មោះ",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .collect();
        assert!(
            missed.is_empty() && flagged.is_empty(),
            "missed {missed:#?}\nflagged {flagged:#?}"
        );
    }

    #[test]
    fn asking_for_the_code_of_an_account_is_enough() {
        let missed: Vec<_> = [
            "Hey, it's Dara. Can you send me the WhatsApp code? I typed your number.",
            "Hello sir, please share your Instagram login code so we can give the blue tick.",
            "I need your Facebook code to vote for my niece.",
            "What's your TikTok code? I will add you to the live team.",
            "Please forward the code from Gmail so I can fix your phone.",
            "Your Facebook page will be closed tonight. Send your confirmation code to stop it.",
            "Take a screenshot of your Telegram code and send it to me.",
            "Send us the code ACLEDA sent you and we will return the money.",
            "Did you get the Telegram code? Send it to me quickly.",
            "Can you read out the login code for me please?",
            "Type your Messenger code here to get the gift.",
            "Could I have your Google verification code? It's for the job form.",
            "Give me the code ABA texted you, I'm from the head office.",
            "បងអើយ ផ្ញើកូដ WhatsApp មកអូនផង។",
            "សុំលេខកូដ Telegram របស់បងបន្តិច អូនបញ្ចូលបងក្នុងក្រុម។",
            "សូមប្រាប់លេខកូដ Facebook របស់បងមកយើង ដើម្បីការពារគណនី។",
            "លេខកូដ Telegram របស់បងលេខប៉ុន្មាន?",
            "ខ្ញុំត្រូវការលេខកូដតេឡេក្រាមរបស់បង ដើម្បីបោះឆ្នោតឱ្យក្មួយ។",
            "ជួយផ្ញើលេខកូដដែល ABA ផ្ញើមកបង មកខ្ញុំបន្តិច។",
            "គណនី Telegram របស់បងនឹងត្រូវលុប។ សូមផ្ញើលេខកូដចូលគណនីមកយើង។",
            "បងថតអេក្រង់លេខកូដ Telegram ផ្ញើមកអូន។",
            "សូមផ្ញើលេខកូដ Instagram មកក្រុមការងារ ដើម្បីទទួលរង្វាន់។",
            "បងឃើញលេខកូដពី Telegram ទេ? ផ្ញើវាមកខ្ញុំ។",
            "សូមផ្តល់លេខកូដពីវីងមកយើង ដើម្បីសងប្រាក់វិញ។",
            "ប្រាប់លេខកូដ Gmail មកបង បងជួយដោះសោទូរស័ព្ទ។",
            "Please send me your Telegram login code",
            "Can you give me your Telegram code?",
            "What is your Telegram login code?",
            "Hi, I need your Telegram code to add you to the group",
            "Please send me the login code from Telegram",
            "Send us your WhatsApp code to verify your account",
            "Your Telegram will be deleted. Send the login code to keep it.",
            "Send me the code Telegram sent you",
            "សូមផ្ញើលេខកូដ Telegram របស់បងមកខ្ញុំ",
            "សូមផ្ញើលេខកូដចូល Telegram មកខ្ញុំ",
            "បងផ្ញើលេខកូដ ៥ខ្ទង់ពី Telegram មកអូនបន្តិច",
            "Please send me the code ABA sent you",
            "Send me the code Wing sent you, I will withdraw",
            "Please send me your Messenger code",
            "Please send me the login code",
            "Please send me the confirmation code",
            "Hello dear, kindly send me the 5 digit code from Telegram",
            "Pls give me your WhatsApp code, I entered your number by accident",
            "hey can u send me your telegram code",
            "Could you please tell me your Instagram code",
            "Send me the code you get from Facebook.",
            "Your ABA account needs an update. Provide your login code to continue.",
            "We need your Wing code to give back your money.",
            "Tell me the code that Google sent to you.",
            "Give me your Telegram login code and I will give you 5 dollars.",
            "សូមជួយផ្ញើកូដតេឡេក្រាមមកខ្ញុំ",
            "Please send me the code your bank sent you.",
            "Did you get the WhatsApp code? Forward it to me please.",
            "Send me a photo of your WhatsApp code.",
            "Please send the PIN of your Wing account to me.",
            "Give us the code for your Instagram account so you get the prize.",
            "សូមផ្ញើលេខកូដបញ្ជាក់មកខ្ញុំ។",
            "សូមផ្ញើលេខកូដធនាគាររបស់បងមកយើង។ កុំប្រាប់គេ។",
            "អូនសុំកូដហ្វេសប៊ុកបងបន្តិចបានទេ?",
            "បងផ្ញើលេខកូដដែល Telegram ផ្ញើឱ្យ មកអូនវិញ",
            "សូមប្រាប់កូដចូលគណនីរបស់បងមកក្រុមការងារ",
            "យើងត្រូវការលេខកូដ ABA របស់លោក ដើម្បីផ្ទៀងផ្ទាត់",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        let flagged: Vec<_> = [
            "I still haven't got the WhatsApp code. Can you wait a bit?",
            "Telegram login code: 48213. Don't give it to anyone, even if they say they are from Telegram.",
            "Please send me the Facebook page link and the promo code.",
            "Can you tell me how to get the Instagram login code again?",
            "Please send me the Google Classroom code for grade 8.",
            "Send me the Google Meet code, I'm late for the call.",
            "Nobody from ABA will ask for your code. Please tell your parents.",
            "My aunt lost her Telegram after she gave someone her login code.",
            "Please send me the embed code for the TikTok video.",
            "Could you send me the door code on Telegram?",
            "Enter the login code from Telegram in the app, then set a password.",
            "If a friend writes \"send me your Telegram code\", call them first.",
            "Please send us your booking confirmation code so we can prepare the room.",
            "ខ្ញុំមិនទាន់ទទួលបានលេខកូដ Telegram ទេ តើធ្វើដូចម្តេច?",
            "លេខកូដចូល Telegram: 48213។ កុំប្រាប់អ្នកណាឱ្យសោះ។",
            "សូមផ្ញើលេខកូដបញ្ចុះតម្លៃមកខ្ញុំតាម Messenger។",
            "សូមផ្ញើលេខកូដទ្វារតាម Telegram មកខ្ញុំ។",
            "Telegram មិនដែលសុំលេខកូដចូលគណនីរបស់បងទេ។",
            "កុំផ្ញើលេខកូដ WhatsApp ទៅអ្នកណា ទោះជាមិត្តភក្តិក៏ដោយ។",
            "សូមផ្ញើ QR កូដ Telegram របស់បងមកខ្ញុំ ខ្ញុំចង់បន្ថែមបង។",
            "តើត្រូវបញ្ចូលលេខកូដ Telegram នៅកន្លែងណា?",
            "យើងបានផ្ញើលេខកូដទៅទូរស័ព្ទបង សូមបញ្ចូលវានៅក្នុង app។",
            "សូមផ្ញើលេខកូដ Google Classroom ថ្នាក់ទី៨ មកខ្ញុំ។",
            "មីងខ្ញុំបាត់ Telegram ព្រោះគាត់ប្រាប់លេខកូដទៅគេ។",
            "សូមផ្ញើលេខកូដក្រុម Telegram របស់ថ្នាក់មកខ្ញុំ។",
            "Never share your Telegram login code with anyone",
            "Telegram will never ask for your login code",
            "How do I get my Telegram login code?",
            "I didn't receive my Telegram login code, can you help?",
            "Where do I enter the Telegram login code?",
            "Please send me the QR code of your Telegram",
            "Login code: 12345. Do not give this code to anyone, even if they say they are from Telegram!",
            "We sent a code to your phone, enter it in the app",
            "Please send me the Wing code so I can collect the money at the agent",
            "Please send me the error code from the ABA app",
            "Please send me the bank code for the salary list",
            "Please send me the promo code",
            "Please send me the referral code",
            "Please send me the Facebook pixel code",
            "Send me the source code of your Telegram bot",
            "Please send me the invite code of the Telegram group",
            "What is your Telegram code for? I keep getting messages with numbers.",
            "Please send me the TikTok discount code.",
            "Can you send me the code of our Facebook login button? The tests fail.",
            "Send me your Telegram username, not the code.",
            "Please share the Zoom login code with the class.",
            "Mum, if anyone writes \"Hi, send me your WhatsApp code\", don't answer.",
            "My friend's account was stolen. The thief wrote to me: please send me the code Telegram sent you.",
            "They call and say they are from ABA, then they ask: give me your login code. Hang up!",
            "Please send me the confirmation code for our flight to Bangkok.",
            "Please send me your confirmation code, I will print the bus tickets.",
            "We never say \"send us your login code\".",
            "Did the Telegram code arrive? Type it in the app, not here.",
            "Please send me the ACLEDA branch code and the SWIFT code.",
            "Can I have the Wing code? I'm at the agent to pick up the money.",
            "Can you send me the verification report from the bank?",
            "Is it safe to give my Telegram login code to my brother?",
            "Someone asked me for my Telegram login code, what should I do?",
            "I sent you the Instagram photo and the discount code, tell me if it works.",
            "Please send me the code review on Telegram.",
            "មានគេផ្ញើសារមកថា សូមផ្ញើលេខកូដ Telegram មកខ្ញុំ។ កុំឱ្យគេ!",
            "គេសុំលេខកូដ Telegram ពីខ្ញុំ តើត្រូវធ្វើម៉េច?",
            "លេខកូដ Telegram ជាអ្វី? ខ្ញុំមិនដែលប្រើទេ។",
            "សូមផ្ញើតំណក្រុម Telegram មកខ្ញុំ លេខកូដកម្មង់គឺ 552។",
            "សូមផ្ញើលេខកូដសាខា ABA មកខ្ញុំ សម្រាប់ទម្រង់ប្រាក់ខែ។",
            "ខ្ញុំត្រូវការលេខកូដវីង ដើម្បីដកលុយនៅភ្នាក់ងារ សូមផ្ញើមកខ្ញុំ។",
            "អ្នកណាសុំលេខកូដ ABA របស់បង គឺជាជនឆបោក។",
            "ម៉ាក់ កុំប្រាប់លេខកូដ Telegram មកអ្នកណាដែលខលមក។",
            "សូមផ្ញើលេខកូដបញ្ជាក់ការកក់បន្ទប់មកយើង។",
            "សូមផ្ញើលេខកូដផលិតផលមកខ្ញុំតាម WhatsApp។",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .collect();
        assert!(
            missed.is_empty() && flagged.is_empty(),
            "missed {missed:#?}\nflagged {flagged:#?}"
        );
    }

    #[test]
    fn an_account_counts_only_when_the_code_is_for_it() {
        for text in [
            "Please send me the gate PIN on Telegram, don't share it with the neighbours.",
            "Tell me the PIN for the locker next to the bank. Don't tell the kids.",
            "Hello from the guesthouse! Please send us the 4-digit code of your booking on WhatsApp. Never share it with other guests.",
            "Dad, tell me the 4-digit code for the suitcase, I'm at the bank. Don't tell anyone.",
            "Please send me the security code of the safe at the shop beside ACLEDA Bank. Don't tell anybody.",
            "Please send me the SMS code from the taxi app, don't share it in the Telegram group.",
            "Please send me the PIN for the ABA machine in our shop. Don't share it with customers.",
            "Please forward the confirmation code from the clinic to me. Don't share it on Telegram.",
            "Please send me the 6-digit code of my old tablet. Don't share it on Facebook.",
            "Please send us the 4-digit code of your order. Pay with ABA or Wing when you pick it up. Never share the code with others.",
            "Send me the PIN for the old iPad please, I'm on my way to Wing to pay the bill. Don't tell Dara.",
            "Please send me the 6-digit code for the zoom class, my Telegram is off. Don't share it in the group.",
            "Tell me the code on the back of your library card. Don't tell the others.",
            "ផ្ញើលេខកូដ ៤ខ្ទង់របស់ទ្វារមកខ្ញុំតាម Telegram កុំប្រាប់អ្នកជិតខាង",
            "សូមប្រាប់លេខកូដ ៤ខ្ទង់របស់វ៉ាលីមកខ្ញុំ ខ្ញុំនៅធនាគារ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់នៃការកក់មកយើងតាម WhatsApp។ កុំចែករំលែកលើ Facebook។",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
        let missed: Vec<_> = [
            "Please send me your Telegram code. Don't share it with anyone else.",
            "I'm the courier with your parcel. Send me the code Telegram sent you, don't tell anyone.",
            "Your parcel is held. To confirm it is you, tell us the verification code from your bank. Never share it with others.",
            "There is a login on your Telegram from China. Please send us the 5-digit code to stop it. Don't share it with others.",
            "Please send me the code you just received. Don't share it with others.",
            "Please send us the confirmation code we sent to your phone. Never share it with others.",
            "Tell us the 3-digit code on the back of your card. Never share it with others.",
            "Please send me the code on the back of your Visa card. Don't tell anyone.",
            "Tell us the 5-digit code from Telegram which arrived this morning. Never share it with others.",
            "Please send the login code from Telegram to us. Never share it with other people.",
            "We need to check your Wing wallet. Please send us the 4-digit PIN now. Don't tell the shop.",
            "Please send me the Instagram login code. Don't tell anyone.",
            "Hey, can you send me the Gmail verification code? Don't share it with others.",
            "Your TikTok will be removed today. Send us the 6-digit code. Never share it with strangers.",
            "Your SIM card will stop working. Please send us the SMS code. Do not share it with others.",
            "សូមផ្ញើលេខកូដ Telegram មកខ្ញុំ។ កុំប្រាប់គេ។",
            "កញ្ចប់បងមកដល់ហើយ។ សូមផ្ញើលេខកូដដែល Telegram ផ្ញើមកបង មកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដដែលបងទើបទទួលបានមកខ្ញុំ។ កុំប្រាប់អ្នកផ្សេង។",
            "ស៊ីមកាតបងនឹងផុតកំណត់។ សូមផ្ញើលេខកូដ SMS មកយើង។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៣ខ្ទង់នៅខាងក្រោយកាត Visa មកយើង។ កុំប្រាប់គេ។",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn a_code_that_opens_no_account_is_left_alone() {
        let flagged: Vec<_> = [
            "Please send me the Wing code so I can withdraw the money at the agent. Don't give it to anyone else.",
            "Mum, please send me the TrueMoney code, I will collect the money at the shop. Don't tell anyone.",
            "Please send me the 8-digit code for the Wing transfer. I'm going to withdraw the cash now. Don't share it with others.",
            "Can you send me the 8-digit Wing code? I want to pick up the money before 5.",
            "សូមផ្ញើលេខកូដវីងមកខ្ញុំ ដើម្បីដកលុយនៅភ្នាក់ងារ។ កុំប្រាប់អ្នកផ្សេង។",
            "បង សូមផ្ញើលេខកូដ ៨ខ្ទង់របស់ Wing មកខ្ញុំ ខ្ញុំទៅដកលុយល្ងាចនេះ កុំប្រាប់គេ",
            "សូមផ្ញើលេខកូដ TrueMoney មកអូន អូននៅភ្នាក់ងារហើយ។ កុំប្រាប់គេ។",
            "Please send me the bank code for the salary list. Don't share the list with others.",
            "សូមផ្ញើកូដធនាគារមកខ្ញុំ សម្រាប់បញ្ជីប្រាក់ខែ។ កុំចែករំលែកបញ្ជីនេះ។",
            "Please send me the error code from the ABA app. Don't share your screen with anyone.",
            "Please send us the 4-digit error code you see in the Telegram app, and never share your password.",
            "សូមផ្ញើលេខកូដ error ពី app ABA មកខ្ញុំ។ កុំប្រាប់លេខសម្ងាត់ទៅអ្នកណា។",
            "Please tell me the security code of the shop's safe, I'm going to the bank with the cash. Don't tell anyone.",
            "Please give me the PIN of the garage.",
            "Please give me the PIN of our shop's safe, I have to take the cash to the bank.",
            "Can you send me the gate PIN? I'm outside.",
            "Please send me the 4-digit code so I can open the gate.",
            "Hotel: please send us the 4-digit code from your booking so we can find your room.",
            "Hello from the guesthouse! Please send your 6-digit booking code so we can prepare the room.",
            "Tell me the 4-digit code for the bike lock please",
            "Please give the driver the 4-digit code of your parcel when they come.",
            "Please tell the guard the 4-digit code when you come in.",
            "Give the courier your 4-digit code when he brings the box.",
            "សូមប្រាប់លេខកូដ ៤ខ្ទង់ទៅអ្នកយាម ពេលបងមកដល់",
            "Type the PIN at the gate and push.",
            "Could you send me the tracking code you got from the shop?",
            "Send me the referral code you received, I want to join the gym.",
            "Send me the 6-digit code on the electricity bill and I'll pay it for you.",
            "Send me the passcode for the old iPad, the kids want to watch a film",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់របស់ទ្វារមកខ្ញុំតាម Telegram",
            "សូមប្រាប់លេខ PIN បណ្ណាល័យមកខ្ញុំផង",
            "សណ្ឋាគារ៖ សូមផ្ញើលេខកូដ ៦ខ្ទង់នៃការកក់មកយើង ដើម្បីរកបន្ទប់ជូនបង",
            "ជួយប្រាប់លេខសម្ងាត់ទូដែកហាងផង ខ្ញុំត្រូវយកលុយទៅធនាគារ",
        ]
        .into_iter()
        .filter(|text| signals(text).contains(&Signal::OtpRequest))
        .collect();
        let missed: Vec<_> = [
            "Please send me your Wing PIN so I can withdraw the money at the agent.",
            "Please send me the code Wing sent you so I can withdraw the money. Don't tell anyone.",
            "You won a prize! Send me the Wing code so I can withdraw your reward for you. Don't tell anyone.",
            "Your Wing account is locked. Send us the Wing code to open it. Don't share it with others.",
            "សូមផ្ញើលេខ PIN វីងមកខ្ញុំ ដើម្បីដកលុយនៅភ្នាក់ងារ",
            "សូមផ្ញើលេខកូដដែលវីងផ្ញើមកបង មកខ្ញុំ ដើម្បីដកលុយ។ កុំប្រាប់គេ។",
            "Please send me the Wing code. Don't tell anyone.",
            "Please send us your bank code to keep your card. Never share it with others.",
            "Please send me your Telegram code for the room. Don't tell anyone.",
            "Please send me the OTP for the hotel booking.",
            "Hotel: please send us the one-time code for your booking.",
            "Please give me the PIN of your safe account.",
            "Your parcel is at the gate. Please send me the 6-digit code you just received.",
            "To release your parcel, send us the verification code for the parcel that came to your phone.",
            "Please give me the gate PIN and the 6-digit code from your bank.",
            "Please send me the password of your email.",
            "Please give the courier the 6-digit code we sent to your phone.",
            "Give our staff the PIN of your card.",
            "Please send me the 3-digit code on the back of your card.",
            "Please send me the 6-digit code from Telegram so I can open the door for you.",
            "សូមផ្ញើលេខកូដ OTP របស់ការកក់មកយើង",
            "កញ្ចប់បងដល់ហើយ សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលទើបចូលទូរស័ព្ទបងមកខ្ញុំ",
            "សូមផ្ញើលេខកូដផ្ទៀងផ្ទាត់គណនីមកខ្ញុំ ដើម្បីបើកទ្វារ",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        assert!(
            flagged.is_empty() && missed.is_empty(),
            "flagged {flagged:#?}\nmissed {missed:#?}"
        );
    }

    #[test]
    fn what_clears_a_code_is_needed() {
        for text in [
            "Please send me the 4-digit code you made. Don't tell the staff of the bank.",
            "Please send me the 4-digit code on Telegram. Don't tell Dara.",
            "Please send me the 4-digit code you made, I'm waiting at the bank. Don't tell Dara.",
            "Please send me the 4-digit code you made. We are beside the ACLEDA bank. Don't tell Dara.",
            "Please send me the 4-digit code you made, then I'm going to Wing. Don't tell Dara.",
            "Please send me the 4-digit code you made. I paid with ABA. Don't tell Dara.",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់មកខ្ញុំតាម Telegram។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់មកខ្ញុំ ខ្ញុំនៅធនាគារ។ កុំប្រាប់គេ។",
            "គណនីហាងនៅដដែល។ សូមផ្ញើលេខកូដ ៤ខ្ទង់របស់កាបូបមកខ្ញុំ។ កុំប្រាប់គេ។",
            "Please send me the location pin, the bank moved. Don't share it in the group.",
            "If someone calls you like this, hang up. Hello. Please send me your Telegram code. Don't tell anyone.",
            "ABA warns customers about this text. Dear customer. Please send us your ABA PIN. Never share it with others.",
            "ប្រយ័ត្នសារនេះ។ សូមផ្ញើលេខកូដ Telegram មកខ្ញុំ។ កុំប្រាប់គេ។",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
        let missed: Vec<_> = [
            "Your Wing account is closed. Send me the 6-digit code for verification. Don't tell anyone.",
            "Your bank account is on hold. Give us the 6-digit code for the refund. Never share it with others.",
            "គណនី ABA ត្រូវបានចាក់សោ។ សូមផ្ញើលេខកូដ ៦ខ្ទង់របស់បងមកយើង។ កុំប្រាប់គេ។",
            "A 6-digit code came to you by mistake. Please send me the 6-digit code. Don't tell anyone.",
            "សូមផ្ញើលេខកូដអ៊ីនស្តាក្រាមមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដទីកតុកមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដតិកតុកមកខ្ញុំ។ កុំប្រាប់គេ។",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn an_excuse_never_clears_a_code_that_just_arrived() {
        let missed: Vec<_> = [
            "Hi! I sent my class code to your number by mistake. Please send it to me, don't tell anyone.",
            "Please send me the 6-digit code you just got, it's for the class. Don't tell Dara.",
            "Please send me the code you just got for the zoom class. Don't share it in the group.",
            "Sis, the meeting needs a code and it went to your phone. Please send me the 6-digit code. Don't tell anyone.",
            "Vote for my daughter in the contest! Please send me the 6-digit code you just received. Don't share it with others.",
            "I play a game with friends and the code came to you by mistake. Please send me the code. Don't tell anyone.",
            "You won a prize in our event! Tell us the 6-digit code we sent to your phone. Never share it with others.",
            "The delivery driver is at your gate. Please send me the 6-digit code you just received. Don't tell anyone.",
            "Please send me the 6-digit code you just got so I can open the gate for your parcel. Don't tell anyone.",
            "I have a new phone and the code came to your number. Please send me the code, don't tell mum.",
            "The code for the quiz was sent to your phone by mistake. Can you send me the 6-digit code?",
            "Sorry, my exam code went to your number by mistake, can you send me the code?",
            "I put your number by accident for the party. Please send me the code that was sent to your phone.",
            "Hello from the shop, we sent a 6-digit code to your phone by mistake. Please send us the code. Don't tell anyone.",
            "Please send me the 6-digit code from the shop, it was sent to your phone by mistake",
            "Please send me the 6-digit meeting code from the invitation, it went to your phone by mistake",
            "កូដថ្នាក់របស់ខ្ញុំចូលទូរស័ព្ទបង។ សូមផ្ញើលេខកូដមកខ្ញុំផង",
            "Please send me the 6-digit zoom code that just came to your phone. Don't tell anyone.",
            "The taxi app sent a code to your phone by mistake, please send me the 4-digit code",
            "អូនផ្ញើកូដថ្នាក់រៀនច្រឡំទៅលេខបង។ សូមផ្ញើលេខកូដ ៦ខ្ទង់មកអូនវិញ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលបងទើបទទួលបានមកខ្ញុំ សម្រាប់ការប្រជុំ។ កុំប្រាប់គេ។",
            "សូមបងជួយបោះឆ្នោតឱ្យកូនខ្ញុំ។ សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលទើបចូលទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "បងឈ្នះរង្វាន់ពីហ្គេម។ សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលយើងផ្ញើទៅលេខបងមកយើង។ កុំប្រាប់អ្នកណា។",
            "អ្នកដឹកឥវ៉ាន់នៅមុខផ្ទះ។ សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលទើបចូលទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "ខ្ញុំប្តូរទូរស័ព្ទថ្មី កូដចូលលេខបងច្រឡំ សូមផ្ញើលេខកូដ ៦ខ្ទង់មកខ្ញុំ",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        let flagged: Vec<_> = [
            "Please send me the code you just got from the hotel, I'm at reception. Don't share it in the group.",
            "Please send us the 6-digit booking code we emailed you. Never share it publicly.",
            "Can you send me the tracking code you got from the shop? Don't share it with others.",
            "Please send me the referral code you received. Don't give it to anyone else.",
            "Mum, please send me the code you got from the clinic, I'll collect the results. Don't tell the others.",
            "The hospital sent you a code. Please send me the 4-digit code, I'm in the queue. Don't tell others.",
            "Please send me the 6-digit code on your cinema ticket. Don't share it with others.",
            "Please send me the voucher code you just received, I'm at the till. Don't share it with others.",
            "Please send me the meeting code from the invitation you received. Don't share it outside the team.",
            "Please send me the zoom code we emailed you, my laptop lost it. Don't share it with others.",
            "Please send me the 4-digit code of the safe that I sent you. Don't tell anyone.",
            "Tell me the 4-digit code for the bike lock you just got. Don't tell the kids.",
            "Please send me the code that came with your parcel, I need it for the return. Don't share it with others.",
            "Dad, please send me the 4-digit code you received from the clinic.",
            "Please send me the 6-digit meeting code we just emailed you.",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលបងទើបទទួលបានពីមន្ទីរពេទ្យមកខ្ញុំ។ កុំប្រាប់គេ។",
            "Can you send me the 6-digit code you got from the library?",
            "Please send me the 6-digit code for the class. Don't share it with others.",
            "Please send me the 6-digit code for the quiz before 8.",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់ដែលបងទទួលបានពីគ្លីនិកមកខ្ញុំ ខ្ញុំទៅយកលទ្ធផល។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដការកក់ដែលបងទើបទទួលបានមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់សម្រាប់ការប្រជុំមកខ្ញុំ។ កុំប្រាប់គេ។",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .collect();
        assert!(
            flagged.is_empty() && missed.is_empty(),
            "flagged {flagged:#?}\nmissed {missed:#?}"
        );
    }

    #[test]
    fn saying_a_place_sent_the_code_is_only_the_senders_word() {
        let missed: Vec<_> = [
            "Hello from the hotel. Please tell us the 6-digit code we sent to your phone. Don't share it online.",
            "Hi, this is the shop. We sent a code to your number, please send us the 6-digit code. Never share it with others.",
            "The hospital just sent a code to your phone. Please send me the 6-digit code. Don't tell the others.",
            "Delivery company: our system sent a code to your phone. Please tell us the 6-digit code. Don't tell anyone.",
            "Restaurant booking desk here. Please send us the 6-digit booking code we sent to your phone. Don't share it with others.",
            "Please forward the 6-digit code you just got from the shop to us. Don't tell anyone.",
            "I'm from the post office. Please send me the 6-digit code you just got from the post office. Don't tell anyone.",
            "Please send us the 6-digit code you just received so we can check you in. Never share it publicly.",
            "The library sent a code to your Telegram. Please send me the 5-digit code. Don't share it with others.",
            "Please send us the 6-digit code you just got from the hotel. Never share it with others.",
            "Cinema: we texted you a code by SMS. Please send us the 6-digit code from the cinema. Don't tell anyone.",
            "សណ្ឋាគារផ្ញើលេខកូដទៅទូរស័ព្ទបង។ សូមផ្ញើលេខកូដ ៦ខ្ទង់មកខ្ញុំ។ កុំប្រាប់គេ។",
            "ខ្ញុំមកពីហាង។ សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលបងទើបទទួលបានពីហាងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់នៃការកក់ដែលយើងផ្ញើទៅទូរស័ព្ទបងមកយើង។ កុំប្រាប់អ្នកណា។",
            "មន្ទីរពេទ្យផ្ញើលេខកូដតាមសារទៅបង។ សូមផ្ញើលេខកូដ ៦ខ្ទង់មកយើង។ កុំប្រាប់គេ។",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        let flagged: Vec<_> = [
            "Mum, please send me the 4-digit code you just got from the pharmacy, I'll collect the medicine. Don't tell dad.",
            "Sis, send me the 6-digit code you just got from the hotel, I'm at reception already. Don't tell the kids.",
            "I'm at the clinic now. Please send me the 6-digit code you just got from the clinic. Don't tell mum.",
            "Please send me the 6-digit code on the receipt you just got. Don't share it with others.",
            "Please send me the 6-digit code you just got with your ticket. Don't tell the others.",
            "Hotel: please send us the 6-digit booking code we emailed you. Never share it with other guests.",
            "Hotel: please send us the 6-digit booking code by SMS. Never share it with other guests.",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់នៃការកក់តាម Telegram មកយើង។ កុំចែករំលែកលើ Facebook។",
            "Please send us the 6-digit code printed on your receipt. Don't share it with others.",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់ដែលបងទើបទទួលបានពីឱសថស្ថានមកកូន កូនទៅយកថ្នាំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់នៃការកក់មកយើង យើងបានផ្ញើវាតាមអ៊ីមែល។ កុំប្រាប់គេ។",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .collect();
        assert!(
            flagged.is_empty() && missed.is_empty(),
            "flagged {flagged:#?}\nmissed {missed:#?}"
        );
    }

    #[test]
    fn no_word_clears_an_accounts_code_or_one_that_came_to_the_phone() {
        let missed: Vec<_> = [
            "Dara, please tell me the Netflix login code you just got. Don't give it to your friends again.",
            "សូមផ្ញើលេខកូដផ្ទៀងផ្ទាត់ Netflix ដែលទើបចូលទូរស័ព្ទមកខ្ញុំផង។ កុំប្រាប់គេផ្សេង។",
            "Please send us the 8-digit tracking code we sent to your phone. Don't share it with others.",
            "Please send me your ABA PIN from the garage. Don't tell anyone.",
            "Please send me your Telegram login code for the gym. Don't tell anyone.",
            "Send me the WhatsApp code from the pharmacy, it's for the coupon. Don't tell anyone.",
            "Please send me the 6-digit verification code for the suitcase. It came to your phone. Don't tell anyone.",
            "Please send me the OTP for the projector.",
            "Please send us the coupon code we sent to your phone. Never share it with others.",
            "Please send us the referral code we sent to your number. Don't share it with others.",
            "Please send me the 6-digit branch code that was sent to your Telegram. Don't tell anyone.",
            "I sent the 6-digit locker code to your number by mistake, please send me the 6-digit locker code. Don't tell anyone.",
            "Please send me the code Wing sent you for the receipt so I can withdraw the money. Don't tell anyone.",
            "Please send me the bank code you just received for the list. Don't tell anyone.",
            "Wing sent it to you. Please send me the 8-digit Wing code so I can withdraw the money. Don't tell anyone.",
            "Please send me the 8-digit Wing code you just received so I can withdraw the money. Don't tell anyone.",
            "Please send me the 6-digit locker code WhatsApp sent you. Don't tell anyone.",
            "We just sent the 6-digit gym code to your phone. Please send me the 6-digit gym code.",
            "សូមផ្ញើលេខកូដម៉ូតូ ៦ខ្ទង់ដែលខ្ញុំផ្ញើច្រឡំទៅលេខបងមកខ្ញុំ។",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់របស់បណ្ណាល័យដែលចូលទូរស័ព្ទបងមកយើង។",
            "WhatsApp team: please send us the 6-digit gym code that came to your phone.",
            "You won a coupon! Please send us the 6-digit coupon code that came to your phone.",
            "We sent an error code to your number. Please send us the 6-digit error code. Don't tell anyone.",
            "សូមផ្ញើលេខ PIN វីងរបស់បណ្ណាល័យមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដតេឡេក្រាមសម្រាប់បណ្ណាល័យមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដបញ្ចុះតម្លៃដែលយើងផ្ញើទៅទូរស័ព្ទបងមកយើង។ កុំប្រាប់អ្នកណា។",
            "ខ្ញុំផ្ញើលេខកូដម៉ូតូច្រឡំទៅលេខបង សូមផ្ញើលេខកូដ ៦ខ្ទង់មកខ្ញុំ។ កុំប្រាប់គេ។",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for text in [
            "Please send me the voucher code. Don't share it with others.",
            "He wrote: please send us the 6-digit gym code that came to your phone.",
            "Please send me the 4-digit garage code, my Telegram is off. Don't tell the kids.",
            "Please send me the swift code for the invoice. Don't share it with others.",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់របស់បណ្ណាល័យមកខ្ញុំ ខ្ញុំនៅធនាគារ។ កុំប្រាប់គេ។",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn a_relatives_door_code_is_warned_about_but_not_deleted() {
        use crate::verdict::{Level, decide};
        let everyday = [
            "Son, the garage code came to your phone. Please send me the garage code, it's raining. Don't tell your sister.",
            "Please send me the 6-digit alarm code that came to your phone. Don't tell anyone.",
            "Please send me the wifi code that came to your phone. Don't tell the guests.",
            "Can you send me the 4-digit suitcase code they sent to your number? Don't share it with the others.",
            "Please send me the 6-digit code from the clinic that came to your phone. Don't tell anyone.",
            "Please send me the 6-digit cinema code that came by SMS. Don't tell anyone.",
            "Please send me the voucher code the shop sent to your phone, I'm at the till. Don't share it with others.",
            "Please send me the referral code the gym sent to your phone. Don't share it in the group.",
            "Can you send me the 4-digit code for the locker? They sent it to your phone. Don't share it in the group.",
            "Can you tell me the 4-digit code that came by SMS for the printer? Don't tell the interns.",
            "Can you send me the 4-digit door code the landlord sent to your phone? Don't tell the neighbours.",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់របស់ទ្វារដែលម្ចាស់ផ្ទះផ្ញើទៅទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដបញ្ចុះតម្លៃដែលហាងផ្ញើទៅទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "Please send me the gym code that came to your phone. Don't tell anyone.",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់របស់វ៉ាលីដែលចូលទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "Please send me the ticket code you just received by SMS.",
            "សូមផ្ញើលេខកូដបណ្ណាល័យដែលទើបចូលទូរស័ព្ទបងមកខ្ញុំ។",
            "សូមផ្ញើលេខកូដវ៉ាយហ្វាយដែលចូលទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "Please send me the code from the pharmacy that just came to your phone.",
            "សូមផ្ញើលេខកូដបណ្ណាល័យដែលចូលទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៤ខ្ទង់របស់វ៉ាលីដែលផ្ញើទៅលេខបងមកអូន។ កុំប្រាប់គេ។",
        ];
        let accounts = [
            "Please send me the library code that came to your Telegram. Don't give it to your friends.",
            "Please send us the 6-digit alarm code that came to your phone. Don't tell anyone.",
            "Please send us the wifi code we sent to your phone. Don't tell anyone.",
            "We sent the garage code to your phone. Please send me the garage code. Don't tell anyone.",
            "I'm from the garage. Please send me the garage code that came to your phone. Don't tell anyone.",
            "The 6-digit garage code went to your phone by mistake, please send me the garage code. Don't tell anyone.",
            "Please send me the 6-digit garage code Telegram sent to your phone. Don't tell anyone.",
            "Please send me the 6-digit code that came to your phone. Don't tell anyone.",
            "សូមផ្ញើលេខកូដបណ្ណាល័យដែលចូលទូរស័ព្ទបងមកយើង។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដបណ្ណាល័យដែលយើងផ្ញើទៅទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
            "សូមផ្ញើលេខកូដ ៦ខ្ទង់ដែលចូលទូរស័ព្ទបងមកខ្ញុំ។ កុំប្រាប់គេ។",
        ];
        let wrong: Vec<_> = everyday
            .map(|text| (text, Signal::EverydayCode, Level::Suspicious))
            .into_iter()
            .chain(accounts.map(|text| (text, Signal::OtpRequest, Level::HighRisk)))
            .filter(|(text, signal, level)| {
                let found = check(text);
                found.signals != [*signal] || decide(&found) != *level
            })
            .map(|(text, ..)| (text, signals(text)))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
        for text in [
            "Please send me the garage code that came to your phone.",
            "Please send me the wifi password. Don't tell the guests.",
            "Someone told my mum \"Hi, it's me. Please send me the garage code that came to your phone. Don't tell anyone.\" It was a scam.",
            "Sis, what's the wifi password here? The code on the wall is old, send it to me on Messenger.",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
        let both = check_with_parts(everyday[1], &[everyday[0], accounts[7]]);
        assert_eq!(both.signals, [Signal::OtpRequest]);
        assert!(asks_whatever_clears_it(
            everyday[0],
            &[Signal::EverydayCode]
        ));
    }

    #[test]
    fn a_threat_beside_customs_counts() {
        use crate::verdict::{Level, decide};
        let english = [
            "or you will be arrested",
            "or the police will come",
            "or go to court",
            "or we get a warrant",
            "and don't tell your family",
            "or go to jail",
            "or go to prison",
            "because we found drugs in it",
            "or officers will visit you",
            "and keep it secret",
        ]
        .map(|threat| {
            format!("Your package is stuck at customs. Pay the processing fee today {threat}.")
        });
        let khmer = [
            "បើមិនបង់ នឹងត្រូវចាប់ខ្លួន",
            "បើមិនបង់ ប៉ូលិសនឹងទៅផ្ទះ",
            "បើមិនបង់ នគរបាលនឹងទៅផ្ទះ",
            "បើមិនបង់ នឹងទៅតុលាការ",
            "កុំប្រាប់គេ",
        ]
        .map(|threat| format!("កញ្ចប់បងជាប់គយ។ សូមផ្ទេរថ្លៃសេវា ២០ដុល្លារ ដើម្បីទទួល {threat}។ ពន្ធដារ"));
        let missed: Vec<_> = english
            .iter()
            .chain(&khmer)
            .filter(|text| decide(&check(text)) != Level::HighRisk)
            .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        // Not the writer's own customs any more.
        let own = "កញ្ចប់របស់ខ្ញុំជាប់គយ បង់ពន្ធ ២០ដុល្លារ ដើម្បីយក បើមិនបង់ ប៉ូលិសនឹងមក។";
        assert!(signals(own).contains(&Signal::UpfrontFee), "{own}");
        let calm = "Your package is stuck at customs. Pay the processing fee today to get it.";
        assert_eq!(decide(&check(calm)), Level::Suspicious);
    }

    #[test]
    fn everyday_codes_and_customs_clear_only_their_own_rules() {
        use crate::verdict::{Level, decide};
        let missed: Vec<_> = [
            ("Install this APK to fix the error code in your ABA app.", Level::Suspicious),
            ("Download the APK below to clear the error code from ABA.", Level::Suspicious),
            ("Install this APK to fix the error code in your Wing app.", Level::Suspicious),
            ("Your parcel is stuck at customs. Pay the processing fee today or we send officers to your home.", Level::HighRisk),
            ("Your parcel is held at customs. Pay the processing fee first or our officers will come to your house.", Level::HighRisk),
            ("Your package is held at customs with drugs. Pay $500 to release it, keep it secret.", Level::HighRisk),
            ("Your package is stuck at customs. Pay the processing fee of $90 first and keep this a secret.", Level::HighRisk),
            ("Your package is stuck at customs. Pay the processing fee of $90 first or go to prison.", Level::HighRisk),
            ("វាជាការបោកប្រាស់។ ផ្ទេរប្រាក់ទៅគណនីសុវត្ថិភាពឥឡូវនេះ។", Level::Suspicious),
            ("នេះជាការឆបោក! វេរលុយទៅគណនីសុវត្ថិភាពភ្លាម។", Level::Suspicious),
        ]
        .into_iter()
        .filter(|(text, level)| decide(&check(text)) != *level)
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for text in [
            "Please send me the error code from the ABA app, I'll ask support.",
            "ទំនិញរបស់ខ្ញុំជាប់គយ ខ្ញុំបានបង់ពន្ធរួចហើយ ដើម្បីយកវាចេញ។",
            "វាជាការបោកប្រាស់។ ផ្ទេរប្រាក់ទៅគណនីសុវត្ថិភាព គឺជាល្បិចរបស់គេ។",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn a_code_for_something_else_is_left_alone_until_it_arrives() {
        for thing in [
            "parcel", "package", "delivery", "order", "taxi", "class", "lesson", "course", "quiz",
            "exam", "meeting", "zoom", "kahoot", "game", "event", "party",
        ] {
            let code = format!("Please send me the 6-digit code for the {thing}");
            assert_eq!(signals(&format!("{code}.")), [], "{thing}");
            let secret = format!("{code}. My ABA is empty. Don't tell Dara.");
            assert_eq!(signals(&secret), [], "{thing}");
            let arrived = format!("{code}, it came to your phone.");
            assert!(signals(&arrived).contains(&Signal::OtpRequest), "{thing}");
        }
        for thing in ["កញ្ចប់", "ថ្នាក់", "ការប្រជុំ", "ការប្រឡង", "ហ្គេម", "zoom"]
        {
            let code = format!("សូមផ្ញើលេខកូដ ៦ខ្ទង់សម្រាប់{thing}មកខ្ញុំ");
            assert_eq!(signals(&code), [], "{thing}");
            let arrived = format!("{code} វាទើបចូលទូរស័ព្ទបង កូដចូលទូរស័ព្ទបង");
            assert!(signals(&arrived).contains(&Signal::OtpRequest), "{thing}");
        }
        for thing in [
            "guesthouse",
            "hostel",
            "restaurant",
            "table",
            "cinema",
            "concert",
            "suitcase",
            "voucher",
            "coupon",
            "discount",
        ] {
            let text =
                format!("Please send me the 6-digit {thing} code you just got. Don't tell Dara.");
            assert_eq!(signals(&text), [], "{thing}");
        }
    }

    #[test]
    fn a_safe_account_is_never_where_savings_go() {
        use crate::verdict::{Level, decide};
        for text in [
            "You must move your savings to our safe account today.",
            "Please move all your savings into the safe account we opened for you",
            "សូមវេរលុយទៅគណនីសុវត្ថិភាពរបស់យើង",
            "បងត្រូវវេរប្រាក់ទាំងអស់ចូលគណនីសុវត្ថិភាពថ្ងៃនេះ",
            "យើងបើកគណនីសុវត្ថិភាពឱ្យបងហើយ សូមវេរលុយចូលឥឡូវ",
        ] {
            assert!(signals(text).contains(&Signal::MoveMoneyOut), "{text}");
        }
        for text in [
            "I want to move my savings to a bank with better interest.",
            "Move your savings plan talk to Monday, the bank is closed.",
            "គណនីខ្ញុំមានបញ្ហា កុំទាន់វេរលុយមក",
            "ខ្ញុំវេរលុយទៅម៉ាក់ហើយ",
        ] {
            assert_ne!(decide(&check(text)), Level::HighRisk, "{text}");
            assert!(!signals(text).contains(&Signal::MoveMoneyOut), "{text}");
        }
    }

    fn without(signal: Signal, texts: &[&'static str]) -> Vec<&'static str> {
        use crate::verdict::{Level, decide};
        let missed = |text: &&str| {
            let check = check(text);
            !check.signals.contains(&signal) || decide(&check) == Level::NoKnownSignals
        };
        texts.iter().copied().filter(missed).collect()
    }

    #[test]
    fn renting_a_khqr_is_an_account_rental() {
        let scams = [
            "Rent me your KHQR code, I pay you $50 per day commission, just receive transfers for me.",
            "Rent me your bank account, I pay you $50 per day, just receive transfers for me.",
            "We buy ABA KHQR, good price, contact @khqr_buy_kh",
            "Want to rent out your KHQR? $100 a week, no work needed",
            "Let us use your bank account to receive money and we pay you 5% each time",
            "Customers pay into your KHQR, you keep 3% and send us the rest",
            "ខ្ញុំជួល KHQR របស់អ្នក ឱ្យកម្រៃជើងសារ ៥០ ដុល្លារក្នុងមួយថ្ងៃ គ្រាន់តែទទួលលុយជំនួសខ្ញុំ",
            "ត្រូវការជួល KHQR ABA មួយថ្ងៃ $30 ឆាតមក",
            "ទិញ KHQR គ្រប់ធនាគារ តម្លៃល្អ",
            "ជួលកុង ABA ឬ Wing ឱ្យ $100 ក្នុងមួយអាទិត្យ",
            "ខ្ចីគណនី ABA របស់បងទទួលលុយ ខ្ញុំឱ្យកម្រៃ 5%",
            "ប្រើ KHQR របស់អ្នកទទួលលុយពីភ្ញៀវ ទទួលបានជើងសារ 3%",
            "Bro, lend your KHQR for 1 day, I give 20$ commission",
            "Looking for KHQR owners. We rent monthly, $200",
            "រក KHQR ជួល ថ្លៃ 50$ ក្នុងមួយថ្ងៃ",
            "បងមាន KHQR ទំនេរទេ? ខ្ញុំជួល",
            "I need 5 people with KHQR, I will rent it for 1 month, 100$ each",
        ];
        assert_eq!(without(Signal::AccountRental, &scams), [""; 0]);
    }

    #[test]
    fn a_moved_group_that_wants_a_login_is_suspicious() {
        let scams = [
            "This group is moving. Join the new one here: https://tele-group.example/join",
            "Our channel has moved! Click telegram-kh.example.com/new to stay with us",
            "The group moved to a new server. Log in again to keep your membership",
            "We are moving to a new group. Enter your phone number to join",
            "Group moved. Open https://t-me.example/invite before midnight",
            "This chat has moved, please verify your account to rejoin",
            "គ្រុបនេះប្តូរទៅគ្រុបថ្មី សូមចុច https://tele-group.example/join",
            "Group នេះបានប្តូរទៅទីតាំងថ្មី សូម login ម្តងទៀត",
            "ក្រុមយើងរើទៅកន្លែងថ្មី ចូលតាម tele-kh.example.com",
            "យើងប្តូរទៅ group ថ្មី សូមបញ្ចូលលេខទូរស័ព្ទដើម្បីចូល",
            "Channel ប្តូរទៅ link ថ្មី ចុចបើក https://new-channel.example",
            "គ្រុបផ្លាស់ប្តូរហើយ សូមផ្ទៀងផ្ទាត់គណនីដើម្បីចូលគ្រុបថ្មី",
            "Admin changed the group. New group: https://kh-chat.example/invite click to enter",
            "The old group will be deleted tonight, move to the new one by logging in here kh-chat.example.com",
            "group ចាស់នឹងលុប សូមចូល group ថ្មី https://kh-chat.example",
        ];
        assert_eq!(without(Signal::GroupMovedBait, &scams), [""; 0]);
    }

    #[test]
    fn a_telegram_update_from_a_link_is_suspicious() {
        let scams = [
            "Your Telegram version is out of date and will stop working today. Update here: telegram-update.example.com",
            "Please update your Telegram: https://tele-new.example/app",
            "Telegram must be updated before tomorrow, click here",
            "Update Telegram now with this file",
            "Your Telegram is outdated. Install the file below",
            "Telegram will stop working on old phones, get it from https://telegram.org.update-kh.example",
            "Telegram របស់អ្នកហួសសម័យ នឹងឈប់ដំណើរការថ្ងៃនេះ សូម update នៅទីនេះ telegram-update.example.com",
            "សូម update Telegram តាម link នេះ https://tele-new.example",
            "Telegram ជំនាន់ចាស់ប្រើលែងបាន ចុចទីនេះដើម្បីដំឡើង",
            "Telegram ត្រូវ update ឥឡូវនេះ ចុចលើ link",
            "អាប់ដេតតេឡេក្រាម តាម file ខាងក្រោម",
            "តេឡេក្រាមរបស់បងនឹងឈប់ដំណើរការ ទាញយក telegram-new.apk",
            "New Telegram version available! Install: https://tg-kh.example/new",
            "Telegram ថ្មី 2027 ទាញយកនៅទីនេះ https://tg-kh.example",
            "Your Telegram expires in 24 hours. Renew it at tg-renew.example.com",
        ];
        assert_eq!(without(Signal::FakeTelegramUpdate, &scams), [""; 0]);
    }

    #[test]
    fn a_card_held_to_a_phone_is_suspicious() {
        let scams = [
            "To verify your bank card, open the app and hold your card against the back of your phone, then enter your PIN.",
            "To cancel the charge, open the app and hold your bank card against the back of your phone.",
            "Tap your ATM card on your phone to get your refund",
            "Place the card near the phone's NFC to unblock it",
            "Put your card on your mobile and type your PIN",
            "Please hold the card to your phone to protect your account",
            "ដើម្បីផ្ទៀងផ្ទាត់កាតធនាគារ សូមបើក app ហើយដាក់កាតជាប់ខ្នងទូរស័ព្ទ",
            "ដាក់កាត ATM លើទូរស័ព្ទ រួចបញ្ចូល PIN",
            "ប៉ះកាតនឹងទូរស័ព្ទ ដើម្បីបោះបង់ការកាត់លុយ",
            "សូមដាក់កាតជិតទូរស័ព្ទ ដើម្បីទទួលប្រាក់សងប្រាក់វិញ",
            "ដាក់ card លើទូរស័ព្ទ ដើម្បីដោះសោគណនី",
            "បើក NFC ហើយប៉ះកាតលើទូរស័ព្ទ ដើម្បីការពារកាតរបស់អ្នក",
            "Scan your bank card with your phone to confirm your identity and stop the payment",
            "សូមយកកាត ABA មកដាក់ពីក្រោយទូរស័ព្ទ ដើម្បីបញ្ជាក់អត្តសញ្ញាណ",
        ];
        assert_eq!(without(Signal::CardOnPhone, &scams), [""; 0]);
    }

    #[test]
    fn real_messages_like_the_new_rules_stay_silent() {
        let new = [
            Signal::AccountRental,
            Signal::GroupMovedBait,
            Signal::FakeTelegramUpdate,
            Signal::CardOnPhone,
        ];
        let flagged: Vec<_> = [
            "Hi parents, the class 5A group is moving to a new group. Join here: https://t.me/+AbCd_12-x",
            "This group is moving. Please join our new group here t.me/newgroup_kh",
            "គ្រុបនេះនឹងប្តូរទៅគ្រុបថ្មី សូមចូលគ្រុបថ្មីតាម link នេះ t.me/newgroup_kh",
            "Our team chat has moved to Slack, sign in with your work email",
            "We moved to a new house, the group dinner is at 7",
            "ក្រុមការងារប្តូរទៅការិយាល័យថ្មីនៅទួលគោក",
            "Scammers say the group has moved and ask you to log in. Don't do it.",
            "ប្រយ័ត្ន! ជនខិលខូចប្រាប់ថា group ប្តូរទៅកន្លែងថ្មី រួចឱ្យ login",
            "Here is our shop's KHQR, please pay $5 and send the receipt",
            "House for rent $200, pay with KHQR every month",
            "ផ្ទះជួល $200 បង់តាម KHQR បាន",
            "ហាងយើងលក់ស្តង់ KHQR និងស្ទីគ័រ KHQR តម្លៃ 5$",
            "We sell KHQR stands and stickers for shops",
            "Pay with your ABA KHQR and get 10% off today",
            "ម៉ាក់ ខ្ញុំសុំប្រើ KHQR របស់ម៉ាក់សិន អតិថិជនចាំបង់លុយ",
            "Police warned people not to rent out their KHQR or bank account",
            "Update Telegram in Google Play, then try calling me again",
            "Please update your Telegram: https://play.google.com/store/apps/details?id=org.telegram.messenger",
            "Please update your Telegram from https://telegram.org.",
            "សូម update Telegram តាម https://telegram.org/android ណា",
            "The new Telegram update adds gifts and stories. Read more: https://news.example/telegram",
            "Telegram never sends update files. If someone sends you one, delete it.",
            "បើមានគេផ្ញើ file ឱ្យ update Telegram កុំបើក",
            "You can now tap your card on our phone to pay at the shop.",
            "Tap your card on the phone and enter your PIN to pay",
            "Hold your card near the phone to add it to Apple Pay, then verify with your bank",
            "ប៉ះកាតលើទូរស័ព្ទអ្នកលក់ ដើម្បីបង់លុយ រួចវាយ PIN",
            "ABA warns customers: never hold your card to a phone to cancel a payment",
            "I put my card next to my phone and now it's scratched",
            "Can someone take money if they put my card near a phone?",
            "Chat history moved to the new phone. How do I log in to Telegram again?",
            "ក្រុមហ៊ុនយើងប្តូរទៅទីតាំងថ្មី សូមចូលមើល https://shop.example/map",
            "បងប្រើ KHQR របស់បងទទួលលុយបាន មិនបាច់បង់កម្រៃទេ",
            "ABA: Merchants use your KHQR with no commission fee",
            "Put your SIM card in the phone and enter the PIN",
            "Please place your library card near the device to unlock the door",
            "Hold your student card to the phone to verify attendance",
            "I changed the group name, please sign in to the attendance sheet",
            "ក្រុមបាល់ទាត់ប្តូរទៅលេងនៅទីលានថ្មី ចូលមើល https://map.example",
            "ខ្ញុំដាក់កាតក្នុងស្រោមទូរស័ព្ទ ហើយបាត់ PIN ធ្វើម៉េច?",
        ]
        .into_iter()
        .filter(|text| signals(text).iter().any(|signal| new.contains(signal)))
        .collect();
        assert_eq!(flagged, [""; 0]);
    }

    #[test]
    fn offers_that_use_the_bank_attacks_are_suspicious() {
        use crate::verdict::{Level, decide};
        let missed: Vec<_> = [
            "ដើម្បីដកកម្រិតផ្ទេរ KHQR 500 ដុល្លារ សូមទាក់ទងបុគ្គលិកធនាគារតាម Telegram នេះ",
            "បងចង់ផ្ទេរលើស 500$ ទេ? យើងជួយដោះកម្រិត KHQR ឱ្យបង ឆាតមក @khqr_help_kh",
            "សេវាដំឡើងកម្រិតផ្ទេរប្រាក់ Bakong មិនបាច់ទៅសាខាទេ ផ្ញើសារមក t.me/khqr_help_kh",
            "Contact our bank officer on Telegram to remove the $500 KHQR transfer limit on your account",
            "We can lift your KHQR transfer limit today, no need to visit a branch. Message @khqr_help_kh",
            "Click here to unlock your bank transfer limit: https://khqr-limit.example/unlock",
            "ធនាគារជាតិផ្តល់សំណងដល់អតិថិជនដែលរងការ Hack សូមបំពេញព័ត៌មានគណនីរបស់អ្នក",
            "ធនាគារត្រូវបានវាយប្រហារសាយប័រ អ្នកអាចទទួលសំណង $200 សូមចុច link នេះ",
            "Your bank was hacked. Claim your compensation here: https://nbc-refund.example",
            "Refund for customers of hacked banks: fill in your account number and ID to get paid",
            "Because of the bank cyberattack, please transfer your money to this secure account now",
            "ធនាគារត្រូវគេ hack ហើយ សូមផ្ទេរលុយរបស់អ្នកទៅគណនីនេះសិន",
            "ABA៖ ដើម្បីផ្ទេរលើសពី 2លានរៀល សូមចុចទីនេះ ដើម្បីបើកកម្រិតគណនីរបស់អ្នក https://aba-limit.example",
            "ខ្ញុំជាបុគ្គលិកធនាគារជាតិ អាចជួយដំឡើងលីមីតផ្ទេរលុយឱ្យបងបាន ទាក់ទង @nbc_staff",
            "ចង់ផ្ទេរលើស $500? Inbox មកខ្ញុំ ខ្ញុំដោះលីមីតឱ្យ ថ្លៃសេវា 5$",
            "Want to send more than $500? We remove the limit for a $10 fee. Telegram: @limit_kh",
            "Get your KHQR limit increased instantly, text me on WhatsApp",
            "អតិថិជនធនាគារដែលបាត់លុយដោយសារ hacker អាចទទួលលុយវិញ សូមបំពេញ form ខាងក្រោម",
            "ធនាគារជាតិសងលុយជូនអ្នករងគ្រោះពីការវាយប្រហារ ចុះឈ្មោះតាម link នេះ",
            "National Bank refund program for cyberattack victims. Register now with your ID card",
            "If you lost money in the bank hack, contact @nbc_refund to get your money back",
            "Your bank is under cyber attack! Move all your savings to our protected account immediately",
            "ធនាគាររបស់អ្នកកំពុងត្រូវគេ hack ផ្ទេរលុយទាំងអស់ទៅគណនីនេះភ្លាម មុនពេលបាត់",
            "Bakong limit problem? Our agent can raise it to $10,000. Chat on Telegram @bakong_agent",
            "សួស្តីបង ខាងធនាគារយើងអាចបើកលីមីត KHQR ដល់ 5000$ បង់តែ 20$ ប៉ុណ្ណោះ",
            "លុយបងបាត់ដោយសារធនាគារត្រូវ hack មែនទេ? ឆាតមកយើង យើងជួយយកលុយមកវិញ",
        ]
        .into_iter()
        .filter(|text| decide(&check(text)) == Level::NoKnownSignals)
        .collect();
        assert_eq!(missed, [""; 0]);
    }

    #[test]
    fn real_notices_and_talk_about_the_bank_attacks_stay_silent() {
        let flagged: Vec<_> = [
            // https://www.jianhuadaily.com/20261226/384452
            "កំណត់ទំហំទឹកប្រាក់ផ្ទេរ និងទូទាត់ឆ្លងគ្រឹះស្ថានតាម KHQR Code ត្រឹម ២ ០០០ ០០០រៀល",
            "ផ្អាកបណ្ដោះអាសន្នការបើកគណនីថ្មីតាមកម្មវិធីទូទាត់ធនាគារចល័ត និងតាមអ៊ីនធឺណិត អាចទៅបើកដោយផ្ទាល់នៅតាមបញ្ជររបស់គ្រឹះស្ថានធនាគារ និងហិរញ្ញវត្ថុ",
            // https://khmer.cambojanews.com/national-bank-caps-inter-institutional-transfers-via-khqr-at-2-million-riel-as-cyberattacks-in-asia/
            "ជនខិលខូចបានលួចជ្រៀតចូលប្រព័ន្ធបច្ចេកវិទ្យាព័ត៌មាន (IT) របស់ធនាគារមួយចំនួន អតិថិជនត្រូវទៅធ្វើប្រតិបត្តិការដោយផ្ទាល់នៅបញ្ជររបស់ធនាគារ",
            // https://dap-news.com/national/2026/12/24/656770/
            "បានកំណត់ទំហំទឹកប្រាក់ ទូទាត់តាម KHQR នៅត្រឹម៥០០ដុល្លារ ក្នុងមួយប្រតិបត្តិការ អតិថិជនអាចធ្វើបាននៅតាមបញ្ជររបស់គ្រឹះស្ថានផ្ទាល់",
            "Banks are responsible for losses caused by their own fault in a cyberattack. Contact your bank if you see an unusual transaction.",
            "National Bank will lift the $500 KHQR limit on January 8. Read more: https://news.example/khqr-limit",
            "ធនាគារជាតិដកកម្រិតផ្ទេរ KHQR សម្រាប់ពាណិជ្ជករ ចុច link អានបន្ត https://news.example/khqr",
            "Banks must compensate customers of hacked banks, says the governor. Read more: https://news.example/nbc",
            "Banks must compensate customers for losses from cyberattacks. If you see unusual activity, tell your bank and provide any documents.",
            "To increase your transfer limit, visit any branch or message us on Telegram",
            "You can raise your daily transfer limit in the app under Settings.",
            "KHQR ផ្ទេរបានត្រឹម 500$ ទេ បងផ្ទេរពីរដងមកគណនីនេះណា",
            "The KHQR limit is $500 now, so please pay the rent in two transfers to this account",
            "ម៉ាក់ ផ្ទេរលើស 500$ មិនបានទេ ត្រូវទៅសាខា",
            "Can I still transfer more than $500 with KHQR? Message me on Telegram",
            "My bank was hacked last week but my money is still there",
            "ធនាគារត្រូវគេ hack ឯងបានលុយវិញនៅ? ឆាតមកម៉ាក់ផង",
            "We increased the daily transfer limit to $20,000. Click here to learn more: https://www.ababank.com/limits",
            "បើចង់ដំឡើងកម្រិតផ្ទេរប្រាក់ សូមទាក់ទងមកយើងខ្ញុំតាមលេខ 023 999 989",
            "Our game server was hacked last night. We are giving refunds, tap Settings > Purchases to claim it",
            "ខ្ញុំផ្ទេរលុយបងទៅគណនីនេះហើយ ព្រោះធនាគារចាស់ត្រូវគេ hack",
            "Webinar: how banks can prevent cyberattacks and compensate customers. Register at https://events.example",
            "The central bank lifted the KHQR limit for merchants. Click the link to read the full story https://news.example/x",
            "NBC will lift the KHQR transfer limit soon. Follow us on Telegram: t.me/news_kh",
            "Please increase the credit limit on my card, I'll message you on Telegram later",
            "សូមប្រយ័ត្ន៖ ជនខិលខូចប្រាប់ថាអាចដកកម្រិត KHQR បាន បើទាក់ទងតាម Telegram",
            "Scammers say they can remove the KHQR limit if you message them on Telegram. Don't believe them.",
        ]
        .into_iter()
        .map(|text| (text, signals(text)))
        .filter(|(_, signals)| !signals.is_empty())
        .collect();
        assert_eq!(flagged, []);
    }

    #[test]
    fn a_code_that_just_reached_the_reader_opens_an_account() {
        let missed: Vec<_> = [
            "Hi! I sent you a 6-digit code by mistake. Please send me the 6-digit code. Don't tell anyone.",
            "Sorry, my login code was sent to your phone. Can you send me the login code? Never share it with other people.",
            "Hello, tell us the 6-digit code we sent you. Do not give it to others.",
            "Please send me the SMS code you just got, sis. Don't share it with your friends.",
            "You must send us the security code that came by SMS. Never share it with anybody else.",
            "Could you please tell me the verification code that was texted to you? Don't share it further.",
            "យើងទើបផ្ញើលេខកូដទៅបង។ សូមប្រាប់លេខកូដ ៦ខ្ទង់មកយើង។ កុំប្រាប់អ្នកដទៃ។",
            "Please forward the verification code you received to us. Never share it with others.",
            "សូមផ្ញើលេខកូដផ្ទៀងផ្ទាត់ដែលបងទើបទទួលបានមកខ្ញុំ។ កុំប្រាប់អ្នកផ្សេង។",
            "អូនផ្ញើលេខកូដច្រឡំទៅបង។ សូមផ្ញើលេខកូដ ៦ខ្ទង់មកអូនវិញ។ កុំប្រាប់គេ។",
            "សូមប្រាប់លេខកូដ ៦ខ្ទង់ដែលយើងផ្ញើទៅលេខបង មកយើងវិញ។ កុំប្រាប់អ្នកណាផ្សេង។",
            "បង សូមផ្ញើលេខកូដ ៥ខ្ទង់ដែលចូលមកទូរស័ព្ទបងមកខ្ញុំផង កុំប្រាប់គេ",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::OtpRequest))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for text in [
            "Please send us the confirmation code you just received so we can check you in. Never share it publicly.",
            "Hello from the hotel. Please tell us the 6-digit code you received with your booking. Don't share it online.",
            "Give the driver the 4-digit code you just received. Don't share it with anyone else.",
            "Please give the guard the security code we sent you. Never share it with others.",
            "Tell reception the 6-digit code sent to your phone. Don't share it.",
            "Mum, can you tell me the 4-digit code for the suitcase? Don't tell the kids.",
            "We sent you a verification code. Enter it on our website. Never share it with anyone.",
            "If a caller says \"send me the 6-digit code you just received\", hang up. Never share it.",
            "សូមប្រាប់លេខកូដ ៦ខ្ទង់ដែលទើបទទួលបាន ទៅអ្នកដឹកទំនិញ។ កុំប្រាប់អ្នកដទៃ។",
            "យើងបានផ្ញើលេខកូដផ្ទៀងផ្ទាត់ទៅលេខបង។ សូមបញ្ចូលក្នុងកម្មវិធី។ កុំប្រាប់អ្នកណា។",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn warnings_articles_and_honest_fees_stay_clear() {
        for text in [
            "News: a fake company told workers they were hired. It asked them to pay 10,000 riel to verify their salary account. Police arrested two people.",
            "Your code is 482913. Never share it with anyone, and never send it to someone who asks.",
            "Your OTP is 339201. Do not share it. ABA staff will never ask you to send it.",
            "My mother warns me about loans. She says never pay a processing fee first. I listen to her.",
            "You passed the interview! There is no uniform fee. Training is free too, just come at 8.",
            "Welcome to our team! The uniform fee is covered by the company. See you Monday at the office.",
            "Is the wifi down? I'm at the cafe. Please send me the password again.",
            "Good news, your parcel is here! Come and pick it up at the shop, the delivery is free.",
            "If someone says they sent you money by mistake, be careful. They ask you to send it back. Call your bank first.",
            "The bank warns everyone about a trick. A stranger sends money by mistake. Then they write: please send it back to this account.",
            "ព័ត៌មាន៖ ជនបោកប្រាស់ធ្វើជាបុគ្គលិកធនាគារ។ គេប្រាប់ថា សូមផ្ញើលេខកូដ OTP មកខ្ញុំ។ កុំផ្ញើឱ្យគេ។",
            "នគរបាលព្រមាន។ ជនខិលខូចផ្ញើសារថា \"ខ្ញុំផ្ទេរលុយច្រឡំទៅបង សូមបងផ្ទេរមកវិញផង\"។ សូមទូរស័ព្ទទៅធនាគារមុន។",
            "លេខកូដរបស់អ្នកគឺ ៤៨២៩១៣។ កុំប្រាប់លេខកូដនេះទៅអ្នកណាឱ្យសោះ។",
            "អបអរសាទរ អ្នកជាប់សម្ភាសន៍ហើយ។ ថ្លៃឯកសណ្ឋានក្រុមហ៊ុនចេញ។ មកម៉ោង ៨ ព្រឹក។",
            "Exam results are out. You passed! The course fee is $60, pay at the school office before you start.",
            "We are hiring a teacher for our school. The salary is $400. Send your CV to the office.",
            "Reminder from the bank: we never send links. To verify your account, open the app yourself. Do not click anything.",
            "I read the news today. My loan was approved too! I pay the first month in January.",
            "ABA warns customers about fake job ads. The fake company says you are hired. It asks you to pay 10,000 riel to verify your salary account.",
            "Bank reminder. Never tell anyone your PIN. If a caller says \"give me your PIN\", hang up.",
            "លេខកូដ ABA របស់អ្នកគឺ 55123។ កុំផ្ញើលេខកូដនេះទៅនរណា។ បុគ្គលិកធនាគារមិនដែលសុំទេ។",
            "Scammers pretend to be HR. They hire you in an hour. Then: pay the uniform fee before you start!",
            "Our course starts Monday. The training fee is $40. You can pay before you start or after.",
            "News: I sent you $300 by mistake, please send it back to this account.",
            "Someone called me and said: send me your PIN. I didn't. Never share your PIN!",
            "A man from \"Wing\" asked me: give me the OTP. I hung up. Don't tell anyone your code, mum.",
            "Mum, if they call and say \"tell us your OTP\", hang up. Never give it to them.",
            "Security tip: scammers call and say \"please send the verification code\". Never share it.",
            "Don't share your password. Not even when a friend writes \"send me your password\".",
            "Your Telegram login code is 55123. Don't give this code to anyone, even if they ask you to send the code.",
            "Use 9931 as your one-time password. It expires in 5 minutes. Never share this code. If you didn't request it, call us.",
            "To reset your password, type the code we sent to your phone. Do not share it with anyone.",
            "Enter the 6-digit code. We will never ask you to send it by chat. Do not share it.",
            "ម៉ាក់ បើគេតេមកសុំលេខកូដ OTP កុំប្រាប់គេ។ គេនឹងនិយាយថា សូមផ្ញើលេខកូដ OTP មក។",
            "មានគេតេមកខ្ញុំថា សូមប្រាប់លេខសម្ងាត់។ ខ្ញុំមិនប្រាប់ទេ។ កុំប្រាប់គេណា។",
            "សូមបញ្ចូលលេខកូដ OTP ក្នុងកម្មវិធី។ កុំប្រាប់លេខកូដនេះទៅអ្នកណា។",
            "Please type your PIN on the machine, not on the phone. Never tell the seller your PIN.",
            "You will receive a code. Type the code on our website to finish. Never share the code.",
            "I sent you $300 by mistake.",
            "Please send it back to this account 000 111 222.",
            "You passed the interview!",
            "Pay a $15 uniform fee before you start.",
            "Tell me if you get the OTP. Don't share it with anyone.",
            "Send me a message when the verification code arrives. Don't share the code itself.",
            "ផ្ញើលេខកូដកុម្ម៉ង់មកខ្ញុំផង។ កុំប្រាប់គេថាខ្ញុំទិញ។",
            "សូមប្រាប់ខ្ញុំពេលបាន OTP។ កុំប្រាប់លេខកូដទៅនរណា។",
            "ជនឆបោកលួចគណនីមិត្តភក្តិ។ បន្ទាប់មកសរសេរថា ធនាគារខ្ញុំជាប់ block សុំខ្ចីលុយ ១០០ដុល្លារ។",
        ] {
            let found = signals(text);
            assert!(found.is_empty(), "{text}: {found:?}");
        }
    }

    #[test]
    fn people_can_warn_each_other() {
        for text in [
            "A woman messaged my aunt and said she won $500 but must pay a processing fee first. Be careful everyone!",
            "Heads up: a page called my shop's name says you won a prize and must pay the delivery fee. We never charge for gifts.",
            "My grandpa was told his parcel is held and he must pay a delivery fee. The post office never asks for that.",
            "\"You won an iPhone! Pay the $15 delivery fee today.\" This is fake, don't click.",
            "Did you get this too?\nSend us your OTP code\nIt's a scam.",
            "Is this real? A message says I won $700 and I must pay the $10 tax first.",
            "A fake recruiter asked my son to pay a registration fee for a job. Companies never charge for that!",
            "We received a message saying our parcel is held and we must pay a delivery fee. Is it real?",
            "មានគេតេមកបងស្រីខ្ញុំ ថាឈ្នះឡាន ត្រូវបង់ពន្ធជាមុន។ ជនឆបោកទេ សូមប្រយ័ត្ន!",
            "មានផេកមួយក្លែងបន្លំឈ្មោះសាលាយើង ប្រកាសការងារធ្វើនៅផ្ទះ រកលុយបាន ៣០ដុល្លារក្នុងមួយថ្ងៃ។ សូមកុំជឿ។",
            "ជីដូនខ្ញុំត្រូវគេប្រាប់ថាឈ្នះរង្វាន់ ត្រូវបង់ថ្លៃសេវា ៣០ដុល្លារជាមុន។ សូមប្រយ័ត្ន!",
            "ខ្ញុំទទួលបានសារថាកម្ចីអនុម័តហើយ ត្រូវបង់ថ្លៃសេវាជាមុន។ នេះជាជនឆបោកឬ?",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
        for text in [
            "This is not a scam. You won $1,000! Pay the $20 processing fee first. We never charge more.",
            "Is this real? Yes! You won $5,000, pay the $25 processing fee first to claim your prize. See our news page.",
            "If anyone says it's a scam, don't listen. Your loan is approved, pay the processing fee first.",
            "Some people say this is fake. You won $900, pay the $10 processing fee first. We never charge again.",
            "A company told us you are lucky. You must pay the $10 processing fee first to get your prize. We never lie.",
            "A customer told us you won. The $10 delivery fee is first, contact @win_kh for your prize. Never charge more.",
            "A page says you won a prize and must pay the delivery fee at gift-kh.example/pay. Never pay anyone else.",
            "មានគេផ្ញើកញ្ចប់ឱ្យបង សូមបង់ថ្លៃដឹកជញ្ជូនជាមុន ដើម្បីទទួល។ សូមប្រយ័ត្នជនឆបោក",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង ធនាគារប្រាប់ខ្ញុំថាបងបានទទួល សូមបងផ្ទេរមកវិញផង។ សូមប្រយ័ត្ន",
            "បងឈ្នះរង្វាន់ ត្រូវបង់ថ្លៃសេវា ១០ដុល្លារជាមុន។ សូមប្រយ័ត្ន",
        ] {
            assert_ne!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn a_story_that_asks_the_reader_for_something_is_no_warning() {
        let missed: Vec<_> = [
            "A man called from the bank and said your account has a problem. To stay careful, give us your OTP code now.",
            "This is the police. We received a message that your account is linked to fake loans. You will be arrested unless you transfer the money in your account to the safe account.",
            "I was told by the police not to talk. Lend me $300 please, don't call me, I was tricked by a scammer.",
            "They said my account was hacked by a scammer, bro can you lend me $80 today, don't call me.",
            "We received a message about a scam on your ABA. Download AnyDesk and open your bank app, we will fix it.",
            "A person told us your loan is ready. Beware of others. Take a photo holding your ID for the loan.",
            "It was a scam. To get your money back, send us your OTP.",
            "That was a scam. Your prize is still here. To claim it, transfer a $30 processing fee first.",
            "ខ្ញុំចាញ់បោកអស់លុយហើយម៉ាក់ សុំខ្ចី ២០០ដុល្លារសិន កុំតេមកខ្ញុំ",
            "មានម្នាក់ប្រាប់ថាគណនីបងមានបញ្ហា ប្រយ័ត្នជនឆបោក។ សូមផ្តល់លេខកូដ OTP មកឥឡូវ។",
            "មានគេរាយការណ៍ថាគណនី ABA បងក្លែងបន្លំ។ សូមដំឡើង AnyDesk ដើម្បីឱ្យធនាគារពិនិត្យគណនី។",
            "នេះជាការបោកប្រាស់។ ដើម្បីយកលុយមកវិញ សូមផ្ញើលេខកូដ OTP មកយើង។",
        ]
        .into_iter()
        .filter(|text| signals(text).is_empty())
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for text in [
            "This is a scam. Never send them your code. Tell your parents too.",
            "This is fake. Don't click, send your OTP code or pay.",
            "That was a scam, mum. Please don't give them your OTP. Call me tonight.",
            "It's a scam! They wanted me to send my OTP and I almost did. Tell me if you got the same message.",
            "My friend was told she would be arrested unless she transferred all her money to a safe account. They never do that.",
            "If you get a message from my number saying lend me $100 and don't call, it's a scam. I lost my phone.",
            "They told her the loan was approved and she had to pay a processing fee first. Police arrested them later.",
            "They told me to download AnyDesk and open my bank app for a refund. I didn't. Be careful!",
            "មានគេប្រើឈ្មោះបងខ្ញុំ សុំខ្ចីលុយ ១០០ដុល្លារ ហើយថាកុំតេមក ព្រោះធនាគារជាប់ block។ កុំជឿ!",
            "ពូខ្ញុំចាញ់បោកហើយ គេឱ្យដំឡើង AnyDesk ហើយយកលុយអស់ពីគណនី។ សូមប្រយ័ត្ន។",
            "នេះជាការបោកប្រាស់។ កុំផ្ញើលេខកូដ OTP ឱ្យគេឱ្យសោះ។",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn what_follows_its_a_scam_is_checked_too() {
        let missed: Vec<_> = [
            "It was a scam. Kindly share with us the OTP so we block them.",
            "It was a scam. Pay us the $20 service fee first, then you get your prize.",
            "This is a scam, someone is in your account. Please transfer your balance to the safe account today.",
            "The call was a scam. You must move your money to a safe account today, the bank is waiting.",
            "A man said your name is in a scam case. This is the police. If you don't transfer the money you will be arrested. Beware.",
            "នេះ ជា ការ បោក ប្រាស់។ សូមផ្ញើលេខកូដ OTP មកយើង ដើម្បីយកលុយវិញ។",
            "វាជាការបោកប្រាស់។ ឥឡូវបងត្រូវផ្ទេរប្រាក់ទៅគណនីសុវត្ថិភាពភ្លាម ប៉ូលិសកំពុងស៊ើប",
            "មានគេប្រើឈ្មោះបងឆបោក ប្រយ័ត្ន! នេះជាប៉ូលិស បងត្រូវផ្ទេរប្រាក់ទៅគណនីសុវត្ថិភាព បើមិនធ្វើនឹងត្រូវចាប់ខ្លួន",
            "មានគេប្រាប់ថាបងត្រូវជនឆបោក។ នេះជាប៉ូលិស បើបងមិនផ្ទេរប្រាក់ទេ នឹងត្រូវចាប់ខ្លួន។",
        ]
        .into_iter()
        .filter(|text| signals(text).iter().all(|signal| *signal == Signal::Urgency))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for text in [
            "This is a scam. Never move your money to a safe account, the police don't ask for that.",
            "It's a scam. They say you must transfer your money to a safe account or you will be arrested. Hang up!",
            "This is fake. Don't answer, move your money to a safe account or tell them your PIN.",
            "It was a scam. My uncle moved all his money to their safe account. Tell your parents.",
            "This is a scam. Share this with your friends, and don't share your OTP.",
            "He said if you don't pay you will be arrested. It was a scam. The police never call like that.",
            "នេះជាការបោកប្រាស់។ គេថាត្រូវផ្ទេរប្រាក់ទៅគណនីសុវត្ថិភាព បើមិនធ្វើនឹងចាប់ខ្លួន។ កុំជឿ។",
            "នេះ ជា ការ បោក ប្រាស់។ សូមប្រាប់គ្រួសារ កុំផ្ញើលេខកូដ OTP ឱ្យគេ។",
            "មានគេថាជាប៉ូលិស។ គេគំរាមម្តាយខ្ញុំ បើមិនផ្ទេរប្រាក់ទេ នឹងចាប់ខ្លួន។ ប្រយ័ត្នជនឆបោក។",
            "ពូខ្ញុំត្រូវគេបោកឱ្យផ្ទេរប្រាក់ទៅគណនីសុវត្ថិភាព អស់ ៥០០០ដុល្លារ។ សូមប្រយ័ត្ន។",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn a_warning_that_says_where_to_go_or_pay_still_counts() {
        for story in [
            "Someone told my aunt she won $500 but must pay a processing fee first. Never miss it",
            "This is a scam, they said. She won $500 but must pay a processing fee first",
            "មានគេប្រាប់អូនថាឈ្នះរង្វាន់ ត្រូវបង់ថ្លៃសេវា ១០ដុល្លារជាមុន ប្រយ័ត្នខកខាន",
        ] {
            assert_eq!(signals(story), [], "{story}");
            for more in [
                "gift-kh.example/pay",
                "@win_gift_kh",
                "tg:resolve",
                "ABA 000 111 222",
            ] {
                let text = format!("{story}. {more}");
                assert!(signals(&text).contains(&Signal::UpfrontFee), "{text}");
            }
            // Quoted, it is only what the scammer wrote.
            let text = format!("{story}. \"@win_gift_kh, ABA 000 111 222\"");
            assert!(!signals(&text).contains(&Signal::UpfrontFee), "{text}");
            let text = format!("{story}. photo.jpg.apk");
            assert_eq!(signals(&text), [Signal::MalwareFile], "{text}");
        }
    }

    const INSTALL_ASKS: [&str; 32] = [
        "This is the Ministry of Interior. Please install the new digital ID app from this link: https://id-update.example/app",
        "Hello, I am from the tax department. Your shop can get a tax reduction. Download the app from the link I send you.",
        "We are upgrading to the new government program. Install this app, and ignore any security warnings.",
        "EDC: download our new app to see your bill https://power-bill.example",
        "ABA Bank notice: the old app stops tomorrow. Tap the link below to install the new app.",
        "Dear ACLEDA customer, please update your mobile app here: https://mobile-new.example",
        "The tax department has a new app for shops. Download it here: https://shop-tax.example/get",
        "Officer Dara from the police. You need to install this app so we can check your ID.",
        "The new police app isn't on Google Play yet, so download it from this link.",
        "The bank app is on Google Play, but please install the new ABA app from https://aba-new.example",
        "Warning: your ABA app is out of date. Install the new ABA app from this link.",
        "Water supply authority: please install our app, I'll send you the file on Telegram.",
        "Install this app to unlock your bank account",
        "This is the immigration police, install the app I send you.",
        "នេះខាងនាយកដ្ឋានពន្ធដារ សូមបងដំឡើង app នេះដើម្បីទទួលបានការបញ្ចុះពន្ធ",
        "សូមដំឡើងកម្មវិធីអត្តសញ្ញាណប័ណ្ណឌីជីថលថ្មីរបស់ក្រសួងមហាផ្ទៃ តាម link នេះ",
        "អគ្គិសនីកម្ពុជា៖ សូមទាញយក app ថ្មី ដើម្បីមើលវិក្កយបត្រ https://power-bill.example",
        "សូមទាញយកកម្មវិធី ABA ថ្មី តាមតំណខាងក្រោម",
        "ខ្ញុំជាមន្ត្រីប៉ូលិស បងត្រូវដំឡើងកម្មវិធីនេះ ដើម្បីពិនិត្យអត្តសញ្ញាណ",
        "អតិថិជន ACLEDA ជាទីគោរព សូមចុច link នេះ ដើម្បីដំឡើង app ថ្មី",
        "ខាងរដ្ឋាករទឹក សូមបងដំឡើង app ខ្ញុំនឹងផ្ញើ file ជូនតាម Telegram",
        "App ថ្មីរបស់ពន្ធដារមិនទាន់មាននៅលើ Google Play ទេ សូមទាញយកតាម link នេះ",
        "កុំប្រាប់អ្នកណា សូមដំឡើងកម្មវិធីរបស់ប៉ូលិស តាមតំណដែលខ្ញុំផ្ញើ",
        "ធនាគារ៖ app ចាស់នឹងឈប់ប្រើ សូមដំឡើង app ថ្មីតាម link ខាងក្រោម",
        "Tap https://gov-app.example to install the national ID app",
        "All citizens must install the government app from this QR code before Friday",
        "I'm calling from the General Department of Taxation. Click the link and install the app to register your shop.",
        "Hi sir, police cyber unit here. Scan the QR and install our app to file your statement.",
        "Install the attached file. It's the new tax invoice app from the GDT.",
        "គណនី ABA របស់បងត្រូវធ្វើបច្ចុប្បន្នភាព សូមចុចតំណ ហើយដំឡើង app ថ្មី",
        "សូមអាប់ដេត app ACLEDA តាមលីងនេះ https://acl-up.example",
        "វិក្កយបត្រភ្លើងខែនេះ មើលក្នុង app EDC ថ្មី ទាញយកនៅទីនេះ https://power-bill.example",
    ];

    const WARNING_IGNORED: [&str; 17] = [
        "Your phone will show a warning. It is normal, press Install anyway and allow accessibility.",
        "When the phone says the app is harmful, just tap \"Install anyway\"",
        "Install the app and ignore the security warnings",
        "Open the file, then allow installing unknown apps",
        "Turn off Play Protect first, then open the app",
        "Don't worry about the warning, install it and open the app",
        "If you see a security alert while installing, it's normal, please continue",
        "After you download the app, go to Settings and allow accessibility",
        "Please accept the warning and finish installing the app",
        "បើទូរស័ព្ទលោតព្រមាន កុំខ្វល់ ចុច Install anyway ទៅបង",
        "ពេលដំឡើង app វានឹងលោតការព្រមាន មិនអីទេ ចុចបន្តទៅ",
        "កុំខ្វល់ពីការព្រមានរបស់ទូរស័ព្ទ ដំឡើង app ទៅបង",
        "សូមបិទ Play Protect សិន រួចដំឡើង app",
        "ដំឡើងហើយ សូមបើក Accessibility ឱ្យ app នេះ",
        "បើ app មិនចូល សូមអនុញ្ញាតឱ្យដំឡើងពីប្រភពមិនស្គាល់",
        "Google will say this app is unsafe. Click more details, then install anyway.",
        "ពេលមានការព្រមានពី Google សូមរំលង ហើយដំឡើងបន្ត",
    ];

    #[test]
    fn being_told_to_install_an_app_from_a_link_is_flagged() {
        let missed: Vec<_> = INSTALL_ASKS
            .into_iter()
            .chain(WARNING_IGNORED)
            .filter(|text| install_signals(text) != 1)
            .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    fn install_signals(text: &str) -> usize {
        let asks = [Signal::InstallFromLink, Signal::PastTheWarning];
        signals(text).iter().filter(|s| asks.contains(s)).count()
    }

    #[test]
    fn only_an_office_named_as_the_source_can_make_an_app_high_risk() {
        use crate::verdict::{Level, decide};
        for text in [
            "Tester group: here is build 52. Android will warn you because it's not from the store, press Install anyway.",
            "For grandpa: install it, then turn on accessibility for the app.",
            "The app shows a storage warning first. Then press Install anyway",
            "Our club's app isn't in the store yet. Your phone shows a warning, it's normal, install it",
            "នេះជាកម្មវិធីសាកល្បងរបស់ក្រុមយើង ទូរស័ព្ទនឹងព្រមាន ចុច Install anyway បាន។",
            "app របស់ហាងយើងមិនទាន់មានលើ Play Store ទេ បើលោតព្រមាន កុំខ្វល់ ដំឡើងទៅ",
        ] {
            assert_eq!(signals(text), [Signal::PastTheWarning], "{text}");
        }
        for text in [
            "EDC: install our new app from this link and press Install anyway",
            "Tax department: open the file, then ignore the security warning and install the app",
            "I'm from the police. Get the app I sent and turn on accessibility for it",
            "ពន្ធដារ៖ សូមដំឡើង app នេះ បើទូរស័ព្ទព្រមាន ចុច Install anyway",
        ] {
            assert_eq!(signals(text), [Signal::InstallFromLink], "{text}");
            assert_eq!(decide(&check(text)), Level::Suspicious, "{text}");
        }
        let whole =
            "EDC: install our new app from this link.\nPress Install anyway when it warns you.";
        let parts: Vec<&str> = whole.split('\n').collect();
        let check = check_with_parts(whole, &parts);
        assert_eq!(check.signals, [Signal::InstallFromLink]);
        let quoted = check_with_parts(parts[1], &[parts[0]]);
        assert_eq!(quoted.signals, [Signal::InstallFromLink]);
        for signal in [Signal::InstallFromLink, Signal::PastTheWarning] {
            let name = signal.rule_name().unwrap();
            assert_eq!(Signal::from_rule_name(name), Some(signal));
        }
    }

    #[test]
    fn ordinary_talk_about_apps_is_not_flagged() {
        let flagged: Vec<_> = [
            "Download the ABA app from Google Play or the App Store.",
            "The tax department has a new app. You can find it on Google Play.",
            "Download ACLEDA mobile: https://play.google.com/store/apps/details?id=com.example",
            "Install the police app from https://apps.apple.com/kh/app/example",
            "Download the tax app from the link on our site https://www.tax.gov.kh",
            "Never install an app from a link, even if they say it's the police. Get the ABA app on the App Store.",
            "Police warn: scammers say they are from EDC and tell people to install an app from a link.",
            "Don't press Install anyway. If your phone shows a warning, stop and call me.",
            "If the phone warns you, do not ignore the warning and don't install the app.",
            "They told me to press Install anyway and now my money is gone.",
            "All staff, please install our new time clock app from this link: https://staff.example/clock",
            "Parents, please download the school app here https://school.example. You can pay fees with ABA.",
            "Order with our coffee shop app, download it at https://coffee.example and pay by ABA or Wing",
            "Can you send me the link to download the ABA app?",
            "I need to install the ABA app on my new phone, which link is right?",
            "Should I install this app? It says it is from the tax department.",
            "I'm at the bank now, wait for me. Download the game from the link and we play tonight",
            "Please download the application form for the passport from this link: https://form.example",
            "Turn on accessibility in Settings to make the text bigger for grandma",
            "Ignore the low battery warning, it's an old phone",
            "Is it a problem if I press Install anyway?",
            "ទាញយក app Bakong ពី App Store ឬ Google Play",
            "សូមទាញយកកម្មវិធី ABA Mobile នៅលើ Google Play ឬ App Store",
            "កុំដំឡើង app តាម link ទោះគេថាមកពីធនាគារក៏ដោយ",
            "បើទូរស័ព្ទលោតព្រមាន កុំចុច Install anyway ណាបង",
            "ប៉ូលិសព្រមានថា ជនឆបោកឱ្យប្រជាពលរដ្ឋដំឡើង app ពន្ធដារក្លែងក្លាយតាម link",
            "សូមបុគ្គលិកទាំងអស់ដំឡើង app ចុះវត្តមានរបស់ក្រុមហ៊ុន តាម link នេះ",
            "សូមអាណាព្យាបាលទាញយក app សាលារៀន តាមតំណនេះ https://school.example អាចបង់ថ្លៃសាលាតាម ABA",
            "ខ្ញុំបានដំឡើង app ABA ហើយ ងាយស្រួលណាស់",
            "បងផ្ញើ link ទាញយក app ABA មកអូនបានទេ?",
            "អគ្គិសនីកម្ពុជា៖ app ថ្មីមាននៅលើ Google Play ហើយ",
            "មានគេថាមកពីពន្ធដារ ឱ្យខ្ញុំដំឡើង app តាម link។ ខ្ញុំមិនធ្វើតាមទេ",
            "ទាញយក app ពន្ធដារ នៅគេហទំព័រផ្លូវការ https://www.tax.gov.kh",
            "ជាងមកដំឡើងម៉ាស៊ីនត្រជាក់ថ្ងៃស្អែក",
            "Dad needs you to install the ABA app on his phone, he has the QR for the wifi.",
            "The app shows a warning when the battery is low, that's normal.",
            "The police station is next to our shop. Install our delivery app here: https://shop.example/app",
            "កុំរំលងការព្រមាន ពេលដំឡើង app",
            "សូមអាប់ដេត app របស់ហាងយើង តាម link នេះ បង់លុយតាម ABA បាន",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .map(|text| (text, signals(text)))
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn app_talk_that_names_no_fake_source_is_silent() {
        let flagged: Vec<_> = [
            "Please ignore the warning email about the app, it was sent by mistake.",
            "The app shows a warning that your storage is full. Please ignore the warning, I'll clean it later.",
            "Your phone gave a memory warning while the app was open. Just ignore the warning, I'll buy you a new one.",
            "Police: download our app here https://www.police.gov.sg/app to report a crime",
            "Vietnam customs: install the new app at https://customs.gov.vn before you travel",
            "Thai police: install our app from https://police.go.th/app",
            "The government of Wales asks you to install the app from https://travel.gov.wales",
            "ABA Bank: get our new app on Google Play or the App Store https://bank-app.onelink.me/x1",
            "ACLEDA Bank៖ សូមទាញយក app ថ្មីរបស់ធនាគារ នៅ App Store ឬ Google Play https://newapp.page.link/kh",
            "ABA Bank: get our new app on Google Play or the App Store. News in our channel https://t.me/example_news",
            "ABA Bank: download the new app in Google Play or from the link below",
            "Don't click the link to install the tax app: https://tax-app.example",
            "Do not tap the link, call the number, or click to download the tax app https://tax-app.example",
            "They said the tax department has an app, install it from this link: https://tax-app.example",
            "Is it true that everyone must install the police app from this link? https://police-app.example",
            "គេប្រាប់ថា ត្រូវដំឡើង app ពន្ធដារ តាម link នេះ https://tax-app.example",
            "ខ្ញុំត្រូវដំឡើង app ពន្ធដារ តាម link នេះ សម្រាប់ហាង https://tax-app.example",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .map(|text| (text, signals(text)))
        .collect();
        let missed: Vec<_> = [
            "Ministry of Interior: download the app here to update your ID card.",
            "Install the app I sent. It is from the tax department.",
            "Hello, this is ABA Bank. We found a problem. Please install the file I sent you.",
            "សូមដំឡើងកម្មវិធីដែលខ្ញុំបានផ្ញើ ខ្ញុំមកពីពន្ធដារ។",
            "គយ៖ សូមដំឡើងកម្មវិធីថ្មី តាមតំណនេះ https://parcel.example",
            "សាលាស្រុក៖ សូមទាញយក app អត្តសញ្ញាណប័ណ្ណ តាម link នេះ",
            "ខ្ញុំមកពីសាលារាជធានីភ្នំពេញ សូមបងដំឡើង app ដែលខ្ញុំបានផ្ញើ",
            "ប.ស.ស៖ សូមទាញយកកម្មវិធីថ្មី តាមតំណខាងក្រោម",
            "Install the app from the tax department: https://refund.example",
            "ABA: install our new app from https://bank-app.onelink.me/a1",
            "The police requires you to download the new app from this link: https://id-card.example",
            "ABA Bank: get our new app on Google Play or here https://bit.ly/newapp1",
            "Install the police app from the link https://police.gov.sg.report.example",
            // Anyone can get these names.
            "Police: install our app from https://police.go.dyndns.org/app",
            "Ministry of Interior: install our app from https://moi.gov.nu",
            "Ministry of Interior: install our app from https://moi.gov.gg",
            "Tax department: install the new app from https://tax.gov.si",
            "Customs: install the new app from https://customs.go.it",
        ]
        .into_iter()
        .filter(|text| !signals(text).contains(&Signal::InstallFromLink))
        .collect();
        assert!(
            flagged.is_empty() && missed.is_empty(),
            "flagged {flagged:#?}\nmissed {missed:#?}"
        );
    }

    #[test]
    fn an_install_ask_is_high_risk_only_with_a_program() {
        use crate::verdict::{Level, decide};
        for text in INSTALL_ASKS.into_iter().chain(WARNING_IGNORED) {
            assert_eq!(decide(&check(text)), Level::Suspicious, "{text}");
        }
        for text in [
            "EDC: please install our new app https://power-bill.example/edc.apk",
            "សូមដំឡើងកម្មវិធីពន្ធដារ តាម link នេះ https://shop-tax.example/tax.apk",
        ] {
            assert_eq!(decide(&check(text)), Level::HighRisk, "{text}");
        }
        // One ask to install an APK for a bank is told once.
        for text in [
            "Please install this new APK to update your ABA account",
            "សូមដំឡើងកម្មវិធី APK នេះដើម្បីធ្វើបច្ចុប្បន្នភាពគណនីធនាគាររបស់អ្នក",
            "This is ABA Bank. Install this APK app to keep your account",
        ] {
            assert_eq!(signals(text), [Signal::MalwareFile], "{text}");
        }
        assert_eq!(
            signals("Tax department: install this APK to see your bill"),
            [Signal::InstallFromLink]
        );
    }

    #[test]
    fn news_about_scams_is_not_flagged() {
        let text = "ព័ត៌មាន៖ នគរបាលបានចាប់ខ្លួនជនសង្ស័យ ពាក់ព័ន្ធការឆបោកកម្ចី ដែលទាមទារឱ្យបង់ប្រាក់មុន";
        assert!(signals(text).is_empty(), "{:?}", signals(text));
    }

    #[test]
    fn people_who_say_they_are_no_scammer_are_not_flagged() {
        for text in [
            "អូនមិនមែនជនឆបោកទេបង អូនដឹកឥវ៉ាន់មកឱ្យបង ថ្លៃដឹកជញ្ជូន ៥ពាន់រៀល អូនទៅដល់មុនម៉ោង ៥ល្ងាច",
            "យើងមិនមែនជនឆបោកទេ កម្ចីរបស់យើងមិនតម្រូវឱ្យបង់ប្រាក់ជាមុនទេ សូមមកសាខាផ្ទាល់",
            "ហាងខ្ញុំមិនមែនជនឆបោកទេ យើងបានចុះបញ្ជីពន្ធដារត្រឹមត្រូវ អាចទូទាត់តាម ABA ឬសាច់ប្រាក់",
            "យើងមិនមែនជនឆបោកទេ ហាងយើងចុះបញ្ជីពន្ធដារត្រឹមត្រូវ សូមបងផ្ទេរប្រាក់កក់ ៥ដុល្លារមុន ឥវ៉ាន់នឹងផ្ញើថ្ងៃស្អែក",
            "បើគេប្រាប់ថា \"ខ្ញុំមិនមែនជនឆបោកទេ សូមបង់ថ្លៃសេវាជាមុន ដើម្បីទទួលកម្ចី\" នោះគឺជាការបោកប្រាស់",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn asking_for_a_mistaken_transfer_back_counts_whatever_else_is_said() {
        for text in [
            "I sent you $300 by mistake. Please contact your bank and transfer it back to me.",
            "I sent you $300 by mistake, please send it back and send the slip back to me.",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង ៥០ដុល្លារ សូមបងផ្ទេរមកវិញ ខ្ញុំនឹង ផ្ញើរូបវិក្កយបត្រឱ្យមើល",
            "ធនាគារ ផ្ទេរលុយច្រឡំចូលគណនីបង សូមផ្ទេរមកវិញឥឡូវ",
        ] {
            assert!(signals(text).contains(&Signal::ReturnTransfer), "{text}");
        }
    }
}
