//! Codes people log in with, and codes that open no account: of a door, a booking, a bank branch or cash sent through an agent.

use std::sync::LazyLock;

use regex::Regex;

use super::{
    ACCOUNT, ACCOUNT_KM, CODE_JUST_SENT, CODE_TO_PHONE, CODE_WENT_ASTRAY, LOGS_IN, LOGS_IN_KM,
    NEVER_SHARE, Normalized, OPENS, OPENS_KM, compile,
};

const THING: &str = concat!(
    r"(?:hotel|hostel|guest ?house|booking|reservation|check[- ]?in|rooms?|doors?|gate|fence|lockers?|padlock|locks?|building|lift|elevator|garage|parking|alarm|gym",
    r"|printer|photocopier|copier|projector|tv|netflix|disney|spotify|suitcase|luggage|safe|cabinet|cupboard|drawer|box|bike|bicycle|motorbike|scooter|car",
    r"|tablet|ipad|computer|laptop|house|apartment|flat|condo|warehouse|store ?room|toilet|bathroom|library|classroom|tickets?|cinema|concert|receipt",
    r"|scratch card|(?:water|electricity|phone) bill|restaurant|table|voucher|coupon|discount|machine|shop|store|clinic|hospital|pharmacy|post office|(?:bus|delivery) company",
    r"|promo|promotion|zip|postal|area|country|dress|product|item|swift|branch|referral|tracking)",
);
const THING_KM: &str = concat!(
    r"(?:សណ្ឋាគារ|ផ្ទះសំណាក់|បន្ទប់|ការកក់|ទ្វារ|របង|ទូ(?:ដាក់|សុវត្ថិភាព|ដែក|ខោអាវ|អីវ៉ាន់)|ហិប|សោ(?:កង់|ទ្វារ|ទូ|ម៉ូតូ|វ៉ាលី|របង)|មេសោ|វ៉ាលី|យានដ្ឋាន|ឃ្លាំង|អគារ|ផ្ទះ|ជណ្តើរយន្ត",
    r"|ម៉ាស៊ីន|ទូរទស្សន៍|កង់|ម៉ូតូ|ឡាន|ថេប្លេត|កុំព្យូទ័រ|សំបុត្រ|បណ្ណាល័យ|បញ្ចុះតម្លៃ|netflix|ipad|ប្រៃសណីយ៍|សាខា|ហាង|គ្លីនិក|មន្ទីរពេទ្យ|ឱសថស្ថាន)",
);
/// What thieves say a code is for when an app has just sent it.
const EXCUSE: &str = r"(?:parcel|package|delivery|order|taxi|class|lesson|course|quiz|exam|meeting|zoom|kahoot|game|event|party)";
const EXCUSE_KM: &str = r"(?:កញ្ចប់|ឥវ៉ាន់|អីវ៉ាន់|ការដឹកជញ្ជូន|ការកម្មង់|ថ្នាក់|(?:ការ)?ប្រជុំ|(?:ការ)?ប្រឡង|ហ្គេម|zoom)";
const CODE: &str = r"(?:(?:\d[- ]digit|security|entry|door|access|confirmation|secret|sms) ){0,2}(?:code|pin|passcode|password)";
const CODE_KM: &str = r"(?:(?:លេខ)?\s?(?:កូដ|pin)|លេខសម្ងាត់)(?:\s?(?:pin|សម្ងាត់|ផ្ទៀងផ្ទាត់|\d+\s?ខ្ទង់))*";
/// "The code that you got", up to what it is a code of.
const TOLD: &str = r"(?: (?:that|which|you|they|he|she|the \w+|was|is|just|get|got|received|have|gave|sent|came|by|sms|printed|written|a|an|i|need))*";
const OF: &str =
    r" (?:of|for|from|by|on|to|at|with|in) (?:(?:the|your|my|our|this|that|a|an|his|her|their) )?";

/// The codes of the things in these lists.
fn codes_of(things: &str, things_km: &str) -> Regex {
    compile(&format!(
        concat!(
            r"\b{CODE}{TOLD}{OF}(?:[\w'’]+ ){{0,2}}?{things}\b|\b{things}(?:['’]s)? {CODE}\b",
            r"|{CODE_KM}\s?(?:(?:របស់|នៃ|សម្រាប់|លើ|ដើម្បី|បើក|ចាក់|ចូល|ពី|ដែល\s?(?:បង|អ្នក|អូន|លោក)?\s?(?:ទើប|បាន|តែ)*ទទួល(?:បាន)?ពី)\s?)*{things_km}",
        ),
        CODE = CODE,
        TOLD = TOLD,
        OF = OF,
        CODE_KM = CODE_KM,
        things = things,
        things_km = things_km,
    ))
}

/// Asking the reader to hand over `code`, in the ways people do.
fn asks_for(code: &str, code_km: &str) -> String {
    let to_me_km = r"(?:\s*|\s*[^\sa-z_.!?។][^.!?។\n]{0,40}?)មក";
    format!(
        concat!(
            r"{OPENS}(?:(?:(?:send|give|tell|forward|share|provide|text|show|read)(?: out)? (?:(?:with |to )?(?:me|us))|send|forward|share|provide|read out|reply with|(?:take|send)(?: (?:me|us))? a (?:screenshot|photo|picture) of) (?:(?:the|your|that|this) )?",
            r"|(?:i|we) (?:(?:just|only|also|still|really) )?(?:need|want) your |(?:can|could|may) (?:i|we) (?:please )?(?:have|get|see) your |what(?:['’]?s| is) your ){code}",
            r"|(?:^|[^\w\s]\s*|\b(?:the|your|a|that|this) ){code}(?:\s*|.{{0,60}}?(?:[.,!?;\n]\s*|\b(?:please|can you|could you|and|then) ))(?:send|give|forward|tell|share|read|show) (?:it|them|that)(?: back)?(?: to)? (?:me|us)\b",
            r"|{OPENS_KM}(?:(?:ផ្ញើ|ប្រាប់|ផ្តល់|ចែករំលែក|ថត(?:រូប|អេក្រង់)*)\s?{code_km}{to_me_km}|សុំ\s?{code_km}\s*(?:[^\sa-z0-9_]|$))",
            r"|(?:ខ្ញុំ|យើង|អូន)\s?ត្រូវការ\s?{code_km}\s?(?:របស់)?\s?(?:បង|អ្នក|លោក)",
            r"|{code_km}\s?(?:របស់)?\s?(?:បង|អ្នក|លោក)\s?(?:លេខ|ជា)?(?:ប៉ុន្មាន|អ្វី|អី)",
            r"|{code_km}[^.!?។\na-z]{{0,20}}[.!?។\n]\s*(?:សូម|ជួយ)?\s?(?:ផ្ញើ|ប្រាប់)(?:វា)?\s?មក\s?(?:ខ្ញុំ|យើង|អូន|បង)",
        ),
        OPENS = OPENS,
        OPENS_KM = OPENS_KM,
        code = code,
        code_km = code_km,
        to_me_km = to_me_km,
    )
}

/// Whether the text asks the reader for the code of an account people log in to.
pub(super) fn asks_for_a_login(text: &Normalized) -> bool {
    // Not "the Facebook code snippet".
    const END: &str = r"(?:\s*(?:[.,!?;:\n]|$)| (?:so|to|now|and|before|please|or|on|by|via|you|that|which|because|i|we|here|from|just|quickly|for (?:me|us))\b)";
    // "Your Telegram code", "the login code", "the code from your bank", "the code ABA sent you".
    static LOGIN: LazyLock<Regex> = LazyLock::new(|| {
        let kind = r"(?:log-?in|sign-?in|verification)";
        let code = format!(
            concat!(
                r"(?:{LOGS_IN}(?:['’]s)? (?:(?:account|app|bank|mobile|new|sms|security|\d[- ]digit) ){{0,3}}(?:(?:{kind}|confirmation) code|(?:code|pin){END})",
                r"|(?:(?:{kind}|confirmation|sms|security|new|\d[- ]digit) ){{0,2}}(?:code|pin){TOLD} (?:from|of|for|into) (?:(?:the|your|my|our) )?(?:{LOGS_IN}|your (?:bank|wallet|account))(?: (?:account|app|bank|card|login|page|profile))?{END}",
                r"|(?:\d[- ]digit )?code (?:(?:that|which) )?(?:(?:the|your) )?(?:{LOGS_IN}|bank) (?:(?:has|have|just|bank) )*(?:sent|sends?|texted|gave)\b",
                r"|{kind} code{END})",
            ),
            LOGS_IN = LOGS_IN,
            TOLD = TOLD,
            END = END,
            kind = kind,
        );
        let code_km = format!(
            r"(?:លេខ)?\s?(?:កូដ|pin|សម្ងាត់)(?:pin|sms|ផ្ទៀងផ្ទាត់|បញ្ជាក់|សម្ងាត់|\d+\s?ខ្ទង់|\s)*(?:(?:របស់|ពី|នៃ|ដែល|សម្រាប់|ចូល|គណនី|\s)*(?:{LOGS_IN}|{LOGS_IN_KM})|ចូល\s?គណនី)"
        );
        let asks = asks_for(&code, &code_km);
        compile(&format!(
            r"{asks}|{OPENS}(?:type|enter|put|write) (?:(?:the|your) )?(?:{LOGS_IN}|{kind})(?: \w+)?? code here\b"
        ))
    });
    // Hotels and shops confirm things with one too, and then name them.
    static CONFIRMATION: LazyLock<Regex> = LazyLock::new(|| {
        compile(&asks_for(
            &format!("confirmation code{END}"),
            r"(?:លេខ)?កូដ\s?បញ្ជាក់",
        ))
    });
    static A_THING: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"\b(?:{THING}|{EXCUSE})\b|{THING_KM}|{EXCUSE_KM}|\bcheck you in\b"
        ))
    });
    text.matches(&LOGIN) || text.matches(&CONFIRMATION) && !text.matches(&A_THING)
}

static WIFI: LazyLock<Regex> = LazyLock::new(|| compile(r"wi-?fi ?|វ៉ាយហ្វាយ"));

/// Leaves out "ABA doesn't send me the code" and "when will they send it", but not "you should".
fn without_complaints(text: &Normalized) -> Normalized {
    static COMPLAINT: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"(?P<end>\b(?:you|u) {OTHERS}\b|\b(?:why )?{OTHERS} (?:you|u)\b|(?:បើ|បង|អ្នក|លោក)\s?(?:មិន|អត់|ម៉េច))",
                r"|\b(?:{OTHERS}|when (?:do|is|can)|why|how (?:long|soon))\b[^.!?,\n]{{0,40}}?\b(?:send|sends|sending|sent|give|gives|giving|gave|text|texts|texted) (?:me|us)\b[^.!?,\n]{{0,40}}?\b(?:code|otp|pin|password|passcode)\b",
                r"|(?:(?:មិន|អត់)\s?(?:(?:ទាន់|បាន|ដែល|ឃើញ|ព្រម)\s?)*|(?:ពេលណា|ថ្ងៃណា|ម៉េច|ហេតុអ្វី)[^។!?\n]{{0,30}}?)(?:ផ្ញើ|ផ្តល់|ឱ្យ)[^។!?\n]{{0,30}}?(?:កូដ|otp|pin|សម្ងាត់)",
            ),
            OTHERS = r"(?:(?:do|does|did|is|are|was|has|have|had|could|can|will|would)n['’]?t|(?:could |can)?not|won['’]?t|never|does|did|will|would|should)",
        ))
    });
    text.leaving_out(&COMPLAINT)
}

/// Whether the code came to the reader's phone, number, SMS or Telegram.
fn came(text: &Normalized) -> bool {
    // Not "send us the booking code by SMS".
    static CAME: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"{CODE_WENT_ASTRAY}|\b(?:code|it)\b[^.!?\n]{{0,30}}\b(?:came|arrived|sent|texted|got|received) by (?:sms|text)\b"
        ))
    });
    text.matches(&CAME)
}

/// The text without its word for wifi, whose password may be asked for, when the code came to the
/// reader's phone and is new or to be kept secret.
pub(super) fn sent_to_the_reader(text: &Normalized) -> Option<Normalized> {
    static SIGN: LazyLock<Regex> =
        LazyLock::new(|| compile(&format!(r"{NEVER_SHARE}|\bjust\b|ទើប")));
    let text = without_complaints(text);
    (came(&text) && text.matches(&SIGN)).then(|| text.leaving_out(&WIFI))
}

/// Whether a stranger asks for a code that has just come, whatever it's said to be for.
fn a_stranger_asks(text: &Normalized) -> bool {
    static JUST_SENT: LazyLock<Regex> = LazyLock::new(|| compile(CODE_JUST_SENT));
    // Anyone can say they are the hotel, or that it was a mistake.
    static A_PRETEXT: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"\b(?:send|give|tell|forward|provide) (?:to )?us\b|\bto us\b|\bwe (?:(?:have|just) )*(?:sent|texted)\b|\b(?:i am|i['’]m) from\b|មក(?:កាន់)?\s?យើង|យើង\s?(?:បាន|ទើប)?\s?ផ្ញើ|មកពី|\bby (?:mistake|accident)\b|ច្រឡំ|ច្រលំ",
        )
    });
    text.matches(&A_PRETEXT) && (came(text) || text.matches(&JUST_SENT))
}

/// Leaves out the codes that open no account, such as a door's or a booking's.
pub(super) fn leave_out_everyday(text: &Normalized) -> Normalized {
    static AN_ACCOUNTS: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b{ACCOUNT}(?:['’]s)? (?:\w+ ){{0,2}}?{CODE}\b|\b{CODE}{TOLD}{OF}(?:\w+ ){{0,1}}?{ACCOUNT}\b",
                r"|\b{CODE}[^.!?\n]{{0,20}}\b{ACCOUNT} (?:(?:has|have|just) )*(?:sent|sends?|texted|gave)\b",
                r"|\b(?:otp|qr|one[- ]time|verification|log-?in)\b|ផ្ទៀងផ្ទាត់",
            ),
            ACCOUNT = ACCOUNT,
            CODE = CODE,
            TOLD = TOLD,
            OF = OF,
        ))
    });
    static ARRIVED: LazyLock<Regex> =
        LazyLock::new(|| compile(&format!("{CODE_JUST_SENT}|{CODE_TO_PHONE}")));
    static AN_ERROR: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b(?:\d[- ]digit )?error code\b(?:{TOLD}{OF}(?:\w+ )?{ACCOUNT}(?: app)?\b)?",
                r"|កូដ\s?(?:error|កំហុស)(?:\s?(?:របស់|ពី|ក្នុង|លើ|នៃ)\s?(?:កម្មវិធី|app)?\s?(?:{ACCOUNT}|{ACCOUNT_KM}))?",
            ),
            TOLD = TOLD,
            OF = OF,
            ACCOUNT = ACCOUNT,
            ACCOUNT_KM = ACCOUNT_KM,
        ))
    });
    static BANK_CODE: LazyLock<Regex> =
        LazyLock::new(|| compile(r"\bbank(?:['’]s)? code\b|កូដ\s?(?:របស់\s?)?ធនាគារ"));
    static ON_A_LIST: LazyLock<Regex> = LazyLock::new(|| {
        compile(r"\b(?:salary|payroll|list|form|invoice)\b|ប្រាក់ខែ|បៀវត្ស|បញ្ជី|ទម្រង់|វិក្កយបត្រ")
    });
    // Money sent through an agent is paid out against a code.
    static CASH_CODE: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:wing|true ?money) (?:transfer )?(?:\d[- ]digit )?code\b|\b(?:\d[- ]digit )?code (?:of|for|from) (?:(?:the|my|our) )?(?:wing|true ?money)\b",
            r"|(?:លេខ)?កូដ\s?(?:\d+\s?ខ្ទង់\s?)?(?:(?:របស់|ពី|នៃ|សម្រាប់)\s?)?(?:វីង|wing|ទ្រូម៉ាន់នី|true ?money)",
        ))
    });
    static TAKES_CASH: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"\b(?:withdraw|collect|cash out|pick up|take out)(?:ing)? (?:(?:the|my|our|it) )?(?:money|cash|transfer)\b|(?:ដក|បើក|យក|ទទួល)\s?(?:លុយ|ប្រាក់)|ភ្នាក់ងារ",
        )
    });
    static NOT_CASH: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:wing|true ?money) (?:(?:has|have|just) )*(?:sent|sends?|texted|gave)\b",
            r"|\b(?:prize|reward|won|bonus|loan|refund|accounts?)\b|រង្វាន់|គណនី|កម្ចី",
        ))
    });
    static OF_A_THING: LazyLock<Regex> = LazyLock::new(|| codes_of(THING, THING_KM));
    static AN_EXCUSE: LazyLock<Regex> = LazyLock::new(|| {
        let opens = r"(?:(?:so|and|then)(?: that)? (?:i|we)(?: can|['’]ll| will)?|to|that) (?:opens?|unlocks?|enter|get into|check|find|print|use) (?:(?:the|your|my|our) )?(?:\w+ )?";
        let to_someone = r"\b(?:give|tell|show) (?:the |your |our )?(?:driver|rider|courier|guard|receptionist|reception)";
        let asks = codes_of(EXCUSE, EXCUSE_KM);
        compile(&format!(
            r"{asks}|\b{CODE}{TOLD} {opens}(?:{THING}|{EXCUSE})\b|{to_someone} (?:the |your |that )?{CODE}\b|{CODE_KM}\s?(?:ទៅ|ឱ្យ)\s?(?:អ្នកដឹក|អ្នកយាម|អ្នកទទួលភ្ញៀវ)"
        ))
    });

    let text = &without_complaints(text);
    if a_stranger_asks(text) {
        return text.leaving_out(&WIFI);
    }
    let arrived = text.matches(&ARRIVED);
    let mut left = text.leaving_out(&AN_ERROR);
    if !arrived && left.matches(&ON_A_LIST) {
        left = left.leaving_out(&BANK_CODE);
    }
    if !arrived && left.matches(&TAKES_CASH) && !left.matches(&NOT_CASH) {
        left = left.leaving_out(&CASH_CODE);
    }
    if left.matches(&AN_ACCOUNTS) {
        return left;
    }
    if !arrived {
        left = left.leaving_out(&AN_EXCUSE);
    }
    left.leaving_out(&OF_A_THING)
}
