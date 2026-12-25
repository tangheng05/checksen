//! Codes that open no account: of a door, a booking, a bank branch or cash sent through an agent.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::{
    ACCOUNT, ACCOUNT_KM, CODE_JUST_SENT, CODE_TO_PHONE, MISTAKE, Normalized, PLACE, compile,
};

const THING: &str = concat!(
    r"(?:hotel|hostel|guest ?house|booking|reservation|check[- ]?in|rooms?|doors?|gate|fence|lockers?|padlock|locks?|building|lift|elevator|garage|parking|alarm|gym",
    r"|printer|photocopier|copier|projector|tv|netflix|disney|spotify|suitcase|luggage|safe|safe box|cabinet|cupboard|drawer|box|bike|bicycle|motorbike|scooter|car",
    r"|tablet|ipad|computer|laptop|house|apartment|flat|condo|warehouse|store ?room|toilet|bathroom|library|classroom|tickets?|cinema|concert",
    r"|scratch card|(?:water|electricity|phone) bill|restaurant|table|voucher|coupon|discount|machine)",
);
/// What thieves say a code is for when an app has just sent it.
const EXCUSE: &str = r"(?:parcel|package|delivery|order|taxi|class|lesson|course|quiz|exam|meeting|zoom|kahoot|game|event|party)";
const THING_KM: &str = concat!(
    r"(?:សណ្ឋាគារ|ផ្ទះសំណាក់|បន្ទប់|ការកក់|ទ្វារ|របង|ទូ(?:ដាក់|សុវត្ថិភាព|ដែក|ខោអាវ|អីវ៉ាន់)|ហិប|សោ(?:កង់|ទ្វារ|ទូ|ម៉ូតូ|វ៉ាលី|របង)|មេសោ|វ៉ាលី|យានដ្ឋាន|ឃ្លាំង|អគារ|ផ្ទះ|ជណ្តើរយន្ត",
    r"|ម៉ាស៊ីន|ទូរទស្សន៍|កង់|ម៉ូតូ|ឡាន|ថេប្លេត|កុំព្យូទ័រ|សំបុត្រ|បណ្ណាល័យ|បញ្ចុះតម្លៃ|netflix|ipad)",
);
const EXCUSE_KM: &str = r"(?:កញ្ចប់|ឥវ៉ាន់|អីវ៉ាន់|ការដឹកជញ្ជូន|ការកម្មង់|ថ្នាក់|(?:ការ)?ប្រជុំ|(?:ការ)?ប្រឡង|ហ្គេម|zoom)";
const CODE: &str = r"(?:(?:qr|one[- ]time|\d[- ]digit|security|entry|door|access|confirmation|verification|log-?in|secret|sms) ){0,2}(?:code|pin|passcode|password)";
const CODE_KM: &str = r"(?:(?:លេខ)?\s?(?:កូដ|pin)|លេខសម្ងាត់)(?:\s?(?:pin|សម្ងាត់|ផ្ទៀងផ្ទាត់|\d+\s?ខ្ទង់))*";

/// Leaves out the codes that open no account, such as a door's or a booking's.
pub(super) fn leave_out_everyday(text: &Normalized) -> Normalized {
    static OF_A_THING: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b{CODE}(?: (?:that|which|you|they|he|she|the \w+|was|is|just|got|have|gave|sent|came|by|sms|printed|written))*",
                r" (?:(?:of|for|from|on|to|at) (?:(?:the|your|my|our|this|that|a|an|his|her|their) )?(?:[\w'’]+ ){{0,2}}?",
                r"|(?:(?:so|and|then)(?: that)? (?:i|we)(?: can|['’]ll| will)?|to|that|which) (?:opens?|unlocks?|locks?|enter|get into|check|find|print|use|turn off|confirm) (?:(?:the|your|my|our) )?(?:\w+ )?(?P<excuse6>))(?:{THING}|(?P<excuse>{EXCUSE}))\b",
                r"|\b(?:{THING}|(?P<excuse2>{EXCUSE}))(?:['’]s)? {CODE}\b",
                r"|\b(?:give|tell|show) (?:the |your |our )?(?:(?P<excuse4>driver|rider|courier|delivery man)|guard|receptionist|reception) (?:the |your |that )?{CODE}\b",
                r"|{CODE_KM}\s?(?:ទៅ|ឱ្យ)\s?(?:(?P<excuse5>អ្នកដឹក)|អ្នកយាម|អ្នកទទួលភ្ញៀវ)",
                r"|{CODE_KM}\s?(?:(?:របស់|នៃ|សម្រាប់|ពី|លើ|ដើម្បី|បើក|ចាក់|ចូល)\s?)*(?:{THING_KM}|(?P<excuse3>{EXCUSE_KM}))",
            ),
            CODE = CODE,
            THING = THING,
            EXCUSE = EXCUSE,
            CODE_KM = CODE_KM,
            THING_KM = THING_KM,
            EXCUSE_KM = EXCUSE_KM,
        ))
    });
    static JUST_SENT: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"{CODE_JUST_SENT}|{CODE_TO_PHONE}|\b(?:verification|sms) code|ផ្ទៀងផ្ទាត់"
        ))
    });
    static FROM_A_PLACE: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"\b{CODE}(?: (?:that|which|you|have|just|got|received))* from (?:(?:the|your|our|a) )?{PLACE}\b"
        ))
    });
    static BY_MISTAKE: LazyLock<Regex> = LazyLock::new(|| compile(MISTAKE));
    static AN_ACCOUNT: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"(?-u:\b)(?:{ACCOUNT}|e-?mail|icloud|apple id|google|otp|qr|one[- ]time)(?-u:\b)|{ACCOUNT_KM}"
        ))
    });
    // An error or a branch has a code too, and nobody needs to hide it.
    static OPEN: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b(?:\d[- ]digit )?(?:error|promo|promotion|zip|postal|post|area|country|dress|product|item|swift|branch|discount|referral|tracking) code\b(?: (?:that|you|see|get|got|shown|is|just))*(?: (?:from|in|on|of|for|by) (?:(?:the|your|my|our) )?(?:\w+ )?{ACCOUNT}(?: app)?\b)?",
                r"|កូដ\s?(?:error|កំហុស|ប្រៃសណីយ៍|សាខា)(?:\s?(?:របស់|ពី|ក្នុង|លើ|នៃ)\s?(?:កម្មវិធី|app)?\s?(?:{ACCOUNT}|{ACCOUNT_KM}))?",
            ),
            ACCOUNT = ACCOUNT,
            ACCOUNT_KM = ACCOUNT_KM,
        ))
    });
    static BANK_CODE: LazyLock<Regex> =
        LazyLock::new(|| compile(r"\bbank(?:['’]s)? code\b|កូដ\s?(?:របស់\s?)?ធនាគារ"));
    static ON_A_LIST: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"\b(?:salary|payroll|list|form|invoice|spreadsheet|branch|swift)\b|ប្រាក់ខែ|បៀវត្ស|បញ្ជី|ទម្រង់|វិក្កយបត្រ",
        )
    });
    // Money sent through an agent is paid out against a code.
    static CASH_CODE: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:(?:the|that|this) )?(?:(?:wing|true ?money) (?:transfer |cash |withdrawal )?|(?:money )?transfer |withdrawal |cash[- ]?out )(?:\d[- ]digit )?code\b",
            r"|\b(?:\d[- ]digit )?code (?:of|for|from) (?:(?:the|my|our|this|that) )?(?:wing|true ?money)(?: (?:transfer|agent|shop))?\b",
            r"|(?:លេខ)?កូដ\s?(?:\d+\s?ខ្ទង់\s?)?(?:(?:របស់|ពី|នៃ|សម្រាប់)\s?)?(?:វីង|wing|ទ្រូម៉ាន់នី|true ?money|ដក(?:លុយ|ប្រាក់)|(?:ផ្ទេរ|វេរ|ផ្ញើ)(?:លុយ|ប្រាក់))",
        ))
    });
    static TAKES_CASH: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:i|we)(?: can|['’]ll| will|['’]m|['’]re| am| are| want to| need to| have to)? (?:(?:go|going) (?:to|and) |at the agent |now )?(?:withdraw|withdrawing|collect|collecting|cash out|pick up|take out|get) (?:(?:the|my|our|your|it) ?)?(?:money|cash|transfer|\$ ?\d+)?",
            r"|\bto (?:withdraw|collect|cash out|pick up) (?:the|my|our) (?:money|cash|transfer)\b",
            r"|(?:ដក|បើក|យក|ទទួល)\s?(?:លុយ|ប្រាក់)|ភ្នាក់ងារ",
        ))
    });
    static NOT_CASH: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"{CODE_JUST_SENT}|{CODE_TO_PHONE}|\b(?:wing|true ?money) (?:(?:has|have|just) )*(?:sent|sends?|texted|gave)\b",
                r"|\b(?:prize|reward|winnings?|won|bonus|loan|refund|accounts?|locked|suspended|verify|verification|log-?in|pin)\b|រង្វាន់|គណនី|កម្ចី|ផ្ទៀងផ្ទាត់|(?:បង|អ្នក)អាច(?:ដក|ទទួល)",
                r"|(?:វីង|wing|true ?money)[^.!?។\n]{{0,15}}(?:ផ្ញើ(?:មក|ទៅ|ឱ្យ))\s?(?:បង|អ្នក|លេខ|ទូរស័ព្ទ)",
            ),
            CODE_JUST_SENT = CODE_JUST_SENT,
            CODE_TO_PHONE = CODE_TO_PHONE,
        ))
    });

    let mut left = text.leaving_out(&OPEN);
    if left.matches(&BANK_CODE) && left.matches(&ON_A_LIST) {
        left = left.leaving_out(&BANK_CODE);
    }
    if left.matches(&CASH_CODE) && left.matches(&TAKES_CASH) && !left.matches(&NOT_CASH) {
        left = left.leaving_out(&CASH_CODE);
    }
    let just_sent = left.matches(&JUST_SENT);
    if !left.matches(&BY_MISTAKE) {
        left = left.leaving_out(&FROM_A_PLACE);
    }
    let spaced = OF_A_THING.replace_all(&left.spaced, |found: &Captures<'_>| {
        let excuse = [
            "excuse", "excuse2", "excuse3", "excuse4", "excuse5", "excuse6",
        ]
        .iter()
        .any(|name| found.name(name).is_some());
        let whole = found.get(0).expect("the whole match");
        let before = &left.spaced[..whole.start()];
        let its = before.trim_end().rsplit(' ').next().unwrap_or_default();
        let after = &left.spaced[whole.end()..];
        let an_account = AN_ACCOUNT.is_match(whole.as_str())
            || AN_ACCOUNT.is_match(its)
            || [" account", " wallet", " app"]
                .iter()
                .any(|word| after.starts_with(word));
        if an_account || excuse && just_sent {
            found[0].to_owned()
        } else {
            String::new()
        }
    });
    Normalized::of(spaced.into_owned())
}
