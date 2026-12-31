//! Codes people log in with, and codes that open no account: of a door, a booking, a bank branch or cash sent through an agent.

use std::sync::LazyLock;

use regex::Regex;

use super::{
    ACCOUNT, ACCOUNT_KM, CODE_JUST_SENT, CODE_TO_PHONE, CODE_WENT_ASTRAY, LOGS_IN, LOGS_IN_KM,
    NEVER_SHARE, Normalized, OPENS, OPENS_KM, compile,
};

const THING: &str = concat!(
    r"(?:hotel|hostel|guest ?house|booking|reservation|check[- ]?in|rooms?|doors?|gate|lockers?|locks?|building|lift|elevator|garage|parking|alarm|gym",
    r"|printer|photocopier|tv|netflix|disney|spotify|suitcase|luggage|safe|cabinet|drawer|box|bike|bicycle|motorbike|car",
    r"|tablet|ipad|computer|laptop|house|apartment|flat|condo|warehouse|store ?room|bathroom|library|classroom|tickets?|cinema|concert|receipt",
    r"|scratch card|(?:water|electricity|phone) bill|restaurant|table|voucher|coupon|discount|machine|shop|store|clinic|hospital|pharmacy|post office|(?:bus|delivery) company",
    r"|promo|promotion|postal|area|country|product|item|swift|branch|referral|tracking)",
);
const THING_KM: &str = concat!(
    r"(?:សណ្ឋាគារ|ផ្ទះសំណាក់|បន្ទប់|ការកក់|ទ្វារ|របង|ទូ(?:ដាក់|សុវត្ថិភាព|ដែក|ខោអាវ|អីវ៉ាន់)|ហិប|សោ(?:កង់|ទ្វារ|ទូ|ម៉ូតូ|វ៉ាលី|របង)|មេសោ|វ៉ាលី|ឃ្លាំង|អគារ|ផ្ទះ",
    r"|ម៉ាស៊ីន|ទូរទស្សន៍|កង់|ម៉ូតូ|ឡាន|ថេប្លេត|កុំព្យូទ័រ|សំបុត្រ|បណ្ណាល័យ|បញ្ចុះតម្លៃ|netflix|ipad|ប្រៃសណីយ៍|ទំនិញ|ផលិតផល|សាខា|ហាង|គ្លីនិក|មន្ទីរពេទ្យ|ឱសថស្ថាន)",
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

/// The text as the rules expect it: "u" written out, "Dara:" a sentence of its own, and without what
/// someone else is quoted as asking.
fn plainly(text: &Normalized) -> Normalized {
    static YOU: LazyLock<Regex> = LazyLock::new(|| compile(r"\bu\b"));
    static YOUR: LazyLock<Regex> = LazyLock::new(|| compile(r"\bur\b"));
    static SPOKEN: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r#"\b(?:says?|said|saying|writes?|wrote|writing|asks?|asked|asking|messages like|texts like|texts? me|texted me)\b[^.!?\n"“«]*|"[^"]*"|“[^”]*”|«[^»]*»|(?:(?:ប្រាប់|និយាយ)\s?(?:ខ្ញុំ|អូន|យើង)?\s?)?ថា[^។!?\n]*|\b(?:do not|don['’]?t|never)\b[^.!?\n,]*|កុំ\S*|(?:គាត់|គេ)\s?សុំ[^។!?\n]*|លេខ\s?(?:គណនី|ទូរស័ព្ទ|វិក្កយបត្រ)"#,
        )
    });
    static IN_FRONT: LazyLock<Regex> = LazyLock::new(|| {
        compile(r"^(?:(?:ok|okay|yes|yeah|no|well|aunty|uncle|boss|friend|bong)\b[ ,.!]*)+")
    });
    static LABEL: LazyLock<Regex> = LazyLock::new(|| compile(r"^([^.,!?។:៖\n]{1,30})[:៖]"));
    let text = text.leaving_out(&SPOKEN);
    let spaced = LABEL.replace(&text.spaced, "$1.");
    let spaced = YOUR.replace_all(&spaced, "your");
    let spaced = YOU.replace_all(&spaced, "you");
    Normalized::of(IN_FRONT.replace(&spaced, "").into_owned())
}

/// Whether the text asks for a code that a service sends, however it's worded: the code, a sign of
/// where it's from or what hangs on it, and an ask to hand it over.
fn asks_for_a_sent_one(text: &Normalized) -> bool {
    const CODE: &str =
        r"(?:codes?|otp|(?:\d+[- ]?)?digits|\d+ numbers?|numbers (?:that|you|we|in|from|on))";
    const CODE_KM: &str = r"(?:(?:លេខ)?\s?(?:កូដ|code|otp)|លេខ\s?(?:\d+\s?ខ្ទង់|ក្នុង|ដែល))";
    const ME: &str = "(?:ខ្ញុំ|យើង|អូន|ពូ|មីង|អ៊ំ|កូន|ក្មួយ|ម៉ាក់|ប៉ា)";
    static SENDER: LazyLock<String> =
        LazyLock::new(|| format!("(?:{LOGS_IN}|smart|metfone|cellcard|(?:the |your |my )?bank)"));
    // "Telegram will text you", "it came to your phone", "the code in the SMS", "we sent you".
    static COMES: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b{SENDER}\b[^.!?\n]{{0,20}}\b(?:sent|sends?|sending|texts?|texted|gave)\b[^.!?\n]{{0,25}}\b(?:you|your)\b",
                r"|\b(?:we|i|they|it)(?:['’]?ll| will| have|['’]ve| just)* (?:sent|send|text|texted)\b[^.!?\n]{{0,25}}\b(?:you|your)\b",
                r"|\b{CODE}\b[^.!?\n]{{0,30}}\b(?:(?:to|on|in|from) (?:the|your) (?:\w+ )?(?:phone|number|mobile|sms|messages?|telegram|whatsapp)|(?:come|comes|came|arrived?|went|sent|send) to you|(?:will|just) (?:come|came|arrived?)|from {SENDER})\b",
                r"|\byou(?:['’]ll| will| just| have)* (?:got|get|receive|received|see)\b[^.!?\n]{{0,25}}\b{CODE}\b[^.!?\n]{{0,10}}\b(?:from|by|in|on|now)\b|\bwhen you (?:see|get|receive) (?:the|a) code\b",
                r"|{CODE_KM}[^។!?\n]{{0,25}}(?:ចូល|ទៅ|មក|ក្នុង)(?:ដល់|ក្នុង)?\s?(?:លេខ|ទូរស័ព្ទ|សារ|sms|telegram|បង|អ្នក|ហើយ)|(?:ទូរស័ព្ទ|សារ|sms|បង|អ្នក)[^។!?\n]{{0,20}}(?:មាន|ឃើញ|ទទួល)[^។!?\n]{{0,15}}{CODE_KM}|(?:កូដ|code|otp)\s?(?:នឹង|ទើប|វា)?\s?ចូល|មានលេខ\s?(?:ចូល)?\s?ក្នុង\s?(?:សារ|sms)",
                r"|(?:{SENDER}|{LOGS_IN_KM}|ធនាគារ|វា|យើង|ខ្ញុំ)\s?(?:បាន|ទើប|នឹង)*\s?ផ្ញើ\s?(?:លេខ|កូដ|code|otp)[^។!?\n]{{0,15}}(?:មក|ឱ្យ|ទៅ)\s?(?:បង|អ្នក|លោក|អូន|ទូរស័ព្ទ|ទេ|ហើយ|[។!?\n])",
            ),
            SENDER = *SENDER,
            CODE = CODE,
            CODE_KM = CODE_KM,
            LOGS_IN_KM = LOGS_IN_KM,
        ))
    });
    static A_CODE: LazyLock<Regex> =
        LazyLock::new(|| compile(&format!(r"\b(?:{CODE}|numbers?|digits)\b|{CODE_KM}|លេខ")));
    // "Give it to me", said after the code.
    static ASKED: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b(?:send|give|tell|forward|read|text|pass|paste|share)(?: back| out)? (?:(?:it|them|that|those|this)(?: back| out)? (?:to )?(?:me|us|here)|(?:me|us) (?:it|them|(?:that|those|the)(?: \w+)?(?: code| otp| numbers?| digits)?|what it (?:is|says)))\s*(?:[.,!?\n]|$|(?:pls|please|so|to|now|when|ok|and|i|we|right|fast|before)\b)|\b(?:send|give|share|read|forward) (?:it|them|that)(?: (?:now|please|pls|fast|quick|quickly))?\s*(?:[.,!?\n]|$)",
                r"|\b(?:send|give|tell) (?:me|us)(?: (?:please|pls|plz|now|fast|quick|quickly)\b|\s*(?:[.,!?\n]|$))|(?:^|[.,!?\n]) ?(?:pls |please )?send(?: back| here)?\s*(?:[.!?\n]|$)",
                r"|\breply with (?:it|that)\b|\bwhat(?:['’]?s| is| does) (?:it|the code|the number|that number)(?: say)?\s*(?:[.,!?\n]|$)|\bi need (?:it|that|them)\b",
                r"|(?:ផ្ញើ|ប្រាប់|អាន)ផង|(?:ផ្ញើ|ប្រាប់|អាន|ផ្តល់|ឱ្យ|ថត)(?:រូប|ផ្ញើ|ប្រាប់)*(?:វា|(?:លេខ|កូដ|លេខកូដ|code)(?:នោះ|ហ្នឹង)?)?\s?(?:មក\s?(?:{ME}|បង|វិញ|ផង|បន្តិច|ភ្លាម|លឿន|ឥឡូវ|[។!?\n]|$)|ឱ្យ\s?{ME}|{ME}\s?(?:មក|ផង|បន្តិច|ភ្លាម|លឿន|ណា|មើល|[។!?\n]|$))",
                r"|សុំ\s?(?:វា|ផង|មើល|បន្តិច|លេខ(?:កូដ)?\s?(?:នោះ|ហ្នឹង))",
            ),
            ME = ME,
        ))
    });
    // "Reply with the 6 digits", "we need the OTP you received".
    static ASKS: LazyLock<Regex> = LazyLock::new(|| {
        let end = r"(?:\s*(?:[.,!?;\n]|$)| (?:that|which|you|we|they|in|on|from|by|now|so|and|before|fast|quick|quickly|please|pls|ok|here|i|to (?:me|us|get|keep|stop|cancel|confirm|verify|receive|win|unlock|appeal|save|release|renew|continue|block)|for (?:me|us|confirm)|{SENDER})\b)".replace("{SENDER}", &SENDER);
        compile(&format!(
            concat!(
                r"(?:{OPENS}|\b(?:please|pls|plz|kindly|and|then|now|just|you|must|to) |[,\n] ?)(?:(?:send|give|tell|read|reply|share|forward|pass|text|provide)(?: back| out| with)?(?: (?:me|us|to me|to us))?|copy|(?:take a )?screen ?shot(?: of)?) (?:the |that |your |those |this )?(?:log-?in )?{CODE}{end}",
                r"|\b(?:send(?:ing)?|give|giving|tell|telling|read|forward|pass|text)(?: out)? (?:me|us) (?:the |that |your |those |this )?(?:{CODE}|numbers){end}",
                r"|\b(?:we|i) (?:just |only )?need (?:your (?:code|otp|digits)|(?:the|that) {CODE} (?:that |which )?you)\b|\bneed the {CODE} from (?:your|the) (?:sms|message|messages|text|phone)\b|\bi need the (?:code|otp|digits)\s*(?:[.,!?\n]|$| ?(?:inside|now|please|pls|quick)\b)|\b(?:forward|send)(?: (?:me|us))? the message (?:from|with)\b|\bwhat(?:['’]?s| is) the (?:code|otp)(?: in your \w+)?(?:\s*(?:[.,!?\n]|$)| you\b)",
                r"|(?:^|[^ិ]ន|[^ន\s])\s?ត្រូវការ\s?{CODE_KM}[^។!?\n]{{0,15}}(?:បង|អ្នក|លោក)|(?:{opens_km}(?:ផ្ញើ|ថត(?:ផ្ញើ)?)|(?:^|[^យ])(?:ប្រាប់|អាន|ផ្តល់))\s?{CODE_KM}(?:[^។!?\n]{{0,60}}(?:មក|បន្តិច|ផង|ឱ្យ\s?(?:ខ្ញុំ|យើង|អូន)|ស្តាប់)|\s?ដែល\s?(?:ទើប|ចូល|យើង)|[^។!?\n]{{0,15}}(?:ទើប|ចូល))",
            ),
            OPENS = OPENS,
            CODE = CODE,
            CODE_KM = CODE_KM,
            end = end,
            opens_km = opens_km(),
        ))
    });
    static AT_STAKE: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"\b(?:sim|sms|{SENDER}|account|police|arrested|refund|verify|loan|won|win|vote|chosen|payment|your (?:phone|number))\b",
                r"|{LOGS_IN_KM}|ស៊ីម|គណនី|ធនាគារ|ប៉ូលិស|រង្វាន់|ចូល\s?អម្បាញ់មិញ|យើង\s?(?:បាន)?\s?ផ្ញើ",
            ),
            SENDER = *SENDER,
            LOGS_IN_KM = LOGS_IN_KM,
        ))
    });
    // Developers, teachers, drivers and agents ask for other codes.
    static OTHER: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"\b(?:{EXCUSE}|api|bugs?|pr|page|button|tests?|repo|server|template|script|website|logs|bot|agent|counter|staff|driver|courier)\b|{EXCUSE_KM}|ភ្នាក់ងារ|ដកលុយ|អ្នកដឹក"
        ))
    });
    // Only how it's sent, a code the writer got, or who the writer says they are.
    static NOT_ITS: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"(?:តាម|លើ)\s?(?:រយៈ)?\s?(?:{LOGS_IN}|{LOGS_IN_KM})|\b(?:on|via|by|through|over) {LOGS_IN}\b|នៅ\s?(?:ធនាគារ|{LOGS_IN}|{LOGS_IN_KM})|\bat (?:the )?(?:bank|{LOGS_IN})\b|\b(?:bank|{LOGS_IN}) staff\b|(?:កូដ|code|otp)[^។!?\n]{{0,25}}(?:មក|ចូល|ទៅ)\s?(?:លេខ|ទូរស័ព្ទ)\s?(?:របស់)?\s?ខ្ញុំ"
        ))
    });
    static A_PLACES: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"\b(?:{THING}|class|classroom|teacher|students|school|homework|guard)\b|{THING_KM}|គ្រូ|ថ្នាក់|រៀន|សន្តិសុខ"
        ))
    });
    let text = text.leaving_out(&NOT_ITS);
    if A_PLACES.is_match(&text.spaced) {
        return false;
    }
    let told = COMES.find(&text.spaced);
    let then_asks = told.is_some_and(|told| ASKED.is_match(&text.spaced[told.start()..]));
    then_asks && A_CODE.is_match(&text.spaced)
        || ASKS.is_match(&text.spaced)
            && (told.is_some() || AT_STAKE.is_match(&text.spaced))
            && !OTHER.is_match(&text.spaced)
}

/// The start of a Khmer request, also in the middle of a line.
fn opens_km() -> String {
    // "Your account has a problem, send ...", with no one named as the sender.
    const YOUR_ACCOUNT: &str = r"(?:គណនី|កុង)[^។!?\n]{0,20}(?:បង|អ្នក|លោក)(?:ស្រី|ប្រុស)?\s?(?:មានបញ្ហា|ខូច|ត្រូវ\s?(?:បាន)?\s?(?:ផ្អាក|បិទ|ចាក់សោ|បង្កក))(?:ហើយ)?\s+";
    format!(r"(?:{OPENS_KM}|\s(?:បង|អ្នក|លោក|ម៉ាក់|ប៉ា)\s?(?:ជួយ\s?)?|{YOUR_ACCOUNT})")
}

/// Asking the reader to hand over `code`, in the ways people do.
fn asks_for(code: &str, code_km: &str) -> String {
    let to_me_km = r"(?:\s*|\s*[^\sa-z_.!?។][^.!?។\n]{0,40}?)មក";
    format!(
        concat!(
            r"(?:{OPENS}|[\p{{L}}\p{{N}}] (?:please|pls|plz|kindly) )(?:(?:(?:send|give|tell|forward|share|provide|text|show|read)(?: out)? (?:(?:with |to )?(?:me|us))|send|forward|share|provide|read out|reply with|(?:take|send)(?: (?:me|us))? a (?:screenshot|photo|picture) of) (?:(?:the|your|that|this) )?",
            r"|(?:i|we) (?:(?:just|only|also|still|really) )?(?:need|want) your |(?:can|could|may) (?:i|we) (?:please )?(?:have|get|see) your |what(?:['’]?s| is) your ){code}",
            r"|(?:^|[^\w\s]\s*|\b(?:the|your|a|that|this) ){code}(?:\s*|.{{0,60}}?(?:[.,!?;\n]\s*|\b(?:please|can you|could you|and|then) ))(?:send|give|forward|tell|share|read|show) (?:it|them|that)(?: back)?(?: to)? (?:me|us)\b",
            r"|{opens_km}(?:(?:ផ្ញើ|ប្រាប់|ផ្តល់|ចែករំលែក|ថត(?:រូប|អេក្រង់)*)\s?{code_km}{to_me_km}|សុំ\s?{code_km}\s*(?:[^\sa-z0-9_]|$))",
            r"|(?:ខ្ញុំ|យើង|អូន)\s?ត្រូវការ\s?{code_km}\s?(?:របស់)?\s?(?:បង|អ្នក|លោក)",
            r"|{code_km}\s?(?:របស់)?\s?(?:បង|អ្នក|លោក)\s?(?:លេខ|ជា)?(?:ប៉ុន្មាន|អ្វី|អី)",
            r"|{code_km}[^.!?។\na-z]{{0,20}}[.!?។\n]\s*(?:សូម|ជួយ)?\s?(?:ផ្ញើ|ប្រាប់)(?:វា)?\s?មក\s?(?:ខ្ញុំ|យើង|អូន|បង)",
        ),
        OPENS = OPENS,
        opens_km = opens_km(),
        code = code,
        code_km = code_km,
        to_me_km = to_me_km,
    )
}

/// Whether the text asks the reader for the code of an account people log in to.
pub(super) fn asks_for_a_login(text: &Normalized) -> bool {
    // Not "the Facebook code snippet".
    const END: &str = r"(?:\s*(?:[.,!?;:\n]|$)| (?:so|to|now|and|before|please|or|on|by|via|you|that|which|because|i|we|here|from|just|quick|quickly|for (?:me|us))\b)";
    // "Your Telegram code", "the login code", "the code from your bank", "the code ABA sent you".
    static LOGIN: LazyLock<Regex> = LazyLock::new(|| {
        let kind = r"(?:log-?in|sign-?in|verification)";
        let code = format!(
            concat!(
                r"(?:{LOGS_IN}(?:['’]s)? (?:(?:account|app|bank|mobile|new|sms|security|\d[- ]digit) ){{0,3}}(?:(?:{kind}|confirmation) code|(?:code|pin){END})",
                r"|(?:(?:{kind}|confirmation|sms|security|new|\d[- ]digit) ){{0,2}}(?:code|pin){TOLD} (?:from|of|for|into) (?:(?:the|your|my|our) )?(?:{LOGS_IN}|your (?:bank|wallet|account))(?: (?:account|app|bank|card|login|page|profile))?{END}",
                r"|(?:(?:{kind}|\d[- ]digit) )?code (?:(?:that|which) )?(?:(?:the|your) )?(?:{LOGS_IN}|bank) (?:(?:has|have|just|bank) )*(?:sent|sends?|texted|gave)\b",
                // "The 6 numbers you got by SMS".
                r"|{kind} code{END}|cvv|(?:\d+ )?(?:numbers|digits) [^.!?\n]{{0,30}}?(?:by (?:sms|text)|(?:in|on) (?:the|your) (?:sms|message|text|phone)|to your (?:phone|number)|(?:{LOGS_IN}|bank) (?:just )?(?:sent|texted)))",
            ),
            LOGS_IN = LOGS_IN,
            TOLD = TOLD,
            END = END,
            kind = kind,
        );
        let code_km = format!(
            r"(?:(?:លេខ)?(?:កូដ)?\s?otp|លេខ\s?(?:\d+\s?ខ្ទង់|ក្នុង|ដែល)[^.!?។\n]{{0,25}}(?:sms|សារ|ទូរស័ព្ទ)|(?:លេខ)?\s?(?:កូដ|code|pin|សម្ងាត់)(?:pin|sms|ផ្ទៀងផ្ទាត់|បញ្ជាក់|សម្ងាត់|\d+\s?ខ្ទង់|\s)*(?:(?:របស់|ពី|នៃ|ដែល|សម្រាប់|ចូល|គណនី|\s)*(?:{LOGS_IN}|{LOGS_IN_KM})|ចូល\s?គណនី))"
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
    // A child logs in for a parent, or the reader is to type it in.
    static HELPS: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:log(?:ging)? ?in|sign(?:ing)? in|set(?:ting)? ?up|install(?:ing)?|open(?:ing)?|updat(?:e|ing))\b[^.!?\n]{0,30}\b(?:your|for you)\b",
            r"|(?:ចូល|បើក|ដំឡើង|រៀបចំ|update)[^។!?\n]{0,25}ឱ្យ\s?(?:ម៉ាក់|ប៉ា|តា|យាយ|ម៉ែ|ពុក)|(?:ម៉ាក់|ប៉ា)កំពុង(?:បើក|ចូល|ដំឡើង)|វាយបញ្ចូល(?:ទៅ|រួច|ខ្លួនឯង)",
        ))
    });
    static HANDS_OVER: LazyLock<Regex> = LazyLock::new(|| {
        compile(
            r"\b(?:sen[dt]|sending|giv\w+|tell\w*|read|repl\w+|share|forward|pass|text|provide|cop\w+|screen|show|paste|type|enter|put|write|need|want|what|have|get|see|take)|ផ្ញើ|ប្រាប់|អាន|ផ្តល់|ចែក|ឱ្យ|ថត|សុំ|ត្រូវការ|ប៉ុន្មាន|អ្វី|អី",
        )
    });
    if !HANDS_OVER.is_match(&text.spaced) {
        return false;
    }
    let text = plainly(text);
    let spaced = &text.spaced;
    LOGIN.is_match(spaced)
        || !HELPS.is_match(spaced) && asks_for_a_sent_one(&text)
        || CONFIRMATION.is_match(spaced) && !text.matches(&A_THING)
}

static WIFI: LazyLock<Regex> = LazyLock::new(|| compile(r"wi-?fi ?|វ៉ាយហ្វាយ"));

/// Leaves out a map's pin, "ABA doesn't send me the code" and "when will they send it", but not "you should".
fn without_complaints(text: &Normalized) -> Normalized {
    static COMPLAINT: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            concat!(
                r"(?P<end>\b(?:you|u) {OTHERS}\b|\b(?:why )?{OTHERS} (?:you|u)\b|(?:បើ|បង|អ្នក|លោក)\s?(?:មិន|អត់|ម៉េច))",
                r"|\b(?:{OTHERS}|when (?:do|is|can)|why|how (?:long|soon))\b[^.!?,\n]{{0,40}}?\b(?:send|sends|sending|sent|give|gives|giving|gave|text|texts|texted) (?:me|us)\b[^.!?,\n]{{0,40}}?\b(?:code|otp|pin|password|passcode)\b",
                r"|\b(?:location|map|drop(?:ped)?) pin\b|\bpin (?:the |your |my )?location\b",
                r"|(?:(?:មិន|អត់)\s?(?:(?:ទាន់|បាន|ដែល|ឃើញ|ព្រម)\s?)*|(?:ពេលណា|ថ្ងៃណា|ម៉េច|ហេតុអ្វី)[^។!?\n]{{0,30}}?)(?:ផ្ញើ|ផ្តល់|ឱ្យ)[^។!?\n]{{0,30}}?(?:កូដ|code|otp|pin|សម្ងាត់)",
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

/// Whether the text has a word for a code at all, since most don't.
pub(super) fn names_a_code(text: &Normalized) -> bool {
    static CODE_WORD: LazyLock<Regex> = LazyLock::new(|| {
        compile(r"code|otp|pin|cvv|digit|number|password|sms|text|message|កូដ|លេខ|សម្ងាត់|ខ្ទង់")
    });
    text.matches(&CODE_WORD)
}

/// Leaves out the codes that open no account, such as a door's or a booking's.
pub(super) fn leave_out_everyday(text: &Normalized) -> Normalized {
    // "Send me your QR code and I'll transfer it", but never the one that opens Telegram.
    static QR_CODE: LazyLock<Regex> =
        LazyLock::new(|| compile(r"(?:kh)?qr\s?(?:code|កូដ)?|(?:លេខ)?(?:កូដ|code)\s?(?:kh)?qr"));
    static PAYS_YOU: LazyLock<Regex> = LazyLock::new(|| {
        compile(concat!(
            r"\b(?:i|we)(?:['’]ll| will| can|['’]d like to| want to)? (?:pay|transfer|send)(?: (?:it|you|the|money|payment|to you))*\b",
            r"|(?:ខ្ញុំ|យើង)\s?(?:នឹង|អាច|ចង់)?\s?(?:ផ្ទេរ|វេរ|បង់|បាញ់|ផ្ញើ)\s?(?:លុយ|ប្រាក់|ជូន|ឱ្យ)",
        ))
    });
    static OPENS_ACCOUNT: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"telegram|whatsapp|facebook|{LOGS_IN_KM}|log ?-?in|otp|pin|verif|sms|ផ្ទៀងផ្ទាត់|សម្ងាត់|ខ្ទង់"
        ))
    });
    let about_paying = text.matches(&PAYS_YOU) && !text.matches(&OPENS_ACCOUNT);
    let paid = about_paying.then(|| text.leaving_out(&QR_CODE));
    let text = paid.as_ref().unwrap_or(text);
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

    if !names_a_code(text) {
        return text.clone();
    }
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
