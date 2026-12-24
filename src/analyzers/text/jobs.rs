//! Rules for fake jobs, and for paying to verify an account or salary.

use std::sync::LazyLock;

use regex::Regex;

use super::super::{Signal, sites};
use super::{NEWS_OR_WARNING, Normalized, Rule, compile};

/// Where a request can start: after any mark, as in "👉 Pay", or after "Step 1".
macro_rules! start {
    () => {
        r"(?:^|[^\p{L}\p{M}\p{N}\s]|\n|\bstep \d+|ជំហាន(?:ទី)?\s?\d+)\s*"
    };
}
pub(super) use start;

// The writer telling the reader to pay. Transfers and deposits count only when money moves.
pub(super) const ASK_TO_PAY: &str = concat!(
    r"\b(?:payment|fee|deposit)\b[^.!?]{0,30}\b(?:is |must be )(?:required|needed|paid)\b|",
    r"(?:(?:",
    start!(),
    r"(?:please |kindly |now |just |simply )?|\b(?:please|kindly) ",
    r"|\b(?:you|applicants?|candidates?|new (?:staff|employees?))(?:['’]ll| will)? (?:must|need to|have to|should|(?:are|is) (?:required|requested|asked) to) |\bwe (?:need|require) you to )",
    r"(?:(?:first |now )?pay\b|make (?:a |the )?(?:small )?(?:payment|transfer|deposit)\b",
    r"|(?:transfer|deposit|top up|send(?: us)?) (?:(?:a|the) )?(?:(?:small|refundable) )?(?:\$\s?\d|\d[\d,.]*\s?(?:riels?|khr|usd|dollars?|៛|\$)|money\b|payment\b|fee\b)",
    r"|scan (?:the |this |our |your |below )?(?:k?hqr|qr)\b)",
    r"|(?:សូម(?:មេត្តា|អញ្ជើញ|ជួយ)?(?:បេក្ខជន|លោកអ្នក|លោក|អ្នក|បង|ប្អូន|អូន)?(?:ស្រី|ប្រុស)?(?:មេត្តា|ជួយ)?",
    r"|(?:បេក្ខជន|អ្នក|បង|ប្អូន|អូន)(?:ស្រី|ប្រុស)?(?:ចាំបាច់)?(?:ត្រូវ|តម្រូវឱ្យ|ជួយ|មេត្តា)",
    r"|",
    start!(),
    r"(?:ត្រូវ|តម្រូវឱ្យ)?)",
    r"\s?(?:ធ្វើការ)?(?:បង់|ទូទាត់|ស្កេនបង់|ស្កេន.{0,15}(?:qr|ខ្យូអរ)",
    r"|(?:ផ្ទេរ|វេរ|ផ្ញើ|ដាក់|បាញ់|បញ្ចូល)(?:លុយ|(?:(?:ទឹក)?ប្រាក់(?:កក់)?)?(?:ចំនួន)?\s?(?:\$\s?\d|\d[\d,.]*\s?(?:ម៉ឺន|រៀល|៛|ដុល្លារ|\$)))))",
);
// Sending in an ID or a photo of one, then paying.
const ID_THEN_PAY: &str = concat!(
    r"(?:(?:",
    start!(),
    r"(?:please |kindly |now |just |simply )?|\b(?:please|kindly) |\b(?:must|need to|have to|should) )",
    r"(?:(?:send|upload|submit|provide)\b[^.!?]{0,40}\b(?:id (?:card|photo)|your id|identity card|passport|selfie)s?\b",
    r"|take (?:an? |your )?(?:\w+ )?(?:selfie\b|(?:photo|picture)\b[^.!?]{0,20}\b(?:id|passport)\b))",
    r"[^.!?]{0,30}(?:\b(?:and|then)\b|&) ?(?:then )?",
    r"(?:scan (?:the |this |our |your )?(?:k?hqr|qr)(?: code)? (?:to|and) pay|pay|transfer) (?:\$\s?\d[\d,.]*|\d[\d,.]*\s?(?:riels?|khr|usd|dollars?|៛|\$))",
    r"|(?:សូម(?:មេត្តា|ជួយ)?|(?:បេក្ខជន|អ្នក|បង|ប្អូន|អូន)(?:ស្រី|ប្រុស)?(?:ត្រូវ|តម្រូវឱ្យ|ជួយ|មេត្តា)|",
    start!(),
    r"(?:ត្រូវ)?)\s?",
    r"(?:ផ្ញើ|ថត|ផ្តល់)[^.!?។]{0,30}(?:អត្តសញ្ញាណប័ណ្ណ|លិខិតឆ្លងដែន|ប៉ាស្ព័រ|សែលហ្វី|selfie)[^.!?។]{0,30}(?:ហើយ|រួច|និង|&)\s?(?:ត្រូវ)?",
    r"(?:ស្កេន\s?(?:qr|ខ្យូអរ)[^.!?។]{0,10})?(?:បង់|ទូទាត់|ផ្ទេរ)(?:លុយ|ប្រាក់)?(?:ចំនួន)?\s?(?:\$\s?\d[\d,.]*|\d[\d,.]*\s?(?:ម៉ឺន\s?)?(?:រៀល|៛|ដុល្លារ|\$)))",
    r"(?:\s?(?:now|today|first|ឥឡូវ(?:នេះ)?|ថ្ងៃនេះ|ជាមុន|សិន))?",
);
// Only a salary: people activate bank cards and accounts at shops with their ID.
const SALARY_PURPOSE: &str = concat!(
    r"(?:\b(?:to|so (?:that )?we can) (?:(?:verify|confirm|validate|activate|link) (?:your|the) (?:(?:new|own|bank|employee|staff) ){0,2}|(?:receive|get|release|unlock) your (?:first )?)(?:salary|payroll)\b",
    r"|\bso (?:that )?your salary can be (?:paid|released|sent|transferred)",
    r"|(?:ផ្ទៀងផ្ទាត់|បញ្ជាក់|បើកដំណើរការ|ភ្ជាប់|ទទួល(?:បាន)?|បើក|ដក)(?:ព័ត៌មាន)?(?:គណនី|ប្រព័ន្ធ)?(?:ទទួល|បើក)?(?:ប្រាក់ខែ|(?:ប្រាក់)?បៀវត្ស))",
);
// Paying at a place or for a paper is ordinary, and so is talk about scammers.
const ID_THEN_PAY_UNLESS: &str = concat!(
    r"\b(?:counters?|branch(?:es)?|offices?|schools?|tellers?|agents?)\b|\bat (?:the|any|your|our) [^.!?]{0,20}\b(?:bank|shop)\b|\bsalary (?:card|slip|letter|certificate)s?\b",
    r"|បញ្ជរ|សាខា|ការិយាល័យ|សាលា|ភ្នាក់ងារ|នៅធនាគារ|ជនបោកប្រាស់",
    r"|\b(?:do not|don['’]?t) (?:have|need) to\b|\bfake\b[^.!?]{0,30}\bsays?\b|\bscammers? (?:\w+ )?(?:says?|said|tells?|told|asks?|asked|sends?|sent)\b",
);
// Verifying a bank or salary account, or releasing pay. Activating just "an account" is any bill.
const PAY_PURPOSE: &str = concat!(
    r"(?:\b(?:to|so (?:that )?we can) (?:(?:verify|confirm|validate) (?:your|the) (?:(?:new|own|bank|salary|payroll|aba|acleda|wing|bakong|employee|staff) ){0,3}(?:account\b|salary\b|bank details|payroll\b)",
    r"|(?:activate|link) (?:your|the) (?:(?:new|own) )?(?:bank|salary|payroll|aba|acleda|wing|bakong)\b",
    r"|verify your (?:job )?application|(?:confirm|activate) your job application|complete (?:your |the )?(?:bank|salary|account) verification",
    r"|(?:receive|get|release|unlock) your (?:first )?salary\b)",
    r"|\bverification of your (?:(?:bank|salary) )?account|\byour (?:(?:bank|salary) )?account is not (?:yet )?(?:verified|activated)",
    r"|\bto (?:verify|confirm) (?:that )?(?:the|this|your) (?:(?:bank|salary) )?account (?:is yours|belongs to you)",
    r"|\bfor (?:the )?(?:(?:salary|bank|payroll) (?:account )?|account )verification\b",
    r"|\byour (?:bank|salary|aba|acleda|wing) (?:account )?(?:must|needs? to|has to|should) be (?:verified|activated|confirmed)",
    r"|\b(?:this|it) (?:will )?(?:verif(?:y|ies)|activates?) your (?:bank|salary) account",
    r"|\bso (?:that )?your salary can be (?:paid|released|sent|transferred)",
    r"|ផ្ទៀងផ្ទាត់(?:ព័ត៌មាន)?(?:លើ|របស់)?(?:គណនី|ប្រាក់ខែ|aba|acleda|wing|ពាក្យ(?:សុំ|ស្នើសុំ)?(?:ធ្វើ)?ការងារ)",
    r"|បើកដំណើរការ(?:គណនី(?:ធនាគារ|ប្រាក់ខែ|បៀវត្ស)|ប្រព័ន្ធប្រាក់ខែ|ប្រាក់ខែ)",
    r"|ដើម្បី(?:ផ្ទៀងផ្ទាត់|បញ្ជាក់)ឈ្មោះ(?:ម្ចាស់)?គណនី",
    r"|(?:ដើម្បី|សម្រាប់)(?:ធ្វើការ)?(?:បញ្ជាក់(?:ថា)?(?:ព័ត៌មាន)?(?:គណនី|ប្រាក់ខែ)",
    r"|ភ្ជាប់គណនី(?:ធនាគារ|ទទួលប្រាក់ខែ|ប្រាក់ខែ)|(?:ដំណើរការ|(?:ធ្វើ)?ឱ្យ)(?:គណនី)?(?:ប្រាក់ខែ|បៀវត្ស)",
    r"|(?:អាច)?(?:ទទួល(?:បាន)?|បើក|ដក)(?:ប្រាក់ខែ|(?:ប្រាក់)?បៀវត្ស))",
    r"|(?:គណនី|ប្រាក់ខែ).{0,25}(?:ត្រូវ(?:តែ)?|ចាំបាច់)(?:បាន)?(?:ផ្ទៀងផ្ទាត់|បញ្ជាក់))",
);
const PAY_TO_VERIFY_UNLESS: &str = concat!(
    r"កុំ(?:បង់|ផ្ទេរ|ផ្ញើ|ស្កេន|វេរ)|(?:ហើយ|រួច)ផ្ទៀងផ្ទាត់|មិនដែល(?:ឱ្យ|តម្រូវ|ទាមទារ)|មិនតម្រូវ|ប្រាក់(?:តម្កល់|បញ្ញើ)ដំបូង",
    r"|\b(?:never|do not|don['’]?t) (?:pay|transfer|send|scan)\b|\b(?:initial|minimum) (?:deposit|balance)\b",
);
// A fee named as the price of verifying pay or a bank account.
const VERIFY_FEE: &str = concat!(
    r"\b(?:verification|activation) fee\b|\bactivation costs?\b|\bfee (?:for|to) (?:the )?(?:verification|activation|verify|activate)",
    r"|ប្រាក់ធានា(?:ការ)?(?:ផ្ទៀងផ្ទាត់|គណនី)|ថ្លៃ(?:ផ្ទៀងផ្ទាត់|បើកដំណើរការ|ធ្វើឱ្យសកម្ម)",
);
const PAY_ACCOUNT: &str = r"\b(?:salary|payroll)\b|\bbank account verification|\bverification of (?:your )?bank account|ប្រាក់ខែ|បៀវត្ស|ផ្ទៀងផ្ទាត់គណនីធនាគារ";
pub(super) const AMOUNT: &str =
    r"\$\s?\d|\d[\d,.]*\s?(?:riels?\b|khr|usd|dollars?|៛|\$|រៀល|ដុល្លារ)|ម៉ឺនរៀល";
pub(super) const NO_FEE: &str = concat!(
    r"\bno (?:\w+ )?fee|\bno need to pay|\bcovered by|\bfree\b|\bdeduct",
    r"|ឥតគិតថ្លៃ|មិនគិតថ្លៃ|មិនចាំបាច់បង់|ក្រុមហ៊ុនចេញ|កាត់ពីប្រាក់ខែ",
);

// The QR is said to carry the reader's own name, so the money seems to stay theirs.
const OWN_NAME_QR: &str = concat!(
    r"\bqr\b[^.!?]{0,40}\byour own name\b|\byour own name\b[^.!?]{0,20}\bqr\b",
    r"|qr.{0,30}ឈ្មោះ(?:របស់)?(?:អ្នក|បង|ប្អូន|អូន)ផ្ទាល់|ឈ្មោះ(?:របស់)?(?:អ្នក|បង|ប្អូន|អូន)ផ្ទាល់.{0,20}qr",
);

// Fees a fake employer asks for before the first day.
pub(super) const JOB_FEE: &str = concat!(
    r"\b(?:(?:staff|employee|id) card|uniform|training|file|registration|document|processing|admin)\b[^.!?]{0,15}\b(?:fee|deposit|cost|payment)\b",
    r"|ថ្លៃ(?:ធ្វើ)?(?:កាត|អាវ|ឯកសណ្ឋាន|វគ្គ|បណ្តុះបណ្តាល|ឯកសារ|សំណុំ|ចុះឈ្មោះ|ចុះបញ្ជី)",
);

pub(super) const SCHOOL: &str =
    r"អាហារូបករណ៍|វគ្គសិក្សា|សាលា|ចូលរៀន|\b(?:scholarship|course|school|university|class(?:es)?)\b";

pub(super) const EASY_MONEY: &str = concat!(
    r"\b(?:per|a|each) (?:day|task|hour)\b|/ ?(?:day|task|hour)\b|\bdaily (?:pay|income)|\bhigh (?:pay|salary|income)",
    r"|\blik(?:e and|ing)\b|\blikes\b|\bfollow (?:and|us|our|pages?)\b|\bwatch(?:ing)? videos",
    r"|ក្នុងមួយថ្ងៃ|ប្រាក់ខែខ្ពស់|ចំណូលខ្ពស់|ចុចឡាយ|ចុចតែ|មើលវីដេអូ|ងាយស្រួលរកលុយ",
);
pub(super) const AT_HOME: &str = r"\bfollow|\btyping\b|\bfrom home\b|វាយអក្សរ|ធ្វើនៅផ្ទះ|ពីផ្ទះ";

pub(super) const WORK: &str = r"ការងារ|ប្រាក់ខែ|បៀវត្ស|បុគ្គលិក|ធ្វើការ|សម្ភាស|\b(?:job|salary|payroll|employ\w*|hir(?:e|ed|ing)|applicant|interview|position)\b";

// The reader got the job. "ជាប់" or "received" alone also mean busy, or got a file.
pub(super) const HIRED: &str = concat!(
    r"\byou(?:['’]re| are|['’]ve been| have been) (?:now )?(?:officially |successfully )?(?:hired\b|(?:selected|accepted|approved) (?:as|for) [^.!?]{0,30}\b(?:job|position|role|cashier|waiter|waitress|barista|staff)\b)",
    r"|\byou(?:['’]ve| have)? (?:successfully )?passed (?:the |your |our )?(?:job )?interview|\byou got the job\b|\bwelcome to (?:the|our) team\b",
    r"|\byour job application (?:for [^.!?]{0,30})?(?:has been |is |was )?(?:approved|accepted|successful|went through)",
    r"|\b(?:employment|job|hiring) (?:confirmation|offer letter)\b|\b(?:approved|selected|accepted|hired) you (?:as|for)\b",
    r"|បានជាប់(?:ការងារ|សម្ភាស|ជាបុគ្គលិក)|ជាប់សម្ភាសន៍ហើយ|ទទួលបានការងារ",
    r"|(?:អ្នក|បង|ប្អូន|អូន)(?:ស្រី|ប្រុស)?(?:ត្រូវ)?បានទទួល(?:ឱ្យ)?ចូលធ្វើការ",
    r"|ត្រូវបានជ្រើសរើស(?:ឱ្យ)?(?:ជា|ធ្វើ)|ពាក្យ(?:សុំ|ស្នើសុំ)(?:ធ្វើ)?ការងារ[^។]{0,30}(?:អនុម័ត|ទទួលយក)|(?:ការ|លិខិត)បញ្ជាក់ការងារ",
);
// What a fake employer wants once the reader is "hired".
const HAND_OVER: &str = concat!(
    r"\bupload\b|\b(?:send|submit|provide|enter|attach|fill in|complete)\b[^.!?]{0,40}\b(?:id card|your id|family book|birth certificate|guardian|family details|bank (?:account|details))\b",
    r"|ផ្ទុកឡើង|អាប់ឡូត|(?:ផ្ញើ|ដាក់|បញ្ចូល|បំពេញ|ផ្ទុក)[^។]{0,30}(?:អត្តសញ្ញាណប័ណ្ណ|សំបុត្រកំណើត|សៀវភៅគ្រួសារ|អាណាព្យាបាល|លេខគណនី)",
);

pub(super) static HIRED_THEN_HAND_OVER: LazyLock<Rule> = LazyLock::new(|| {
    Rule::new(
        Signal::FakeHiring,
        &[HIRED, &format!("{HAND_OVER}|{ASK_TO_PAY}")],
        Some(NEWS_OR_WARNING),
    )
});

static HOST: LazyLock<Regex> = LazyLock::new(|| compile(r"(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+"));

pub(super) fn links_free_hosting(text: &str) -> bool {
    HOST.find_iter(text).any(|host| {
        sites::identify(host.as_str()).is_some_and(|site| site.kind == sites::Kind::Hosting)
    })
}

// Each way of asking is one signal when it's about work and another when it isn't.
pub(super) static PAY_TO_VERIFY: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let verify_unless = format!("{PAY_TO_VERIFY_UNLESS}|{NEWS_OR_WARNING}");
    let fee_unless = format!("{NO_FEE}|{verify_unless}");
    let name_unless = format!(r"\bscam\b|ការបោក|{NEWS_OR_WARNING}");
    [
        (
            // Anything between the amount and the reason names what is really paid for.
            vec![format!(
                r"(?:{ID_THEN_PAY})[\s,]*(?:ដើម្បី|សម្រាប់)?\s?{SALARY_PURPOSE}|{SALARY_PURPOSE}[^.!?។]{{0,40}}(?:{ID_THEN_PAY})\s*(?:[.!?។\n]|$)"
            )],
            format!("{ID_THEN_PAY_UNLESS}|{verify_unless}"),
        ),
        (vec![pay_to_verify()], verify_unless),
        (
            vec![VERIFY_FEE.into(), PAY_ACCOUNT.into(), AMOUNT.into()],
            fee_unless,
        ),
        (vec![OWN_NAME_QR.into(), ASK_TO_PAY.into()], name_unless),
    ]
    .into_iter()
    .flat_map(|(all, unless)| {
        let mut all: Vec<&str> = all.iter().map(String::as_str).collect();
        let other = Rule::new(Signal::PayToVerify, &all, Some(&unless)).unless_about(WORK);
        all.push(WORK);
        [
            Rule::new(Signal::PayToVerifyForWork, &all, Some(&unless)),
            other,
        ]
    })
    .collect()
});

// A job interview held by a bot; real ones are with a person.
pub(super) static BOT_INTERVIEW: LazyLock<Rule> = LazyLock::new(|| {
    Rule::new(
        Signal::FakeHiring,
        &[&format!(
            concat!(
                r"(?:\binterview(?:s|ed)?(?: for [^.!?,]{{0,30}})?(?: (?:will|is|be|being|held|done|conducted|take|takes|place))*(?: (?:by|with|through|via|on)\b| here ?:| link ?:| ?:)",
                r"|សម្ភាសន៍(?:\s|ការងារ|អនឡាញ|អ្នក|បង|របស់(?:អ្នក|បង|អូន)|នឹង|ធ្វើ(?:ឡើង)?|ដោយស្វ័យប្រវត្តិ|សូម)*(?:ជាមួយ|តាម(?:រយៈ)?|ក្នុង|ចូល|៖|:)(?:\s?(?:តំណ|លីង)(?:ខាងក្រោម)?)?)",
                r"\s*(?:https://)?(?:(?:our|the|a|an|official|company|hr|hiring|recruitment)\s+)*(?:telegram\s*)?(?:{bot}|(?:bot|បូត|ប៊ត)(?:$|[^a-z]))",
                r"|(?:{bot}|\b(?:start|open) (?:the |our )?bot\b|ចុច ?start ?ក្នុង ?(?:telegram )?bot|ចុចលើ ?(?:telegram )?bot)[^.!?,។]{{0,60}}",
                r"(?:\bto (?:start|begin|do|take|complete|finish) (?:your |the )?(?:online )?(?:job )?interview|\banswer\b[^.!?]{{0,30}}\binterview",
                r"|(?:ដើម្បី|ហើយ|រួច)(?:ចាប់ផ្តើម|ធ្វើ|បញ្ចប់)(?:ការ)?សម្ភាស)",
                r"|\bbot will interview you\b",
            ),
            bot = r"(?:@|t\.me/)\w*bot\b",
        )],
        Some(NEWS_OR_WARNING),
    )
    .unless_about(
        r"\b(?:developer|programmer|develop|build|maintain|practi[cs]e|mock|prepar\w+|tips)\b|ហាត់|អនុវត្ត|ត្រៀម|អ្នកសរសេរ|បង្កើត ?bot",
    )
});

const BOOK_KM: &str = r"(?:ចុះឈ្មោះ|កក់|ដាក់ពាក្យ|ណាត់(?:ម៉ោង|ពេល))";
const ANY_BOT: &str = r"(?:(?:https://)?(?:@|t\.me/)[a-z0-9_]*bot|\b(?:(?:our|the) )?(?:telegram )?bot(?-u:\b)|បូត|ប៊ត)";

static BOOKS_INTERVIEW: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"\b(?:book(?:ing)?|(?:re)?schedul(?:e|ing)|register|apply|sign up) (?:(?:an?|the|your|our|job|online|time|slot|for) )*interview",
            r"|{BOOK_KM}(?:ម៉ោង|ពេល|កន្លែង|ចូល(?:រួម)?|ធ្វើ|សុំ|ការ|ដើម្បី|សម្រាប់|និង|\s)*សម្ភាស",
            r"|(?:\b(?:open|start|message|use|via|through) |: ?){ANY_BOT} (?:to|and) (?:book|schedule|register|apply|sign up)\b",
            r"|(?:ចូល|បើក|ចុច|តាម(?:រយៈ)?|៖)(?:លើ|ទៅ|ក្នុង|\s)*{ANY_BOT}\s*(?:ដើម្បី|រួច|ហើយ)?\s*{BOOK_KM}",
        ),
        BOOK_KM = BOOK_KM,
        ANY_BOT = ANY_BOT,
    ))
});
static BOOKS_THEN_BOT: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        r"(?P<done>បាន\s*)?(?:\b(?:book|schedule|register|apply|sign up)\b|{BOOK_KM})(?P<between>[^.!?។]{{0,60}}?){ANY_BOT}"
    ))
});

/// Booking an interview or applying through a bot is ordinary, unlike an interview the bot holds.
pub(super) fn books_through_bot(text: &Normalized) -> bool {
    text.matches(&BOOKS_INTERVIEW)
        || [&text.spaced, &text.compact].into_iter().any(|text| {
            BOOKS_THEN_BOT.captures_iter(text).any(|found| {
                let between = &found["between"];
                let interview = between.contains("interview") || between.contains("សម្ភាស");
                // "You applied, please open the bot": the applying is over.
                let already_done = found.name("done").is_some() && between.contains("សូម");
                !interview && !already_done
            })
        })
}

fn pay_to_verify() -> String {
    // The request and its reason are often two sentences.
    let gap = r"[^.!?។]{0,80}(?:[.!?។\n][^.!?។]{0,60})?";
    format!(
        concat!(
            r"(?:{ask}){gap}{purpose}|{purpose}{gap}(?:{ask})",
            r"|\b(?:verify|confirm) your (?:(?:bank|salary) )?(?:account|salary) by (?:paying|transferring|scanning|depositing)",
            r"|(?:សូម|ត្រូវ)(?:ធ្វើការ)?(?:ផ្ទៀងផ្ទាត់|បញ្ជាក់)(?:គណនី|ប្រាក់ខែ)[^.!?។]{{0,40}}ដោយ(?:ការ)?(?:បង់|ផ្ទេរ|វេរ|ស្កេន)",
        ),
        ask = ASK_TO_PAY,
        gap = gap,
        purpose = PAY_PURPOSE,
    )
}

pub(super) static UNIFORM_GIVEN: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"(?:អាវ|ឯកសណ្ឋាន)\s?(?:ក្រុមហ៊ុន|ហាង|យើង)(?:ខ្ញុំ)?(?:នឹង)?(?:ផ្តល់)?ជូន|(?:ក្រុមហ៊ុន|ហាង|យើង)(?:ខ្ញុំ)?(?:នឹង)?ជូន(?:អាវ|ឯកសណ្ឋាន)",
    )
});
pub(super) static UNIFORM_FEE: LazyLock<Regex> =
    LazyLock::new(|| compile(r"ថ្លៃ\s*(?:ធ្វើ)?\s*(?:អាវ|ឯកសណ្ឋាន)"));

#[cfg(test)]
mod tests {
    use super::super::check;
    use super::*;

    fn signals(text: &str) -> Vec<Signal> {
        check(text).signals
    }

    #[test]
    fn fake_job_applications_are_caught() {
        use Signal::{FakeHiring, PayToVerify, PayToVerifyForWork};
        let cases = [
            (FakeHiring, "សូមចូលសម្ភាសន៍ការងារជាមួយ @acme_hr_bot ក្នុង Telegram"),
            (
                FakeHiring,
                "Your interview for the cashier job will be held by @acme_hr_bot. Press Start.",
            ),
            (
                FakeHiring,
                "ការសម្ភាសន៍ការងាររបស់អ្នកនឹងធ្វើឡើងតាមរយៈ bot ក្នុង Telegram",
            ),
            (
                FakeHiring,
                "Please open t.me/AcmeHiringBot to start your interview.",
            ),
            (
                PayToVerifyForWork,
                "ដើម្បីផ្ទៀងផ្ទាត់គណនីធនាគារសម្រាប់បើកប្រាក់ខែ សូមស្កេន QR បង់ ១០,០០០ រៀល រួចផ្ញើបង្កាន់ដៃ",
            ),
            (
                PayToVerifyForWork,
                "Please scan the KHQR and pay 10,000 riel to verify your bank account for your salary, then upload the receipt.",
            ),
            (
                PayToVerifyForWork,
                "To receive your salary, you must pay 10,000 riel first.",
            ),
            (
                PayToVerifyForWork,
                "សូមបង់ថ្លៃផ្ទៀងផ្ទាត់គណនី ១០០០០ រៀល ដើម្បីបញ្ចប់ពាក្យសុំការងារ",
            ),
            (PayToVerify, "សូមផ្ទេរ ១ ដុល្លារ ដើម្បីបញ្ជាក់គណនីរបស់អ្នក"),
            (
                PayToVerify,
                "Please verify your bank account by paying 10,000 riel.",
            ),
        ];
        let missed: Vec<_> = cases
            .into_iter()
            .filter(|(signal, text)| {
                let found = check(text);
                !found.signals.contains(signal)
                    || crate::verdict::decide(&found) == crate::verdict::Level::NoKnownSignals
            })
            .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn many_wordings_of_the_fake_application_are_caught() {
        let missed: Vec<_> = [
            "អ្នកត្រូវបង់ប្រាក់ ១០,០០០ រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនី",
            "សូមបង ស្កេន QR ខាងក្រោម ដើម្បីបញ្ជាក់គណនីធនាគារ",
            "ដើម្បីបើកប្រាក់ខែជូន សូមបងផ្ទេរ 10000៛ មកសិន",
            "សូមអូនបាញ់លុយ ១ម៉ឺនរៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            "ជំហានចុងក្រោយ៖ ផ្ទៀងផ្ទាត់គណនី។ សូមស្កេន KHQR ហើយបង់ ១០,០០០ រៀល",
            "សូមធ្វើការផ្ទៀងផ្ទាត់គណនីធនាគារ ដោយផ្ទេរប្រាក់ចំនួន ១០,០០០ រៀល",
            "ថ្លៃផ្ទៀងផ្ទាត់គណនី ១០០០០ រៀល សូមបង់មុនម៉ោង ៥",
            "បង់ 10000 រៀល ដើម្បីភ្ជាប់គណនីទទួលប្រាក់ខែ",
            "សូមបងស្កេនបង់ ១០,០០០ រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនី ABA របស់បង",
            "ដើម្បីទទួលប្រាក់ខែបាន បងត្រូវស្កេន QR នេះ បង់ ១០០០០ រៀល",
            "ការផ្ទៀងផ្ទាត់គណនី៖ សូមបង់ ១០០០០ រៀល រួចផ្ញើស្លីបមក",
            "សូមផ្ញើប្រាក់ ១០០០០ រៀល ដើម្បីបញ្ជាក់ថាគណនីរបស់អ្នកដំណើរការ",
            "To activate your salary account, scan this QR and pay 10,000 riel.",
            "You need to send 10,000 riel to confirm your bank account before we pay your salary.",
            "Please make a transfer of 10,000 riel. This is to verify your ABA account for payroll.",
            "For salary account verification, kindly pay 10,000 KHR and upload your receipt.",
            "Please verify your bank account to receive your salary. Scan the QR and pay 10,000 riel.",
            "Pay 10000 riel to verify your account and upload the slip.",
            "អ្នកនឹងត្រូវសម្ភាសន៍ជាមួយ bot របស់យើង សូមចុច @acme_recruit_bot",
            "សូមចុចលើ @acme_recruit_bot ដើម្បីចាប់ផ្តើមការសម្ភាសន៍",
            "ការសម្ភាសន៍៖ https://t.me/AcmeRecruitBot",
            "សម្ភាសន៍ការងារ សូមចូល @acme_hr_bot",
            "Please do your interview with our official bot @acme_hr_bot",
            "Your online interview will take place on our Telegram bot.",
            "Start the interview here: @acme_hr_bot",
            "Congratulations! You got the job. Upload your ID card to https://acme.lovable.app/id",
            "បងជួយបង់ថ្លៃផ្ទៀងផ្ទាត់គណនី ១០០០០៛ សិនណា",
            "ដើម្បីអោយគណនីប្រាក់ខែដំណើរការ សូមបង់ ១០,០០០ រៀល",
            "ប្អូនត្រូវបង់ ១ម៉ឺន ដើម្បីផ្ទៀងផ្ទាត់គណនី បន្ទាប់មកផ្ញើបង្កាន់ដៃមក HR",
            "សូមស្កេនកូដ QR ដើម្បីផ្ទៀងផ្ទាត់ប្រាក់ខែ",
            "មុននឹងបើកប្រាក់ខែ អ្នកត្រូវផ្ទៀងផ្ទាត់គណនី ដោយវេរលុយ ១០០០០ រៀល",
            "សូមផ្ទេរ 10,000 រៀល ដើម្បីផ្ទៀងផ្ទាត់ គណនី ធនាគារ របស់ អ្នក",
            "Before we release your salary you have to verify your bank account. Please pay 10,000 riel to this QR.",
            "Dear candidate, please transfer 10,000 riel to activate your payroll account.",
            "Your salary account needs to be activated. Scan this QR and send us the receipt.",
            "We need you to pay 10,000 riel to verify your account.",
            "Verification fee: 10,000 riel. Pay now to verify your salary account.",
            "ក្រុមហ៊ុននឹងសម្ភាសន៍អ្នកតាម bot សូមចុចតំណ t.me/acme_hr_bot",
            "Please complete the interview with @acme_hr_bot within 24 hours.",
            "សូមបង់ប្រាក់ចំនួន ១០០០០ រៀល ដើម្បីបញ្ជាក់ព័ត៌មានគណនីធនាគាររបស់អ្នក",
            "ដើម្បីបញ្ចប់ការផ្ទៀងផ្ទាត់គណនី សូមបង់ 10,000៛",
            "សូមអ្នកស្កេន QR ខាងក្រោម រួចបង់ 10000 រៀល ជាការផ្ទៀងផ្ទាត់គណនី",
            "ផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ៖ ស្កេន QR បង់ ១០០០០ រៀល",
            "ក្រុមហ៊ុនត្រូវការផ្ទៀងផ្ទាត់គណនីរបស់បង សូមវេរ ១០០០០ រៀល",
            "ទឹកប្រាក់ ១០០០០ រៀលនេះ ដើម្បីផ្ទៀងផ្ទាត់គណនី សូមបង់ឥឡូវនេះ",
            "អ្នកត្រូវស្កេនបង់ប្រាក់ ដើម្បីដំណើរការគណនីប្រាក់ខែ",
            "Kindly pay 10,000 riel for the verification of your bank account.",
            "Pay 10,000 riel now so we can activate your salary account.",
            "To verify that the bank account is yours, please scan the QR and pay 10,000 riel.",
            "Your bank account is not verified yet. Please pay 10,000 riel to verify it.",
            "សូមចូលសម្ភាសន៍តាមតំណខាងក្រោម @AcmeHR_bot",
            "ជំហានបន្ទាប់ សូមសម្ភាសន៍ជាមួយ Bot របស់ HR",
            "Your interview will be done by a Telegram bot.",
            "Next step: interview with our bot https://t.me/acme_hr_bot",
            "Your job application has been accepted. Please upload your documents: acme.lovable.app",
        ]
        .into_iter()
        .filter(|text| {
            !signals(text).iter().any(|signal| {
                matches!(
                    signal,
                    Signal::FakeHiring | Signal::PayToVerify | Signal::PayToVerifyForWork
                )
            })
        })
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn honest_job_salary_bank_and_shop_messages_are_not_fake_applications() {
        let flagged: Vec<_> = [
            "ហាងកាហ្វេជ្រើសរើសបុគ្គលិកគិតលុយ និស្សិត និងអ្នកគ្មានបទពិសោធន៍ក៏បាន ទាក់ទង Telegram 012 345 678",
            "Hiring waiters and baristas, students welcome. Send your CV to jobs.cafe@gmail.com or Telegram @cafe_hr",
            "សូមអញ្ជើញមកសម្ភាសន៍ការងារនៅការិយាល័យ ថ្ងៃចន្ទ ម៉ោង ៩ ព្រឹក",
            "Your job interview is on Friday at 2pm over Zoom. Please confirm.",
            "អបអរសាទរ អ្នកបានជាប់ការងារ។ សូមបំពេញព័ត៌មានបុគ្គលិកតាម https://forms.gle/abc123",
            "Congratulations, you're hired! Read the staff handbook at https://www.ababank.com/careers before Monday.",
            "សូមផ្ញើលេខគណនីធនាគាររបស់អ្នក ដើម្បីឱ្យផ្នែកគណនេយ្យបើកប្រាក់ខែ",
            "Please send your ABA account number so we can pay your salary.",
            "ធនាគារ៖ សូមផ្ទៀងផ្ទាត់គណនីរបស់អ្នកនៅក្នុងកម្មវិធី មុនថ្ងៃទី ៣០",
            "Please verify your account in the app. There is no fee.",
            "ធនាគារមិនដែលឱ្យអ្នកបង់លុយ ដើម្បីផ្ទៀងផ្ទាត់គណនីទេ",
            "Never pay anyone to verify your account or to get your salary.",
            "កុំស្កេន QR បង់លុយ ដើម្បីផ្ទៀងផ្ទាត់គណនី បើមាននរណាសុំ",
            "សូមបង់ថ្លៃចុះឈ្មោះ ដើម្បីបញ្ជាក់ការដាក់ពាក្យចូលរៀន",
            "Please pay the $20 application fee to confirm your application to the university.",
            "ស្កេន QR បង់លុយ ហើយផ្ញើបង្កាន់ដៃមក ដើម្បីបញ្ជាក់ការកុម្ម៉ង់",
            "Please scan the QR to pay and send the receipt so we can confirm your order.",
            "ខ្ញុំត្រូវបង់លុយ ដើម្បីបើកដំណើរការគណនី Spotify របស់ខ្ញុំ",
            "We are hiring a developer to maintain our @acme_shop_bot. Interview at our office on Monday.",
            "Order on our Telegram bot @acme_shop_bot and get free delivery.",
            "ជ្រើសរើសបុគ្គលិកលក់ ដាក់ពាក្យតាម https://acme.wixsite.com/jobs",
            "ដាក់ពាក្យតាម @acme_jobs_bot បេក្ខជនជាប់ជ្រើសរើស យើងនឹងហៅមកសម្ភាសន៍នៅការិយាល័យ",
            "Apply through @acme_jobs_bot, shortlisted people will be called for an interview at our office.",
            "សូមផ្ទៀងផ្ទាត់ឈ្មោះគណនី មុនពេលផ្ទេរប្រាក់",
            "ធនាគារ៖ ដើម្បីផ្ទៀងផ្ទាត់គណនីរបស់អ្នក សូមបើកកម្មវិធី។ មិនគិតថ្លៃទេ",
            "To open a savings account, please deposit the minimum balance of $5 to activate your account.",
            "You do not need to pay anything to verify your account.",
            "ក្រុមហ៊ុននឹងផ្ទេរប្រាក់ខែចូលគណនី ABA របស់បុគ្គលិកនៅចុងខែ",
            "សូមបង់ថ្លៃឯកសណ្ឋាន នៅថ្ងៃចូលធ្វើការដំបូង នៅការិយាល័យ",
            "សូមបង់ប្រាក់ ១០,០០០ រៀល ថ្លៃអាវបុគ្គលិក នៅបញ្ជរ",
            "ដើម្បីទទួលប្រាក់ខែ សូមផ្ញើលេខគណនី ABA មកផ្នែកគណនេយ្យ",
            "សូមផ្ទៀងផ្ទាត់គណនីរបស់អ្នក ដោយបញ្ចូលលេខកូដក្នុងកម្មវិធី",
            "សូមស្កេន QR ដើម្បីបង់ថ្លៃកាហ្វេ",
            "ប្រាក់ខែបានចូលគណនីហើយ សូមបងពិនិត្យ",
            "សូមផ្ទេរប្រាក់ថ្លៃផ្ទះ ហើយផ្ញើបង្កាន់ដៃ ដើម្បីបញ្ជាក់",
            "ក្រុមហ៊ុនមិនតម្រូវឱ្យបេក្ខជនបង់ប្រាក់ ដើម្បីផ្ទៀងផ្ទាត់គណនីឡើយ",
            "បេក្ខជនជាប់សម្ភាសន៍ សូមយកឯកសារមកការិយាល័យ",
            "ក្រុមហ៊ុនយើងលក់ bot សម្រាប់ Telegram សម្ភាសន៍គ្រាន់តែជាជំហានមួយ",
            "សូមអញ្ជើញមកសម្ភាសន៍នៅ ការិយាល័យ ឬតាម Telegram @acme_hr",
            "ABA: Verify your account in ABA Mobile to keep receiving your salary. It's free.",
            "Please pay your electricity bill. Your account has been updated.",
            "The interview is on Zoom at 3pm, the link is in your email.",
            "Your salary has been paid to your account. Thank you.",
            "You're hired! Please bring your ID card to the shop on Monday.",
            "We can pay your salary by bank transfer or cash.",
            "Scan the QR to pay for your uniform at the counter.",
            "Join our interview workshop: register at acme.wixsite.com/workshop",
            "Please send your bank account to HR so we can transfer your salary.",
            "បងជួយបង់ថ្លៃទឹកភ្លើងសិនណា",
            "សូមបង់ប្រាក់កម្ចី ហើយផ្ទៀងផ្ទាត់គណនីរបស់អ្នកក្នុងកម្មវិធី",
            "ដើម្បីទទួលប្រាក់ខែ អ្នកត្រូវបើកគណនី ABA នៅសាខាណាមួយ",
            "ប្រាក់ខែខែនេះនឹងវេរចូលថ្ងៃទី ២៨",
            "អតិថិជនត្រូវបង់ប្រាក់មុន ដើម្បីកក់បន្ទប់",
            "Please transfer my salary to my account.",
            "Please pay 10,000 riel for the job fair ticket.",
            "Dear staff, please verify your bank account number in the HR system before payroll runs.",
            "Scan the QR and pay $3 for your lunch; salary deductions are not available.",
            "To continue to the interview, reply to this email.",
            "We interview every Monday. Follow our news on @acme_news_bot.",
            "ការសម្ភាសន៍នឹងធ្វើឡើងនៅការិយាល័យ សូមកុំភ្លេចយកប័ណ្ណ",
            "អ្នកបានជាប់អាហារូបករណ៍ សូមមើលបញ្ជីនៅ acme.wordpress.com",
            "សូមបង់ប្រាក់ថ្លៃវគ្គបណ្តុះបណ្តាល ហើយផ្ញើបង្កាន់ដៃ",
            "បុគ្គលិកត្រូវផ្ញើលេខគណនី ដើម្បីបើកប្រាក់ខែ",
            "អតិថិជនជាទីមេត្រី សូមបង់ថ្លៃអ៊ីនធឺណិត ដើម្បីបន្តប្រើប្រាស់គណនី",
            "Your account is verified. You can now receive your salary.",
            "You can pay with KHQR at any branch to activate your SIM.",
            "Our team will interview you by phone. Don't forget your CV.",
            "The bot team interview is at 2pm in room B.",
            "We are selected as the best cafe! See the photos at acme.wordpress.com",
            "We accept applications for the cashier position at acme.carrd.co",
            "សូមចុច Start ក្នុង @acme_shop_bot ដើម្បីកុម្ម៉ង់អាហារ",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .map(|text| (signals(text), text))
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn hired_then_papers_fee_bot_or_verification_is_caught() {
        use Signal::{FakeHiring, HiringFee, PayToVerify, PayToVerifyForWork};
        let cases = [
            (
                FakeHiring,
                "អ្នកត្រូវបានទទួលឱ្យចូលធ្វើការ សូមផ្ញើអត្តសញ្ញាណប័ណ្ណតាម acme-team.web.app",
            ),
            (
                FakeHiring,
                "We have approved you as our new waiter. Upload your ID card: acme-team.web.app",
            ),
            (HiringFee, "អ្នកបានជាប់ការងារហើយ សូមបង់ថ្លៃកាតបុគ្គលិក ៥ដុល្លារ មុនចូលធ្វើការ"),
            (HiringFee, "បងជាប់សម្ភាសន៍ហើយ មុនចូលធ្វើការ សូមផ្ទេរថ្លៃអាវ ១០ដុល្លារ"),
            (HiringFee, "អ្នកត្រូវបានជ្រើសរើសជាបុគ្គលិក ថ្លៃចុះឈ្មោះ ២ម៉ឺនរៀល ត្រូវបង់ជាមុន"),
            (
                HiringFee,
                "You're hired! Pay the $5 staff card fee before you start.",
            ),
            (
                HiringFee,
                "You have passed the interview. A $15 training fee is required first.",
            ),
            (
                HiringFee,
                "Welcome to the team. Please send $3 for your employee file fee.",
            ),
            (PayToVerifyForWork, "ថ្លៃផ្ទៀងផ្ទាត់ ១០,០០០ រៀល សម្រាប់គណនីបើកប្រាក់ខែ"),
            (PayToVerifyForWork, "១០,០០០៛ ជាថ្លៃបើកដំណើរការប្រព័ន្ធប្រាក់ខែរបស់អ្នក"),
            (
                PayToVerifyForWork,
                "Payroll activation fee: 10,000 riel. Send the receipt to HR.",
            ),
            (
                PayToVerifyForWork,
                "There is a 10,000 KHR fee for verification of staff salary details.",
            ),
            (PayToVerify, "Bank account verification fee is $2.50."),
            (PayToVerify, "សូមបង់ ១០០០០ រៀល ដើម្បីផ្ទៀងផ្ទាត់ឈ្មោះគណនី"),
            (PayToVerify, "Pay 10,000 riel to verify the account name."),
            (PayToVerify, "ស្កេន QR បង់លុយបានហើយ QR នោះចេញឈ្មោះរបស់អ្នកផ្ទាល់ កុំបារម្ភ"),
            (
                PayToVerify,
                "Please pay with this QR, it shows your own name so the money stays yours.",
            ),
            (PayToVerifyForWork, "ប្អូនមេត្តាវេរ ១ម៉ឺនរៀល ដើម្បីបើកប្រាក់ខែ"),
            (
                PayToVerifyForWork,
                "A payment of 10,000 riel is required to verify your salary account.",
            ),
            (FakeHiring, "សូមចុច Start ក្នុង bot រួចឆ្លើយសំណួរ ដើម្បីបញ្ចប់ការសម្ភាសន៍"),
            (
                FakeHiring,
                "Start the bot and answer every question to finish your interview.",
            ),
            (
                FakeHiring,
                "Open @acme_work_bot and answer the interview questions.",
            ),
            (FakeHiring, "អរគុណដែលបានដាក់ពាក្យ សូមសម្ភាសន៍ជាមួយ @acme_hr_bot"),
            (
                FakeHiring,
                "Thanks for applying, please do your interview with @acme_hr_bot",
            ),
            (FakeHiring, "អរគុណដែលបាន ដាក់ពាក្យ សូមសម្ភាសន៍ជាមួយ @acme_hr_bot"),
            (FakeHiring, "ក្រុមហ៊ុនណាត់អ្នកសម្ភាសន៍ជាមួយ @acme_hr_bot"),
            (
                FakeHiring,
                "To register, do your interview with @acme_hr_bot",
            ),
            (FakeHiring, "សូមសម្ភាសន៍ជាមួយ @acme_hr_bot ដើម្បីដាក់ពាក្យ"),
            (
                Signal::UpfrontFee,
                "ការងារនៅហាង យើងជូនអាវ សូមបង់ថ្លៃចុះឈ្មោះ ១០ដុល្លារ ជាមុន",
            ),
        ];
        let missed: Vec<_> = cases
            .into_iter()
            .filter(|(signal, text)| !signals(text).contains(signal))
            .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn honest_messages_near_the_fake_application_are_not_flagged() {
        let flagged: Vec<_> = [
            "អ្នកបានជាប់វគ្គសិក្សា សូមបង់ថ្លៃចុះឈ្មោះ ៥ដុល្លារ មុនថ្ងៃចូលរៀន",
            "Your registration for the fun run is approved. Please pay the $5 registration fee first.",
            "ហាងលក់អាវ សូមកក់ប្រាក់ ៥ដុល្លារ មុនពេលយើងកាត់ដេរ",
            "Scan the QR to pay for your noodles, then show us the receipt.",
            "Practise for your interview: open @acme_study_bot and answer the interview questions.",
            "ហាត់សម្ភាសន៍ការងារ ចុច Start ក្នុង bot ដើម្បីអនុវត្តសំណួរសម្ភាសន៍",
            "I got the job! Here is my portfolio: sreyneang.github.io",
            "នេះជាស្នាដៃរបស់ខ្ញុំ sok-portfolio.vercel.app ខ្ញុំចង់ដាក់ពាក្យធ្វើការ",
            "You're hired! Start Monday at 8am at our Toul Kork shop. The uniform is free.",
            "អ្នកបានជាប់ការងារ ចូលធ្វើការថ្ងៃចន្ទ ម៉ោង ៨ នៅការិយាល័យ កុំភ្លេចយកអត្តសញ្ញាណប័ណ្ណ",
            "Your salary account has no activation fee, even if the balance is $0.",
            "គណនីប្រាក់ខែ មិនគិតថ្លៃបើកដំណើរការទេ ទោះ ០ រៀល",
            "ហាងកាហ្វេត្រូវការបុគ្គលិក មិនត្រូវការបទពិសោធន៍ ប្រាក់ខែ ២០០ដុល្លារ",
            "Waiter wanted, no experience needed. Come to our shop on Street 63.",
            "និស្សិតក៏បាន មិនត្រូវការបទពិសោធន៍ ធ្វើការនៅហាងបាយ",
            "អ្នកបានទទួលប្រាក់ខែហើយ សូមមើលគោលការណ៍ក្រុមហ៊ុននៅ acme.notion.site",
            "បងជាប់ធ្វើការ ចាំមើលរូបនៅ acme.blogspot.com ពេលក្រោយ",
            "បុគ្គលិកទាំងអស់ អ្នកបានទទួលឯកសារប្រជុំហើយ សូមអានតាម acme.notion.site",
            "Send your CV to @acme_jobs_bot for an interview at our office.",
            "Register through @acme_jobs_bot to attend an interview at our Phnom Penh branch on Monday.",
            "ដាក់ពាក្យតាម @acme_jobs_bot ដើម្បីចូលសម្ភាសន៍នៅការិយាល័យថ្ងៃសុក្រ",
            "HR will finish the salary account verification and transfer your salary on Friday.",
            "ផ្នែកគណនេយ្យនឹងផ្ទៀងផ្ទាត់គណនីបងសិន ហើយផ្ទេរប្រាក់ខែនៅថ្ងៃទី ២៨",
            "To receive your first salary, transfer your documents to the HR office.",
            "សូមផ្ទេរឯកសារទៅផ្នែកគណនេយ្យ ដើម្បីទទួលប្រាក់ខែ",
            "សូមបង់ថ្លៃអ៊ីនធឺណិត ដើម្បីបើកដំណើរការគណនីរបស់អ្នកឡើងវិញ",
            "Please pay your annual membership at the front desk to activate your account.",
            "Please pay the school bus fee. Account activation takes one day.",
            "Get your merchant QR under your own name and pay no monthly fee.",
            "ស្នើសុំ QR ដាក់ឈ្មោះអ្នកផ្ទាល់ ដើម្បីឱ្យអតិថិជនបង់ប្រាក់ងាយស្រួល",
            "Welcome to the team! Our staff handbook and documents are at acme.notion.site",
            "You're hired! No need to pay for anything, the uniform fee is covered by us. An ID card is required.",
            "Please pay at the counter and bring your ID card for verification.",
            "Please pay the $3 fee at the bank for the verification of your documents.",
            "You have passed the interview for the scholarship program. Please pay the $10 registration fee before you start classes.",
            "Welcome to the team! Please pay the $12 uniform fee to coach Dara before you start training.",
            "អ្នកបានជាប់សម្ភាសន៍ចូលរៀនហើយ សូមបង់ថ្លៃចុះឈ្មោះ ២០ដុល្លារ មុនថ្ងៃទី ៥",
            "អ្នកបានជាប់ការងារហើយ ថ្លៃឯកសណ្ឋានក្រុមហ៊ុនជូន សូមមកយកមុនចូលធ្វើការ",
            "Please book your interview via @acme_jobs_bot, then come to our office.",
            "Please book your interview via t.me/acme_jobs_bot, then come to our office.",
            "Schedule your interview through @acme_jobs_bot. The interview is at our shop.",
            "ចុះឈ្មោះសម្ភាសន៍ តាម @acme_jobs_bot រួចមកសម្ភាសន៍នៅហាង",
            "ដើម្បីកក់ម៉ោងសម្ភាសន៍ សូមចូល @acme_jobs_bot",
            "ណាត់ម៉ោងសម្ភាសន៍ តាម @acme_jobs_bot រួចមកហាង",
            "ដាក់ពាក្យធ្វើជាអ្នករត់តុតាម @acme_jobs_bot រួចធ្វើសម្ភាសន៍នៅហាង",
            "អ្នកបានកក់ម៉ោងសម្ភាសន៍តាម @acme_jobs_bot ហើយ សូមមកហាងថ្ងៃច័ន្ទ",
            "ក្រុមហ៊ុនទទួលចូលធ្វើការភ្លាម សូមផ្ញើ CV និងអត្តសញ្ញាណប័ណ្ណ មើលព័ត៌មាននៅ acme.wixsite.com/jobs",
        ]
        .into_iter()
        .filter(|text| !signals(text).is_empty())
        .map(|text| (signals(text), text))
        .collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn plain_word_gaps_in_the_fake_application_are_covered() {
        use Signal::{FakeHiring, PayToVerifyForWork};
        let cases = [
            (
                PayToVerifyForWork,
                "លោកអ្នកត្រូវដាក់ ១០០០០ រៀល ជាប្រាក់ធានាគណនីបៀវត្ស",
            ),
            (PayToVerifyForWork, "សូមបង់ ១០០០០ រៀល ដើម្បីទទួលប្រាក់បៀវត្ស"),
            (
                PayToVerifyForWork,
                "HR notice: salary account activation costs 10,000 riel.",
            ),
            (
                FakeHiring,
                "Your job application went through! Send your family book via acme-desk.vercel.app",
            ),
            (FakeHiring, "សូមចុចលើ bot ដើម្បីចាប់ផ្តើមការសម្ភាសន៍"),
            (FakeHiring, "ចុចលើ bot ហើយធ្វើសម្ភាសន៍"),
        ];
        let missed: Vec<_> = cases
            .into_iter()
            .filter(|(signal, text)| !signals(text).contains(signal))
            .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        for text in [
            "ប្រាក់បៀវត្សខែនេះ ២៥០ដុល្លារ បានវេរចូលគណនីហើយ",
            "សូមបង់ប្រាក់ធានា ៥០ដុល្លារ សម្រាប់ជួលបន្ទប់",
            "The SIM activation costs $1 at any shop.",
            "Your application went through. We will call you about the interview.",
            "សូមចុចលើ bot ដើម្បីកុម្ម៉ង់អាហារ",
        ] {
            assert!(signals(text).is_empty(), "{:?}: {text}", signals(text));
        }
    }

    #[test]
    fn paying_for_a_salary_after_sending_an_id_counts() {
        for text in [
            "Send a photo of your ID card now and scan the QR to pay 10,000 riel to verify your salary account",
            "You must submit a selfie and then pay 20,000 riel so that your salary can be released.",
            "សូមផ្ញើរូបអត្តសញ្ញាណប័ណ្ណ ហើយស្កេន QR បង់ ១០,០០០រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            "Take a selfie and pay 10,000 riel so your salary can be released.",
            "សូមផ្ញើរូបអត្តសញ្ញាណប័ណ្ណ និងបង់ ១០,០០០រៀល ដើម្បីទទួលប្រាក់ខែ",
            "To activate your salary account, submit your ID photo and pay $10.",
            "អ្នកត្រូវថតរូបអត្តសញ្ញាណប័ណ្ណ ហើយស្កេន QR បង់ប្រាក់ ២០០០០រៀល ដើម្បីទទួលប្រាក់ខែ",
            "Upload your ID card and then pay $5 to activate your payroll account",
            "Send your ID card photo & pay $5 to verify your payroll account",
            "Upload a selfie with your ID and transfer $10 to activate your salary account today",
            "ផ្ញើរូបអត្តសញ្ញាណប័ណ្ណ ហើយបង់ 20000 រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            "ថតអត្តសញ្ញាណប័ណ្ណមក និងបង់ ១ម៉ឺនរៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីទទួលប្រាក់ខែ",
            "To receive your first salary, upload your ID card and transfer $10 today.",
            "ដើម្បីទទួលប្រាក់ខែ សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៥ដុល្លារ",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៥ដុល្លារ ដើម្បីទទួលប្រាក់បៀវត្ស",
        ] {
            assert_ne!(signals(text), [], "{text}");
        }
        for text in [
            "To get your new card, fill in the form at the counter and pay $5 to activate your ABA card.",
            "សូមបំពេញទម្រង់នៅបញ្ជរ ហើយបង់ ៥ដុល្លារ ថ្លៃកាត ដើម្បីបើកដំណើរការគណនីធនាគារ",
            "Submit your timesheet by Friday and pay $2 for the lost badge so your salary can be paid on time.",
            "Send the slip to HR and pay $3 for the new ID card. Your salary account must be confirmed by HR this week.",
            "Send your ID card to our branch and pay $5 to activate your ABA card.",
            "Please submit your passport at the counter and pay $5 to verify your bank account.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណមកសាខា ហើយបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីធនាគារ",
            "សូមផ្ញើរូបអត្តសញ្ញាណប័ណ្ណមកការិយាល័យ និងបង់ ៥ដុល្លារ ដើម្បីផ្ទៀងផ្ទាត់គណនី",
            "Submit the form and transfer $20 to the school to confirm your bank details.",
            "He sent his ID card and paid $5, now the bank is checking his account.",
            "គាត់បានផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៥ដុល្លារ ដើម្បីផ្ទៀងផ្ទាត់គណនីរបស់គាត់",
            "Never send your ID card and pay $5 to verify your bank account.",
            "Please send your ID card and pay slip to HR to confirm your salary account.",
            "Go to the HR desk and scan the QR to confirm your salary account.",
            "Send your timesheet to HR and scan the QR at the door to confirm your salary details.",
            "We will check your documents and pay $1 into your account to verify your bank account.",
            "Send us your account number and we will transfer $0.01 to verify your account.",
            "Open ABA Mobile and scan the QR to pay. Our cashier will confirm the order.",
            "Bring your ID card to the branch and pay $5 for the new card. Staff will verify your account.",
            "Send the receipt to accounting and pay the driver $2 when he arrives. HR will verify your salary on Friday.",
            "Submit the form and pay $20 for the course at the school office.",
            "គាត់បានស្កេន QR ហើយបង់ ២០ដុល្លារ ឥឡូវធនាគារកំពុងផ្ទៀងផ្ទាត់គណនីរបស់គាត់",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណទៅផ្នែក HR ហើយរង់ចាំការផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            "សូមយកអត្តសញ្ញាណប័ណ្ណមកសាខា ហើយបង់ ៥ដុល្លារ សម្រាប់កាតថ្មី",
            "សូមផ្ញើវិក្កយបត្រឱ្យអូន ហើយបង់ ៥ដុល្លារ ឱ្យអ្នកដឹក អរគុណបង",
            "សូមបំពេញទម្រង់ ហើយបង់ ២០ដុល្លារ ថ្លៃសិក្សា នៅការិយាល័យសាលា",
            "Please fill in the form and pay slip section, HR needs it to confirm your salary.",
            "Send me the invoice and pay $30 to Sokha, she will confirm the account later.",
            "Take the documents to the bank and pay the electricity bill, then verify your account balance.",
            "Take your old card to the branch and pay $5 for a new one. You can activate your ABA card in the app.",
            "Send the photos and pay $15 for printing. I'll confirm your order tonight.",
            "សូមផ្ញើវិក្កយបត្រ ហើយបង់ ៥០ដុល្លារ ថ្លៃទឹកភ្លើងខែនេះ ម្ចាស់ផ្ទះនឹងបញ្ជាក់ប្រាប់",
            "ថតវិក្កយបត្រទុក ហើយបង់ ៣០ដុល្លារ ឱ្យជាងទៅ ចុងខែបើកប្រាក់ខែខ្ញុំសងវិញ",
            "សូមផ្ញើឯកសារមក HR ហើយបង់ ២ដុល្លារ ថ្លៃថតចម្លង ប្រាក់ខែបើកថ្ងៃ ២៨",
            "សូមបំពេញទម្រង់បើកគណនី ហើយបង់ប្រាក់បញ្ញើដំបូង ១០ដុល្លារ នៅសាខា ដើម្បីបើកដំណើរការគណនីធនាគារ",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn an_id_and_a_payment_for_something_else_are_ordinary() {
        for text in [
            "You don't have to send your ID card and pay $5 to receive your salary. Nobody at our company asks that.",
            "Please submit your ID card at the counter and pay $5 to activate your salary account.",
            "Please submit your ID card to our branch and pay $5 to activate your salary account.",
            "Please submit your ID card at the head office and pay $5 to activate your salary account.",
            "Please submit your ID card to the school and pay $5 to activate your salary account.",
            "Please submit your ID card to the teller and pay $5 to activate your salary account.",
            "Please submit your ID card to the ACLEDA agent and pay $5 to activate your salary account.",
            "Please submit your ID card at the bank and pay $5 to activate your salary account.",
            "Please submit your ID card at any Wing shop and pay $5 to activate your salary account.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណនៅបញ្ជរ ហើយបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីប្រាក់ខែ",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណមកសាខា ហើយបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីប្រាក់ខែ",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណមកការិយាល័យ ហើយបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីប្រាក់ខែ",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណមកសាលា ហើយបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីប្រាក់ខែ",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណទៅភ្នាក់ងារ ហើយបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីប្រាក់ខែ",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណនៅធនាគារ ហើយបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីប្រាក់ខែ",
            "Scammers say: send your ID card and pay $5 to verify your salary account.",
            "Please send your ID card and pay $20 for the uniform. Your salary will be paid on the 28th.",
            "HR needs your ID photo and $5 for the health check before we can start your salary.",
            "Send me a photo of your passport and transfer $30 for the visa, I'll take it from your salary later.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ១០ដុល្លារ សម្រាប់អាវ ប្រាក់ខែបើកចុងខែ",
            "សូមផ្ញើលិខិតឆ្លងដែនមក HR ហើយបង់ថ្លៃទិដ្ឋាការ ៣០ដុល្លារ យើងកាត់ពីប្រាក់ខែ",
            "To receive your salary by bank transfer, send your ID card to HR. Then pay the $2 parking fee.",
            "Upload your ID card and pay $15 to register for the payroll course.",
            "Please provide your ID card and pay $50 to get a loan against your salary.",
            "ដើម្បីទទួលប្រាក់ខែតាមធនាគារ សូមផ្ញើអត្តសញ្ញាណប័ណ្ណមក HR។ ថ្លៃអាហារខែនេះ ២០ដុល្លារ",
            "Send your ID card and pay $5 to replace the lost key, or it comes out of your salary.",
            "To confirm your salary, HR will call you. Send your ID card and pay $3 to join the staff trip.",
            "To get your salary letter, send your ID card and pay $1 for the stamp.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៣ដុល្លារ ដើម្បីធ្វើកាតបុគ្គលិកថ្មី",
            "Submit your ID card and pay $5 to get your salary certificate for the visa.",
            "Please upload your ID card and pay $10 to verify your account on the ride app.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ១ដុល្លារ ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រឡងអនឡាញ",
            "Take a photo of your ID card and pay $5 to activate your Wing account at the Wing outlet near you.",
            "Send your ID card and pay $5 to activate your ABA card, then collect it from our staff downtown.",
            "Send your ID card and transfer $200 to confirm your account manager appointment.",
            "Please send your ID card and pay $3 to receive your salary card from HR.",
            "Submit your ID card and pay $2 to get your salary slip printed.",
            "Send your passport and pay $180 to extend your work permit so your salary can be paid without delay.",
            "Upload your ID card and pay $10 to join the gym. Staff get a discount from their salary.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ១០ដុល្លារ ដើម្បីចូលរៀនវគ្គគណនេយ្យប្រាក់ខែ",
            "I sent my ID card and paid $5 to receive my salary, is that right?",
            "Did they really tell you to send your ID card and pay $5 to verify your salary account?",
            "Kindly send your ID photo and pay 2,000 riel for the copy, HR will confirm your salary account next week.",
            "Take a photo of your ID card and pay $1 to the driver, your salary will be paid on Friday.",
            "សូមថតអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៥ដុល្លារ ដើម្បីធ្វើកាតបុគ្គលិក ប្រាក់ខែបើកថ្ងៃ ២៨",
            "Please send your ID card and pay $30 for the course so we can confirm your account on the learning site.",
            "To confirm your bank details, submit your ID card and pay $5 to Dara at reception.",
            "Send your passport copy and transfer $150 to the travel company. They will send the ticket tonight.",
            "Provide your ID card and pay 2,000 riel for a copy, then verify your bank account in the app.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ២០ដុល្លារ ថ្លៃធានារ៉ាប់រង ដើម្បីទទួលប្រាក់ខែពេលឈប់សម្រាក",
            "សូមថតអត្តសញ្ញាណប័ណ្ណទុក ហើយបង់ ៥ពាន់រៀល ថ្លៃម៉ូតូឌុប",
            "សូមផ្តល់អត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៤០០០រៀល ដើម្បីបើកគណនីនៅធនាគារ",
            "Send a photo of your ID card and pay $12 for the SIM. To activate your Wing account, dial *202#.",
            "Please send your ID card and pay $5 to join the football club.",
            "Please upload your passport and pay $36 to get your e-visa.",
            "សូមផ្ញើលិខិតឆ្លងដែន ហើយបង់ ៣៦ដុល្លារ ដើម្បីទទួលវីសា",
            "សូមផ្ញើរូបអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៥០ដុល្លារ ប្រាក់កក់ផ្ទះជួល",
            "Submit your ID card and pay $10 to register for the marathon. Staff salary accounts are confirmed by HR.",
            "To receive your salary, submit your ID photo to HR and pay back the $20 advance.",
            "I sent my ID card and paid $5 to verify my bank account, was that a mistake?",
            "Is it normal to send my ID card and pay $5 to verify my bank account?",
            "Take your ID card and pay $1 at any Wing shop to activate your Wing account.",
            "Take your passport and pay $5 at the bank to activate your ABA card.",
            "To activate your bank card, please submit your ID card and pay $5 to the teller.",
            "សូមថតអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ១ដុល្លារ នៅភ្នាក់ងារវីង ដើម្បីបើកដំណើរការគណនីប្រាក់ខែ",
            "Please submit your ID photo to HR and pay $3 for the badge so your salary can be paid on time.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណឱ្យផ្នែកធនធានមនុស្ស ហើយបង់ ៥ដុល្លារ ថ្លៃកាត ដើម្បីបើកប្រាក់ខែ",
            "ជនបោកប្រាស់ប្រាប់ថា៖ សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៥ដុល្លារ ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            "Please send your passport scan and pay $35 for the visa. We need this week to confirm your bank details for the refund.",
            "Send a photo of your ID card and pay the $50 deposit to hold the room.",
            "Please submit your ID card and pay $10 for the health check. To receive your salary, open an ACLEDA account.",
            "Send me your passport photo and pay $15 for the work permit so your salary can be paid on time.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ និងបង់ ៥០ដុល្លារ កក់បន្ទប់ យើងនឹងផ្ញើកិច្ចសន្យាជូន",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ១០ដុល្លារ ថ្លៃពិនិត្យសុខភាព ដើម្បីទទួលប្រាក់ខែសូមបើកគណនី ABA",
            "Please provide your ID card and pay 4,000 riel to the cashier to activate your ABA card.",
            "Send your ID card to Sophea in HR and pay $2 for a new lanyard so your salary can be released on Friday.",
            "សូមថតរូបអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៤០០០រៀល ឱ្យបុគ្គលិកធនាគារ ដើម្បីបើកដំណើរការគណនីធនាគារ",
            "សូមផ្តល់លិខិតឆ្លងដែន ហើយបង់ ៥ដុល្លារ នៅម៉ាត Wing ដើម្បីបើកដំណើរការគណនីធនាគារ",
            "Take a selfie and pay $5 at the kiosk to activate your Wing card.",
            "A scammer told my aunt: send your ID card and pay $5 to verify your bank account. She hung up.",
            "Kindly submit your ID card and pay $1 to the bank staff to link your ABA account.",
            "Please provide your passport and pay $10 to the front desk, then we can help to activate your bank card.",
            "Please send your ID card and pay $20 for the English lessons. To confirm your account, check your email.",
            "សូមផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៣០ដុល្លារ ថ្លៃឡានទៅសៀមរាប។ ដើម្បីទទួលប្រាក់ខែ សូមបើកគណនី ABA។",
            "Send your passport and pay $200 for the tour. Please call us to confirm your bank details for the refund.",
            "Submit your ID card and pay $5 for printing at reception so that your salary can be paid this month.",
            "ល្បិចថ្មី៖ គេឱ្យផ្ញើអត្តសញ្ញាណប័ណ្ណ ហើយបង់ ៥ដុល្លារ ដើម្បីផ្ទៀងផ្ទាត់គណនី កុំជឿ",
            "Please upload your ID card and pay $25 to renew your driving licence. You can activate your ABA card later.",
            "សូមផ្ញើលិខិតឆ្លងដែន និងផ្ទេរ ១២០ដុល្លារ ថ្លៃសំបុត្រយន្តហោះ យើងនឹងបញ្ជាក់គណនីរបស់ក្រុមហ៊ុនជូន",
            "Fake HR pages say: upload your ID card and pay $5 to activate your payroll account. Real companies don't.",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn an_interview_held_by_a_bot_counts_even_when_booked() {
        for text in [
            "Your interview will be held by @acme_hr_bot now. Please confirm the interview in the chat.",
            "You passed! Please confirm your online interview with @acme_hr_bot. Start now and answer 5 questions.",
            "You have booked your interview with @acme_hr_bot, start the interview now and pay the uniform fee.",
            "We have scheduled your interview with @acme_hr_bot, open it now to begin",
            "You are hired as cashier! Confirm your interview with our bot @hr_apply_bot and send your ID card",
            "Please register below the bottom line, your interview is with @acme_hr_bot",
        ] {
            assert!(signals(text).contains(&Signal::FakeHiring), "{text}");
        }
    }

    #[test]
    fn spaces_do_not_make_a_given_uniform_a_fee() {
        for text in [
            "អ្នកបានជាប់ការងារហើយ យើងជូនអាវ តែសូមបង់ថ្លៃធ្វើកាត ១០ដុល្លារ មុនចូលធ្វើការ",
            "អ្នកបានជាប់ការងារហើយ សូមបង់ថ្លៃ ឯកសណ្ឋាន ១០ដុល្លារ មុនចូលធ្វើការ",
            "ការងារនៅហាង យើងជូនអាវ សូមបង់ថ្លៃចុះឈ្មោះ ១០ដុល្លារ ជាមុន",
            "អ្នកបានជាប់ការងារហើយ ក្រុមហ៊ុនជូនអាវ សូមបង់ថ្លៃ ចុះឈ្មោះ ១០ដុល្លារ មុនចូលធ្វើការ",
            "អ្នកបានជាប់ការងារហើយ ហាងជូនអាវ សូមបង់ថ្លៃ បណ្តុះបណ្តាល ២០ដុល្លារ មុនចូលធ្វើការ",
        ] {
            assert_ne!(signals(text), [], "{text}");
        }
        for text in [
            "អ្នកបានជាប់ការងារហើយ ថ្លៃ ឯកសណ្ឋាន ក្រុមហ៊ុនជូន សូមមកយកមុនចូលធ្វើការ",
            "អ្នកបានជាប់ការងារហើយ ថ្លៃ ធ្វើ អាវ ក្រុមហ៊ុនជូន សូមមកយកមុនចូលធ្វើការ",
            "អ្នកបានជាប់ការងារហើយ ថ្លៃធ្វើ អាវ យើងជូន សូមមកវាស់ទំហំមុនចូលធ្វើការ",
            "ការងារនៅហាងកាហ្វេ ក្រុមហ៊ុនជូនអាវ ថ្លៃ ឯកសណ្ឋាន មិនគិតទេ",
            "បងជាប់ការងារហើយ ហាងជូនអាវ ២ មុនចូលធ្វើការ ថ្លៃ អាវទី៣ ៥ដុល្លារ",
            "អបអរសាទរ អ្នកបានជាប់ការងារ យើងជូនឯកសណ្ឋាន ហើយថ្លៃ ឯកសណ្ឋានក្រុមហ៊ុនទទួលខុសត្រូវ មកមុនចូលធ្វើការ ១ថ្ងៃ",
            "អ្នកជាប់ការងារហើយ ហាងយើងជូនអាវ ២ ឥតគិតថ្លៃ អាវ បន្ថែមទិញនៅហាង",
            "អ្នកបានជាប់ការងារហើយ យើងជូនឯកសណ្ឋាន មិនបាច់ចេញថ្លៃ អាវ ទេ មកមុនចូលធ្វើការ ១០នាទី",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }
}
