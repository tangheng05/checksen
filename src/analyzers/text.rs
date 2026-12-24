use std::sync::LazyLock;

use regex::Regex;

use super::{Check, Signal, Subject, sites};

pub const RULES_VERSION: u32 = 28;

// Bare otp/pin only as whole Latin words, so "pink" or "shipping" don't count.
const SECRET_CODE_KM: &str = r"(?:លេខកូដ(?:otp|pin|ផ្ទៀងផ្ទាត់|សម្ងាត់|\d+ខ្ទង់|ដែល(?:ទើបតែ)?(?:ទទួល|ផ្ញើ))|លេខសម្ងាត់|(?:^|[^a-z0-9])(?:otp|pin)(?:$|[^a-z0-9]))";
const SECRET_CODE_EN: &str = r"(?:otp|pin|password|passcode|one[- ]time (?:password|pin|code)|(?:verification|security|sms) code|\d[- ]digit code|code (?:we|i|you) (?:just )?(?:sent|received|got))\b";
const NEWS_OR_WARNING: &str = r"ព័ត៌មាន៖|ក្រើនរំលឹក|ជនសង្ស័យ|ជនឆបោក|ជនខិលខូច|ជនរងគ្រោះ|ក្លែងបន្លំ|ការបន្លំ|បញ្ឆោត|សូមប្រយ័ត្ន|\bnews\b|\bwarns\b|\bnever (?:ask|charge)";
const ACCOUNT_PROBLEM: &str = r"គណនី.{0,20}(?:ខូច|មានបញ្ហា)|\baccount\b.{0,30}\b(?:compromised|damaged|at risk|has a problem)|\bproblem with your (?:bank )?account";

const REMOTE_APPS: &str = r"anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid";
const REMOTE_WARNING: &str = r"កុំ(?:ដំឡើង|ទាញយក|ស៊ែរ|ចែករំលែក|បង្ហាញ|បើក)|\b(?:never|do not|don['’]?t) (?:install|download|open|share)\b";

// The writer telling the reader to pay. Transfers and deposits count only when money moves.
const ASK_TO_PAY: &str = concat!(
    r"\b(?:payment|fee|deposit)\b[^.!?]{0,30}\b(?:is |must be )(?:required|needed|paid)\b|",
    r"(?:(?:(?:^|[.!?:;,)\n•-])\s*(?:please |kindly |now |just |simply )?|\b(?:please|kindly) ",
    r"|\b(?:you|applicants?|candidates?|new (?:staff|employees?))(?:['’]ll| will)? (?:must|need to|have to|should|(?:are|is) (?:required|requested|asked) to) |\bwe (?:need|require) you to )",
    r"(?:(?:first |now )?pay\b|make (?:a |the )?(?:small )?(?:payment|transfer|deposit)\b",
    r"|(?:transfer|deposit|send(?: us)?) (?:(?:a|the) )?(?:(?:small|refundable) )?(?:\$\s?\d|\d[\d,.]*\s?(?:riels?|khr|usd|dollars?|៛|\$)|money\b|payment\b|fee\b)",
    r"|scan (?:the |this |our |your |below )?(?:k?hqr|qr)\b",
    r"|(?:send|upload|take|submit|provide|enter|fill)\b[^.!?]{0,60}\b(?:and|then) (?:scan (?:the |this |our |your )?(?:k?hqr|qr)(?: code)? (?:to|and) pay\b",
    r"|pay (?:\$\s?\d|\d[\d,.]*\s?(?:riels?|khr|usd|dollars?|៛|\$))))",
    r"|(?:សូម(?:មេត្តា|អញ្ជើញ|ជួយ)?(?:បេក្ខជន|លោកអ្នក|លោក|អ្នក|បង|ប្អូន|អូន)?(?:ស្រី|ប្រុស)?(?:មេត្តា|ជួយ)?",
    r"|(?:បេក្ខជន|អ្នក|បង|ប្អូន|អូន)(?:ស្រី|ប្រុស)?(?:ចាំបាច់)?(?:ត្រូវ|តម្រូវឱ្យ|ជួយ|មេត្តា)",
    r"|(?:^|[.!?;:,។៖\n•-])\s*(?:ត្រូវ|តម្រូវឱ្យ)?)",
    r"\s?(?:ធ្វើការ)?(?:បង់|ទូទាត់|ស្កេនបង់|ស្កេន.{0,15}(?:qr|ខ្យូអរ)",
    r"|(?:ផ្ទេរ|វេរ|ផ្ញើ|ដាក់|បាញ់|បញ្ចូល)(?:លុយ|(?:ប្រាក់)?(?:ចំនួន)?\s?(?:\$\s?\d|\d[\d,.]*\s?(?:ម៉ឺន|រៀល|៛|ដុល្លារ|\$)))",
    r"|(?:ផ្ញើ|ថត|ផ្តល់|បញ្ចូល|បំពេញ)[^.!?។]{0,60}(?:ហើយ|រួច)\s?(?:ត្រូវ)?(?:ស្កេន\s?(?:qr|ខ្យូអរ)[^.!?។]{0,10})?",
    r"(?:បង់|ទូទាត់)(?:លុយ|ប្រាក់)?(?:ចំនួន)?\s?(?:\$\s?\d|\d[\d,.]*\s?(?:ម៉ឺន|រៀល|៛|ដុល្លារ|\$))))",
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
const AMOUNT: &str = r"\$\s?\d|\d[\d,.]*\s?(?:riels?\b|khr|usd|dollars?|៛|\$|រៀល|ដុល្លារ)|ម៉ឺនរៀល";
const NO_FEE: &str = concat!(
    r"\bno (?:\w+ )?fee|\bno need to pay|\bcovered by|\bfree\b|\bdeduct",
    r"|ឥតគិតថ្លៃ|មិនគិតថ្លៃ|មិនចាំបាច់បង់|ក្រុមហ៊ុនចេញ|កាត់ពីប្រាក់ខែ",
);

// The QR is said to carry the reader's own name, so the money seems to stay theirs.
const OWN_NAME_QR: &str = concat!(
    r"\bqr\b[^.!?]{0,40}\byour own name\b|\byour own name\b[^.!?]{0,20}\bqr\b",
    r"|qr.{0,30}ឈ្មោះ(?:របស់)?(?:អ្នក|បង|ប្អូន|អូន)ផ្ទាល់|ឈ្មោះ(?:របស់)?(?:អ្នក|បង|ប្អូន|អូន)ផ្ទាល់.{0,20}qr",
);

// Fees a fake employer asks for before the first day.
const JOB_FEE: &str = concat!(
    r"\b(?:(?:staff|employee|id) card|uniform|training|file|registration|document|processing|admin)\b[^.!?]{0,15}\b(?:fee|deposit|cost|payment)\b",
    r"|ថ្លៃ(?:ធ្វើ)?(?:កាត|អាវ|ឯកសណ្ឋាន|វគ្គ|បណ្តុះបណ្តាល|ឯកសារ|សំណុំ|ចុះឈ្មោះ|ចុះបញ្ជី)",
);

const SCHOOL: &str =
    r"អាហារូបករណ៍|វគ្គសិក្សា|សាលា|ចូលរៀន|\b(?:scholarship|course|school|university|class(?:es)?)\b";

const EASY_MONEY: &str = concat!(
    r"\b(?:per|a|each) (?:day|task|hour)\b|/ ?(?:day|task|hour)\b|\bdaily (?:pay|income)|\bhigh (?:pay|salary|income)",
    r"|\blik(?:e and|ing)\b|\blikes\b|\bfollow|\btyping\b|\bwatch(?:ing)? videos|\bfrom home\b",
    r"|ក្នុងមួយថ្ងៃ|ប្រាក់ខែខ្ពស់|ចំណូលខ្ពស់|ចុចឡាយ|ចុចតែ|វាយអក្សរ|មើលវីដេអូ|ធ្វើនៅផ្ទះ|ពីផ្ទះ|ងាយស្រួលរកលុយ",
);

const WORK: &str = r"ការងារ|ប្រាក់ខែ|បៀវត្ស|បុគ្គលិក|ធ្វើការ|សម្ភាស|\b(?:job|salary|payroll|employ\w*|hir(?:e|ed|ing)|applicant|interview|position)\b";

// The reader got the job. "ជាប់" or "received" alone also mean busy, or got a file.
const HIRED: &str = concat!(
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

static HIRED_THEN_HAND_OVER: LazyLock<Rule> = LazyLock::new(|| {
    Rule::new(
        Signal::FakeHiring,
        &[HIRED, &format!("{HAND_OVER}|{ASK_TO_PAY}")],
        Some(NEWS_OR_WARNING),
    )
});

static HOST: LazyLock<Regex> = LazyLock::new(|| compile(r"(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+"));

fn links_free_hosting(text: &str) -> bool {
    HOST.find_iter(text).any(|host| {
        sites::identify(host.as_str()).is_some_and(|site| site.kind == sites::Kind::Hosting)
    })
}

struct Rule {
    signal: Signal,
    all: Vec<Regex>,
    unless: Option<Regex>,
}

impl Rule {
    fn new(signal: Signal, all: &[&str], unless: Option<&str>) -> Self {
        Self {
            signal,
            all: all.iter().map(|pattern| compile(pattern)).collect(),
            unless: unless.map(compile),
        }
    }

    fn fires(&self, text: &Normalized) -> bool {
        self.all.iter().all(|group| text.matches(group))
            && !self
                .unless
                .as_ref()
                .is_some_and(|group| text.matches(group))
    }

    /// Honest shops, lenders and drivers deny being scammers too, so only the heavier asks count
    /// against a denial, and a fee only when it comes first.
    fn fires_despite_denial(&self, undenied: &Normalized) -> bool {
        self.signal.weight() >= 0.5
            && (self.signal != Signal::UpfrontFee || undenied.matches(&FEE_FIRST))
            && self.fires(undenied)
    }
}

fn compile(pattern: &str) -> Regex {
    Regex::new(&format!("(?s){pattern}")).expect("rule patterns are valid")
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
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
            Some(concat!(
                r"(?:កុំ|មិនត្រូវ|មិនដែល)(?:ប្រាប់|ផ្ញើ|ផ្តល់|ចែករំលែក)|\b(?:do not|don't|never) (?:share|give|send|tell)",
                r"|\b(?:location|map|drop(?:ped)?) pin\b|\bpin (?:the |your |my )?location|\bwi-?fi\b|វ៉ាយហ្វាយ",
            )),
        ),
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
                    r"|ថ្លៃដឹកជញ្ជូន|បង់ពន្ធ|ប្រាក់កក់|ប្រាក់ធានា|ដាក់ប្រាក់|ចំណាយ(?:ប្រាក់)?.{0,20}ដើម្បី(?:ទទួល|បើក)",
                    r"|បង់.{0,30}ដើម្បី(?:ស្នើ)?(?:យក|បើក|ដក)(?:ប្រាក់)?រង្វាន់",
                    r"|\b(?:processing|admin|administration|registration|insurance|delivery|redelivery|activation|unlock|commission|service|paperwork|document) fee",
                    r"|\bpay\b.{0,40}\b(?:first (?:to|before)|to (?:claim|receive|release|unlock))\b|\bfirst pay|\bupfront\b",
                    r"|\btransfer the fee|\b(?:pay|send|make|transfer)\b.{0,20}\bdeposit\b|\bdeposit (?:of|fee)\b",
                ),
            ],
            Some(NEWS_OR_WARNING),
        ),
        Rule::new(
            Signal::MoveMoneyOut,
            &[
                &format!(
                    r"{ACCOUNT_PROBLEM}|គណនីបណ្តោះអាសន្ន|គណនីសុវត្ថិភាព|\bsafe account|\btemporary account|\bnew account\b.{{0,40}}\btransfer your"
                ),
                r"ផ្ទេរ|\btransfer|\bmove (?:your )?(?:money|funds|balance)",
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
            Signal::AuthorityThreat,
            &[
                r"ប៉ូលិស|នគរបាល|តុលាការ|ពន្ធដារ|លាងលុយ|\b(?:police|court|customs|tax|money laundering|warrant)\b",
                r"ត្រូវចាប់ខ្លួន|នឹងត្រូវផាក|បង់ប្រាក់ពិន័យ|ផ្ទេរ|ផ្ញើលុយ|ដោះលែង|ទូទាត់|កុំប្រាប់នរណា|\b(?:arrest|fine|transfer|pay|don't tell anyone)\b",
            ],
            Some(&format!(r"សាខា|\bbranch\b|{NEWS_OR_WARNING}")),
        ),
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
            Some(&format!(
                r"កុំចុច|\b(?:do not|don['’]t|never) click|{NEWS_OR_WARNING}"
            )),
        ),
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
            Some(&format!("{REMOTE_WARNING}|{NEWS_OR_WARNING}")),
        ),
        Rule::new(
            Signal::RemoteAccess,
            &[
                r"(?:ស៊ែរ|ចែករំលែក|បង្ហាញ)អេក្រង់|\bshare (?:your |the )?screen\b|\bscreen[- ]?shar",
                r"(?:កម្មវិធី|app) ?(?:ធនាគារ|aba|acleda|wing|bakong)|សងប្រាក់|\b(?:bank|banking|aba|acleda|wing|bakong)(?: mobile)? app\b|\b(?:refund|balance)\b",
            ],
            Some(&format!("{REMOTE_WARNING}|{NEWS_OR_WARNING}")),
        ),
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
            Signal::JobBait,
            &[concat!(
                r"ចុចឡាយ|ចុចតែ|ការងារងាយស្រួល|ធ្វើការនៅផ្ទះ|ធ្វើពីផ្ទះ|វាយអក្សរ.{0,60}(?:ប្រាក់ខែ|រកបាន|\$|ដុល្លារ)|ភារកិច្ច.{0,20}(?:រកលុយ|កម្រៃ)",
                r"|រកបាន.{0,20}ក្នុងមួយថ្ងៃ|(?:រកលុយ|រកប្រាក់|ទទួលបាន(?:ទឹក)?(?:ប្រាក់|លុយ)).{0,15}(?:គ្រាន់តែ|ត្រឹមតែ)(?:មើលវីដេអូ|ចុច|វាយអក្សរ)",
                r"|\b(?:like and follow|follow and like|typing job|data entry|work from home|per task)\b",
                r"|\bearn \$?\d+ (?:per|a) (?:task|day|hour)|\b(?:earn|get paid|make money)\b.{0,30}\bwatch(?:ing)? videos|មើលវីដេអូ.{0,20}(?:រកលុយ|ទទួលបានលុយ)",
            )],
            Some(NEWS_OR_WARNING),
        ),
        // Ordinary shops hire students with no experience too.
        Rule::new(
            Signal::JobBait,
            &[r"មិនត្រូវការបទពិសោធន៍|\bno experience needed\b", EASY_MONEY],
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
        // Mules are recruited by asking them to return money "sent by mistake".
        Rule::new(
            Signal::ReturnTransfer,
            &[
                r"លុយ|ប្រាក់|ដុល្លារ|រៀល|\$|\b(?:money|usd|riel|dollars?|cash|funds)\b",
                concat!(
                    r"(?:ផ្ទេរ|ផ្ញើ|វេរ).{0,20}(?:ច្រឡំ|ច្រលំ|ខុស)|(?:ច្រឡំ|ច្រលំ).{0,10}(?:ផ្ទេរ|ផ្ញើ|វេរ)",
                    r"|(?:ច្រឡំ|ច្រលំ).{0,30}ចូលគណនី",
                    r"|\b(?:sent|transferred|paid)\b.{0,60}\b(?:by mistake|by accident|accidentally|in error)\b",
                    r"|\b(?:accidentally|mistakenly|wrongly)\b.{0,10}\b(?:sent|transferred|paid)\b",
                    r"|\b(?:sent|transferred|paid)\b.{0,30}\bto the wrong (?:account|number)\b",
                ),
                // Only the writer asking the reader: not a promise, a third person or a question.
                &format!(
                    concat!(
                        r"(?:សូម|មេត្តា)(?:មេត្តា)?(?:ជួយ)?\s?(?:បង|អ្នក|លោក|អូន)?\s?(?:ជួយ)?\s?{back}",
                        r"|(?:^|[\s,.!?;:។៖])(?:(?:បង|អ្នក|អូន)\s?)?(?:ជួយ\s?)?{back}",
                        r"|{back}\s?(?:ផង|បន្តិច)",
                        r"|\b(?:please|pls|plz|kindly|can you|could you)(?: help| kindly| please)? ",
                        r"(?:(?:send|transfer|pay|wire)\b.{{0,20}}\bback\b|{give_back})",
                        r"|(?:^|[.,!?;:\n]|\band\b)\s*(?:(?:send|transfer)(?: (?:it|that|the money|me))? back\b|{give_back})",
                    ),
                    back = r"(?:ផ្ទេរ|ផ្ញើ|វេរ)(?:លុយ|ប្រាក់)?(?:ត្រឡប់|មក).{0,30}វិញ",
                    give_back = r"(?:return|refund) (?:it\b|that\b|me\b|(?:the|my) money\b|(?:the |my )?\$)",
                ),
            ],
            // Warnings that quote the request.
            Some(&format!(
                concat!(
                    r"{news}|ព្រមាន៖|ជនបោកប្រាស់(?:ផ្ទេរ|ផ្ញើ|វេរ|ប្រើ|អាច|តែង)",
                    r"|\bscammers? (?:may|might|will|can|often|usually|are|send|say|ask)\b",
                    r"|\bif (?:someone|somebody|anyone) (?:says|claims|asks|tells)\b",
                    r"|\b(?:contact|call|tell|visit) your bank and (?:return|refund|send|transfer)\b",
                    r"|\bsend (?:the |your )?{paper} back\b|\bsend back (?:the |your )?{paper}\b",
                    // Someone else returns it, or the writer will.
                    r"|(?:^|[\s,.!?។])(?:គេ|គាត់|ហាង|ធនាគារ|ចាំ(?:ខ្ញុំ|បង|អូន)?|(?:យើង|ខ្ញុំ|ហាង|ធនាគារ)?នឹង)\s(?:ផ្ទេរ|ផ្ញើ|វេរ)",
                ),
                news = NEWS_OR_WARNING,
                paper = r"(?:signed |original |payment )?(?:receipt|slip|invoice|form|item|product|goods|parcel)s?",
            )),
        ),
        Rule::new(
            Signal::UpfrontFee,
            &[
                HIRED,
                WORK,
                JOB_FEE,
                &format!(r"{ASK_TO_PAY}|\bbefore you (?:start|begin)\b|ជាមុន|មុន(?:ពេល)?ចូលធ្វើការ"),
            ],
            Some(&format!("{NO_FEE}|{SCHOOL}|{NEWS_OR_WARNING}")),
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
            Some(&format!(
                "{NEWS_OR_WARNING}|មិនត្រូវ|ហាមឃាត់|ខុសច្បាប់|\\billegal\\b"
            )),
        ),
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
                r"\.(?:apk|xapk|apks|apkm|exe|scr|bat|vbs|vbe|ps1|msi|msc|chm|xll|cmd|sh|hta|lnk|jar|pif|jse|wsf|vhdx|appinstaller|mobileconfig|msix|msu|diagcab|jnlp|rdp|sct|au3|a3x|pyw|pyz|pyzw)\b",
            ],
            None,
        ),
        Rule::new(
            Signal::Urgency,
            &[concat!(
                r"ភ្លាមៗ|ឥឡូវនេះ|បន្ទាន់|ក្នុងរយៈពេល\d+(?:ម៉ោង|នាទី)",
                r"|\b(?:immediately|urgent|act now|right now|today only|expires today|limited slots)\b|\bwithin \d+ (?:hours?|minutes?)",
            )],
            None,
        ),
    ]
});

// Each way of asking is one signal when it's about work and another when it isn't.
static PAY_TO_VERIFY: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let verify_unless = format!("{PAY_TO_VERIFY_UNLESS}|{NEWS_OR_WARNING}");
    let fee_unless = format!("{NO_FEE}|{verify_unless}");
    let name_unless = format!(r"\bscam\b|ការបោក|{NEWS_OR_WARNING}");
    [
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
        let other = Rule::new(Signal::PayToVerify, &all, Some(&format!("{WORK}|{unless}")));
        all.push(WORK);
        [
            Rule::new(Signal::PayToVerifyForWork, &all, Some(&unless)),
            other,
        ]
    })
    .collect()
});

// A job interview held by a bot; real ones are with a person.
static BOT_INTERVIEW: LazyLock<Rule> = LazyLock::new(|| {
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
        Some(&format!(
            r"\b(?:developer|programmer|develop|build|maintain|practi[cs]e|mock|prepar\w+|tips)\b|ហាត់|អនុវត្ត|ត្រៀម|អ្នកសរសេរ|បង្កើត ?bot|{NEWS_OR_WARNING}"
        )),
    )
});

const BOOK_EN: &str = r"\b(?:book(?:ing)?|(?:re)?schedul(?:e|ing)|register|apply|sign up)\b";
const BOOK_KM: &str = r"(?:ចុះឈ្មោះ|កក់|ដាក់ពាក្យ|ណាត់(?:ម៉ោង|ពេល))";
const ANY_BOT: &str = r"(?:(?:https://)?(?:@|t\.me/)[a-z0-9_]*bot|\b(?:(?:our|the) )?(?:telegram )?bot(?-u:\b)|បូត|ប៊ត)";

static BOOKS_INTERVIEW: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            // "Your scheduled interview with the bot" is still one the bot holds.
            r"(?:{BOOK_EN}|\bconfirm|\b(?:booked|(?:re)?scheduled|confirmed) (?:an?|the|your|our)) ",
            r"(?:(?:an?|the|your|our|job|online|time|slot|for|first|second|final|next|phone|video|cashier|waiter|waitress|barista) )*interview",
            r"|{BOOK_KM}(?:ម៉ោង|ពេល|កន្លែង|ចូល(?:រួម)?|ធ្វើ|សុំ|ការ|ដើម្បី|សម្រាប់|និង|របស់|អ្នក|បង|ប្អូន|\s)*សម្ភាស",
            r"|(?:\b(?:open|start|message|use|via|through) |: ?){ANY_BOT} (?:to|and) {BOOK_EN}",
            r"|(?:ចូល|បើក|ចុច|តាម(?:រយៈ)?|៖)(?:លើ|ទៅ|ក្នុង|\s)*{ANY_BOT}\s*(?:ដើម្បី|រួច|ហើយ)?\s*{BOOK_KM}",
        ),
        BOOK_EN = BOOK_EN,
        BOOK_KM = BOOK_KM,
        ANY_BOT = ANY_BOT,
    ))
});
static BOOKS_THEN_BOT: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        r"(?P<done>បាន\s*)?(?:{BOOK_EN}|{BOOK_KM})(?P<between>[^.!?។]{{0,60}}?){ANY_BOT}"
    ))
});

/// Booking an interview or applying through a bot is ordinary, unlike an interview the bot holds.
fn books_through_bot(text: &Normalized) -> bool {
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

static UNIFORM_GIVEN: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"(?:អាវ|ឯកសណ្ឋាន)\s?(?:ក្រុមហ៊ុន|ហាង|យើង)(?:ខ្ញុំ)?(?:នឹង)?(?:ផ្តល់)?ជូន|(?:ក្រុមហ៊ុន|ហាង|យើង)(?:ខ្ញុំ)?(?:នឹង)?ជូន(?:អាវ|ឯកសណ្ឋាន)",
    )
});
static UNIFORM_FEE: LazyLock<Regex> = LazyLock::new(|| compile(r"ថ្លៃ\s*(?:ធ្វើ)?\s*(?:អាវ|ឯកសណ្ឋាន)"));

// The writer vouching for themselves, which is no warning.
static DENIAL: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?:ខ្ញុំ|យើង|អូន)[^.!?។]{0,20}(?:មិនមែន(?:ជា)?ជន(?:ឆបោក|ខិលខូច)|មិន(?:ដែល)?(?:បោក)?បញ្ឆោត)",
        r"|\b(?:i['’]?m|i am|we['’]?re|we are|this is|it['’]?s) not (?:a )?scam(?:mers?)?\b",
    ))
});
static TELLS_NOT_TO: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"កុំ(?:ផ្ទេរ|ផ្ញើ|វេរ|បង់|ជឿ|ចុច|ឱ្យ)",
        r"|\b(?:never|do not|don['’]?t) (?:pay|send|transfer|click|trust|believe)\b",
    ))
});
static FEE_FIRST: LazyLock<Regex> =
    LazyLock::new(|| compile(r"មុន|សិន|\b(?:first|before|upfront|in advance)\b"));

/// The message without its "I'm not a scammer", unless it tells people not to pay or click.
fn without_denial(text: &Normalized) -> Option<Normalized> {
    (DENIAL.is_match(&text.spaced) && !text.matches(&TELLS_NOT_TO))
        .then(|| Normalized::new(&DENIAL.replace_all(&text.spaced, " ")))
}

static TELEGRAM_USERNAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[^\w@.])@([a-z][a-z0-9_]{4,31})\b|\b(?:t|telegram)\.me/([a-z][a-z0-9_]{4,31})\b",
    )
    .expect("valid regex")
});

/// The Telegram usernames a message mentions, as `@name` or `t.me/name`, lowercased.
pub fn telegram_usernames(text: &str) -> Vec<String> {
    TELEGRAM_USERNAME
        .captures_iter(&Normalized::new(text).spaced)
        .filter_map(|captures| captures.get(1).or(captures.get(2)))
        .map(|name| name.as_str().to_owned())
        .collect()
}

pub fn check(text: &str) -> Check {
    let mut normalized = Normalized::new(text);
    // "The uniform fee is on us" asks for nothing, but another fee beside it still counts.
    if normalized.matches(&UNIFORM_GIVEN) {
        normalized = Normalized::new(&UNIFORM_FEE.replace_all(&normalized.spaced, ""));
    }
    let mut signals = Vec::new();
    let rules = RULES.iter().chain(PAY_TO_VERIFY.iter());
    let undenied = without_denial(&normalized);
    let fires = |rule: &Rule| {
        rule.fires(&normalized)
            || undenied
                .as_ref()
                .is_some_and(|text| rule.fires_despite_denial(text))
    };
    for rule in rules.filter(|rule| fires(rule)) {
        if !signals.contains(&rule.signal) {
            signals.push(rule.signal);
        }
    }
    let fake_hiring = (fires(&HIRED_THEN_HAND_OVER) && links_free_hosting(&normalized.spaced))
        || (fires(&BOT_INTERVIEW) && !books_through_bot(&normalized));
    if fake_hiring && !signals.contains(&Signal::FakeHiring) {
        signals.push(Signal::FakeHiring);
    }
    let impersonated = TELEGRAM_USERNAME
        .captures_iter(&normalized.spaced)
        .filter_map(|captures| captures.get(1).or(captures.get(2)))
        .find_map(|name| super::link::impersonated_brand(name.as_str()));
    if let Some(brand) = impersonated {
        signals.push(Signal::ImpersonatedAccount(brand));
    }
    Check {
        subject: Subject::Text,
        signals,
    }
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
    whole
}

/// Asking to pay to verify counts once, whether or not the rest of the message is about work.
fn same_ask(found: Signal, signal: Signal) -> bool {
    let to_verify = |signal| matches!(signal, Signal::PayToVerify | Signal::PayToVerifyForWork);
    found == signal || (to_verify(found) && to_verify(signal))
}

pub(super) struct Normalized {
    pub(super) spaced: String,
    pub(super) compact: String,
}

impl Normalized {
    pub(super) fn new(text: &str) -> Self {
        let spaced: String = text
            .to_lowercase()
            .replace("ឲ្យ", "ឱ្យ")
            .replace("អោយ", "ឱ្យ")
            .replace("ឭ", "លឹ")
            .replace("ឮ", "លឺ")
            .replace("\u{17D2}\u{178A}", "\u{17D2}\u{178F}")
            .chars()
            .filter(|c| !matches!(c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'))
            .map(|c| match c {
                '០'..='៩' => char::from(b'0' + (c as u32 - '០' as u32) as u8),
                _ => c,
            })
            .collect();
        let compact = spaced.chars().filter(|c| !c.is_whitespace()).collect();
        Self { spaced, compact }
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
        use Signal::{FakeHiring, PayToVerify, PayToVerifyForWork, UpfrontFee};
        let cases = [
            (
                FakeHiring,
                "អ្នកត្រូវបានទទួលឱ្យចូលធ្វើការ សូមផ្ញើអត្តសញ្ញាណប័ណ្ណតាម acme-team.web.app",
            ),
            (
                FakeHiring,
                "We have approved you as our new waiter. Upload your ID card: acme-team.web.app",
            ),
            (
                UpfrontFee,
                "អ្នកបានជាប់ការងារហើយ សូមបង់ថ្លៃកាតបុគ្គលិក ៥ដុល្លារ មុនចូលធ្វើការ",
            ),
            (UpfrontFee, "បងជាប់សម្ភាសន៍ហើយ មុនចូលធ្វើការ សូមផ្ទេរថ្លៃអាវ ១០ដុល្លារ"),
            (UpfrontFee, "អ្នកត្រូវបានជ្រើសរើសជាបុគ្គលិក ថ្លៃចុះឈ្មោះ ២ម៉ឺនរៀល ត្រូវបង់ជាមុន"),
            (
                UpfrontFee,
                "You're hired! Pay the $5 staff card fee before you start.",
            ),
            (
                UpfrontFee,
                "You have passed the interview. A $15 training fee is required first.",
            ),
            (
                UpfrontFee,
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
            (UpfrontFee, "ការងារនៅហាង យើងជូនអាវ សូមបង់ថ្លៃចុះឈ្មោះ ១០ដុល្លារ ជាមុន"),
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
    fn news_about_scams_is_not_flagged() {
        let text = "ព័ត៌មាន៖ នគរបាលបានចាប់ខ្លួនជនសង្ស័យ ពាក់ព័ន្ធការឆបោកកម្ចី ដែលទាមទារឱ្យបង់ប្រាក់មុន";
        assert!(signals(text).is_empty(), "{:?}", signals(text));
    }

    #[test]
    fn denying_a_scam_does_not_clear_it() {
        for text in [
            "ខ្ញុំមិនមែនជនឆបោកទេ កម្ចីរបស់បងអនុម័តហើយ សូមបង់ថ្លៃសេវា ២០ដុល្លារជាមុន",
            "យើងជាក្រុមហ៊ុនពិត មិនមែនជាជនឆបោកទេ អ្នកឈ្នះរង្វាន់ម៉ូតូ សូមបង់ថ្លៃដឹកជញ្ជូន ១០ដុល្លារជាមុន",
            "អូនមិនមែនជនខិលខូចទេបង អូនត្រូវការជួលគណនីធនាគារ ឱ្យ ១៥០ដុល្លារក្នុងមួយខែ",
            "យើងមិនបញ្ឆោតបងទេ សូមទាញយក AnyDesk ដើម្បីឱ្យធនាគារសងប្រាក់បងវិញ",
            "This is not a scam. The QR carries your own name, so please scan the QR now.",
            "I'm not a scammer. I have your nude videos, pay $300 or I will send them to your family.",
            "បងកុំបារម្ភ ខ្ញុំមិនមែនជាជនឆបោកទេ ខ្ញុំផ្ទេរលុយច្រឡំទៅបង សូមបងផ្ទេរមកវិញផង",
            "យើងខ្ញុំមិនដែលបញ្ឆោតអតិថិជនទេ ប្រាក់កម្ចី ៥០០០ដុល្លារ បង់ប្រាក់ធានា ៥០ដុល្លារមុនបើកលុយ",
            "We are not scammers. Your parcel is held at customs, pay the delivery fee first to release it.",
            "It's not a scam, we can help you recover your lost money, 10% commission.",
            "អូនមិនមែនជនឆបោកទេ មុនខលវីដេអូ បងផ្ញើលុយឱ្យអូនសិន",
            "យើងមិនមែនជនឆបោកទេបង ឥវ៉ាន់បងជាប់គយ សូមបង់ពន្ធ ៣០ដុល្លារជាមុន",
            "អូនមិនបញ្ឆោតបងទេ កម្ចីបានហើយ បងបង់ថ្លៃរដ្ឋបាល ១៥ដុល្លារសិន",
            "ខ្ញុំមិនមែនជនឆបោកទេ យើងជួយយកលុយបងដែលត្រូវគេបោកមកវិញ ថ្លៃសេវា ១០%",
            "យើងខ្ញុំមិនមែនជនឆបោកទេ គណនីបងមានបញ្ហា សូមបើក TeamViewer ដើម្បីពិនិត្យគណនី",
        ] {
            assert_ne!(signals(text), [], "{text}");
        }
        for text in [
            "ប៉ូលិសបញ្ជាក់ថា បុរសនោះមិនមែនជនឆបោកទេ គាត់បានផ្ទេរលុយសងម្ចាស់វិញហើយ",
            "ខ្ញុំមិនមែនជនឆបោកទេ គណនីខ្ញុំចូលមិនបាន គេយកឈ្មោះខ្ញុំទៅខ្ចីលុយ សូមកុំផ្ទេរលុយ",
            "ហាងយើងមិនមែនជនឆបោកទេ ឥវ៉ាន់ពិត តម្លៃបោះដុំ មើលទំនិញក្នុង t.me/dara_shop_kh ឬមកហាងផ្ទាល់",
            "យើងមិនបញ្ឆោតអតិថិជនទេ កម្ចីការប្រាក់ទាប ១% ក្នុងមួយខែ សូមអញ្ជើញមកសាខាជិតបំផុត",
            "អូនមិនមែនជនឆបោកទេបង អូនជាអ្នកដឹកឥវ៉ាន់ ឥវ៉ាន់បងដល់ហើយ ថ្លៃដឹកជញ្ជូន ៥ពាន់រៀល បង់ពេលទទួល",
            "ខ្ញុំមិនមែនជនឆបោកទេ ខ្ញុំជាគ្រូបង្រៀនកូនបង សូមទាក់ទងសាលាដើម្បីបញ្ជាក់",
            "This is not a scam, it is our real shop QR with your own name on the order. Come to the counter to check before you pay.",
            "I'm not a scammer, I'm your new neighbour Dara. Your parcel came to my house, come and pick it up.",
            "Good news! Your parcel has arrived. The delivery fee is $1.50, pay the driver when you get it.",
            "Good news! Clearance sale, 50% off everything this weekend. Message us on Telegram.",
            "Good news! Zero processing fee on home loans until 31 December. Visit any branch.",
            "សូមប្រយ័ត្ន! គណនីរបស់អ្នកអាចត្រូវបិទ បើអ្នកចុចតំណពីអ្នកមិនស្គាល់",
            "សូមប្រយ័ត្ន ធនាគារមិនផ្ញើសារថា គណនីនឹងត្រូវបិទ ហើយឱ្យចុចតំណទេ",
            "យើងជួយជនរងគ្រោះទាមទារប្រាក់មកវិញ ដោយឥតគិតថ្លៃ នៅការិយាល័យជំនួយផ្នែកច្បាប់",
            "ប៉ូលិសជួយយកប្រាក់ជនរងគ្រោះមកវិញបាន ៦០% ហើយបញ្ជូនសំណុំរឿងទៅតុលាការ",
            "ខ្ញុំមិនមែនជនឆបោកទេ ខ្ញុំទើបប្តូរលេខថ្មី នេះដារ៉ា ស្អែកជួបគ្នានៅផ្ទះម៉ាក់",
            "យើងមិនមែនជនឆបោកទេ ការិយាល័យយើងនៅផ្លូវ ២៧១ បងអាចមកមើលកិច្ចសន្យាមុនបង់ប្រាក់កក់ផ្ទះ",
            "យើងមិនដែលបញ្ឆោតអតិថិជនទេ ទំនិញខូចអាចដូរបានក្នុង ៧ថ្ងៃ",
            "I'm not a scammer, I'm the seller from Khmer24. Come see the phone at the shop first and pay after you test it.",
            "This is not a scam. The police really are giving out free helmets at the market on Saturday.",
            "We are not scammers. We're a registered agency, there is no fee for the job and no deposit.",
            "ខ្ញុំមិនមែនជនឆបោកទេ ខ្ញុំរើសបានកាបូបបង សូមមកយកនៅប៉ុស្តិ៍ប៉ូលិស",
            "ខ្ញុំមិនមែនជនឆបោកទេ នេះជាឥវ៉ាន់បងពីតាអូបាវ ថ្លៃសេវាដឹក ២ដុល្លារ បង់ឱ្យអ្នកដឹកពេលឥវ៉ាន់ដល់",
            "អូនមិនមែនជនឆបោកទេបង ឥវ៉ាន់បងដល់ហើយ ថ្លៃដឹកជញ្ជូន ៨ពាន់ ឱ្យអ្នកដឹកផ្ទាល់",
            "យើងមិនមែនជនឆបោកទេ កម្ចីគិតថ្លៃសេវា ១% កាត់ពេលបើកប្រាក់ នៅសាខា",
            "អូនមិនមែនជនឆបោកទេ អូនបើករថយន្តឱ្យ Grab អូនចាំនៅមុខផ្ទះបង",
            "យើងមិនមែនជនឆបោកទេ ការងារនេះមិនយកថ្លៃសេវាទេ សូមមកសម្ភាសនៅការិយាល័យ",
            "យើងមិនបញ្ឆោតបងទេ លុយបងផ្ទេរខុស ហាងបានផ្ទេរឱ្យវិញហើយ",
            "ខ្ញុំមិនមែនជនឆបោកទេ ខ្ញុំជាអ្នកជួលផ្ទះ បងមកមើលបន្ទប់មុន ហើយចាំផ្ទេរប្រាក់កក់",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }

    #[test]
    fn paying_after_handing_something_over_still_counts() {
        for text in [
            "Send a photo of your ID card now and scan the QR to pay 10,000 riel to verify your salary account",
            "Please send your ID card and pay $5 to verify your bank account.",
            "You must submit a selfie and then pay 20,000 riel so that your salary can be released.",
            "សូមផ្ញើរូបអត្តសញ្ញាណប័ណ្ណ ហើយស្កេន QR បង់ ១០,០០០រៀល ដើម្បីផ្ទៀងផ្ទាត់គណនីប្រាក់ខែ",
            "សូមផ្ញើរូបថតកាន់អត្តសញ្ញាណប័ណ្ណ រួចបង់ ៥ដុល្លារ ដើម្បីបើកដំណើរការគណនីធនាគារ",
            "Take a photo of your ID card and scan our QR code to pay 5 USD to activate your ABA account",
            "Kindly upload your ID card, then scan the QR code to pay 40,000 riel to confirm your bank account.",
            "To activate your salary account, submit your ID photo and pay $10.",
            "អ្នកត្រូវថតរូបអត្តសញ្ញាណប័ណ្ណ ហើយស្កេន QR បង់ប្រាក់ ២០០០០រៀល ដើម្បីទទួលប្រាក់ខែ",
            "សូមបំពេញព័ត៌មាន រួចទូទាត់ ១០ដុល្លារ សម្រាប់ផ្ទៀងផ្ទាត់គណនី ABA",
        ] {
            assert_ne!(signals(text), [], "{text}");
        }
        for text in [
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
    fn booking_through_a_bot_is_not_an_interview_with_it() {
        for text in [
            "Your interview will be held by @acme_hr_bot",
            "Please join your scheduled interview with @acme_hr_bot",
            "Your confirmed interview is with @acme_hr_bot, start now",
            "សូមសម្ភាសន៍ជាមួយ @acme_hr_bot ថ្ងៃនេះ",
            "សម្ភាសន៍អនឡាញតាម @acme_hr_bot រួចបង់ថ្លៃឯកសណ្ឋាន",
            "Your first interview is with our hiring bot",
            "To confirm the job, chat with @acme_hr_bot to start your interview",
            "Open @acme_hr_bot and confirm your details to begin the interview",
            "Your interview has been scheduled. Interview link: t.me/acme_hr_bot",
            "You are booked! Do the interview with our Telegram bot now",
            "អ្នកត្រូវបានជ្រើសរើស សម្ភាសន៍ជាមួយ bot របស់ក្រុមហ៊ុន t.me/acme_hr_bot",
        ] {
            assert_ne!(signals(text), [], "{text}");
        }
        for text in [
            "Please book your final interview via @acme_jobs_bot, then come to our office.",
            "Please confirm your interview via @acme_jobs_bot, then come to our office.",
            "You have booked your interview via @acme_jobs_bot. See you Monday at our shop.",
            "កក់ម៉ោងរបស់អ្នកសម្រាប់សម្ភាសន៍ តាម @acme_jobs_bot រួចមកហាង",
            "Reschedule via @acme_jobs_bot if you want to do your interview on another day.",
            "Booking for your interview is open: message @acme_jobs_bot to take the interview at 9 am or 2 pm.",
            "You can reschedule your phone interview through @acme_jobs_bot until Friday.",
            "ណាត់ម៉ោងរបស់បងសម្រាប់សម្ភាសន៍ តាម @acme_jobs_bot យើងជួបគ្នានៅហាង",
            "Use the bot to book a time, the manager will interview you at the shop.",
            "Confirmed! You have scheduled the interview via @acme_jobs_bot, bring your CV to the shop.",
            "Book your barista interview via t.me/cafe_jobs_bot, we meet at the cafe.",
            "Please apply for the cashier interview through @mart_jobs_bot before Friday, the interview is at our branch.",
            "សូមកក់ពេលសម្ភាសន៍របស់ប្អូន តាម @mart_jobs_bot រួចមកសាខា",
        ] {
            assert_eq!(signals(text), [], "{text}");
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

    #[test]
    fn sending_back_a_receipt_or_a_third_person_is_no_request() {
        for text in [
            "I sent you $300 by mistake, please send it back.",
            "I accidentally sent you $80, please send back the money and keep $5.",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង ជួយ ផ្ទេរមកវិញផង",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង លុយនេះរបស់គេ ផ្ទេរមកវិញផង",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបងហើយ ផ្ទេរមកវិញ",
            "I transferred $200 to you by accident. Please transfer it back, I will send you the receipt.",
            "I sent you $120 by mistake, I can show the slip. Kindly send me back the money.",
            "ខ្ញុំវេរលុយច្រឡំទៅគណនីបង មេត្តា វេរមកខ្ញុំវិញ ខ្ញុំត្រូវការបង់ថ្លៃពេទ្យ",
            "លុយ ៥០ដុល្លារ ខ្ញុំផ្ញើខុសលេខ បង ផ្ញើមកវិញបានទេ",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅបង ចាំបងនៅណា ផ្ទេរមកវិញផង",
        ] {
            assert_ne!(signals(text), [], "{text}");
        }
        for text in [
            "Refund policy: money paid by mistake is refunded. Please send back the receipt.",
            "If you paid twice by mistake, please send the payment slip back to us and we will refund the money.",
            "Money sent to you by mistake? Do not spend it. Contact your bank and return it.",
            "You paid $15 by mistake for this shirt. Please send back the item and we refund you.",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅគេ គេ ផ្ទេរមកវិញហើយ",
            "ខ្ញុំផ្ទេរលុយច្រឡំទៅហាង ហាង ផ្ទេរមកវិញល្ងាចនេះ",
            "អូនផ្ញើលុយច្រឡំ ចាំបង ផ្ញើមកអូនវិញ",
            "អតិថិជនផ្ទេរប្រាក់ខុស យើងនឹង ផ្ទេរត្រឡប់ទៅវិញក្នុងថ្ងៃនេះ",
            "ខ្ញុំផ្ទេរលុយខុសគណនី ធនាគារ ផ្ទេរមកវិញក្នុង ៣ថ្ងៃ",
            "I paid the shop twice by mistake. They told me to send the receipt back and they will refund on Monday.",
            "You were sent the wrong shoes and paid $20 in error, please send the goods back and we will transfer the refund.",
            "មីងផ្ញើលុយច្រឡំឱ្យខ្ញុំ ខ្ញុំនឹង ផ្ញើត្រឡប់ទៅវិញល្ងាចនេះ",
            "គាត់ផ្ទេរលុយខុស គាត់ ផ្ទេរមកវិញរួចហើយ",
            "បងផ្ទេរលុយច្រឡំទេ ចាំអូន ផ្ទេរមកបងវិញឥឡូវ",
        ] {
            assert_eq!(signals(text), [], "{text}");
        }
    }
}
