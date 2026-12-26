//! Being told to install an app from outside the store, or to go past the phone's warning.

use std::sync::LazyLock;

use regex::Regex;

use super::super::link;
use super::super::sites::{self, Kind};
use super::{Normalized, TELLS_OF_SCAMS, compile, start};

const APP: &str = r"(?:(?-u:\b)(?:apps?|apk|application)(?-u:\b)|កម្មវិធី|អេប|អែប)";
const GOVERNMENT: &str = concat!(
    r"(?:\b(?:ministry(?: of (?:the )?\w+)?|government|police|tax(?:ation)?|gdt|edc|electricity|ppwsa|water (?:supply|authority|company)|immigration|customs|national id|digital id|social security|nssf)\b",
    r"|រដ្ឋាភិបាល|ក្រសួង|ប៉ូលិស|នគរបាល|ពន្ធដារ|នាយកដ្ឋាន|អគ្គិសនី|រដ្ឋាករទឹក|អត្តសញ្ញាណប័ណ្ណ|អន្តោប្រវេសន៍|គយ|សាលាស្រុក|សាលារាជធានី|ប\.ស\.ស)",
);
const BANK: &str = r"(?:(?-u:\b)(?:aba|acleda|wing|bakong|canadia|sathapana|prasac|nbc|bank)(?-u:\b)|ធនាគារ|អេស៊ីលីដា|វីង|បាគង)";
/// Who can be told to do something, so "I need to install it" isn't an order.
const READER: &str = r"(?:you|customers?|citizens?|everyone|everybody|people|users?|residents?|taxpayers?|shops?|shop owners?)";
const READER_KM: &str =
    r"(?:(?:បង|អ្នក|លោក(?:អ្នក)?|អូន|អតិថិជន|ប្រជាពលរដ្ឋ|ពលរដ្ឋ|អាជីវករ)(?:ស្រី|ប្រុស|ទាំងអស់)*\s?)";
const STORE: &str = r"(?:google play|play ?store|app ?store|app ?gallery)";
/// Something handed over in the chat instead of a page.
const HANDED: &str = concat!(
    r"\b(?:i|we)(?:['’]ll| will| have|['’]ve| am going to)? (?:just )?(?:send|sent|forward|share)\b",
    r"|\b(?:this|the attached|attached|the following) (?:\w+ )?(?:file|apk)\b|\bfrom (?:the|this) (?:file|chat)\b",
    r"|(?:ខ្ញុំ|យើង|អូន)(?:ខ្ញុំ)?\s?(?:នឹង|បាន)?\s?ផ្ញើ|(?:file|ឯកសារ)\s?(?:នេះ|ខាងក្រោម|ខាងលើ)",
);
const FROM_A_LINK: &str = concat!(
    r"\b(?:from|via|through|using|use|with|at|on|by|scan|tap|click|open|press|visit|follow)(?: on)? (?:the |this |our |my |a |that )?(?:\w+ ){0,2}?(?:links?|qr)\b",
    r"|\b(?:links?|qr)(?: code)? (?:below|here|above|i|we)\b|\bhere(?:['’]s| is) (?:the |your )?(?:\w+ )?link\b|\b(?:here|below)\s*(?:[.:!👇]|$)|\b(?:app|apk|application|file|it) here\b",
    r"|(?:តាម|ចុច|លើ|បើក|ស្កេន|ពី|ប្រើ|ក្នុង)\s?(?:link|qr|តំណ|លីង|លីញ)|(?:link|qr|តំណ|លីង|លីញ)(?:ភ្ជាប់)?\s?(?:នេះ|ខាង|ដែល)",
);

static ASKS: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"(?:{START}(?:(?:please|now|just|kindly|first|then|so|and|also) ){{0,3}}|\b(?:please|kindly|pls|then|and|now) ",
            r"|\b{READER} (?:now )?(?:must|need to|have to|should|can|may|are (?:required|asked|requested) to) (?:now )?",
            r"|\b(?:requires?|asks?|needs?|wants?) (?:all )?{READER} to ",
            r"|\b(?:tap|click|open|press|use|scan|visit|follow|go to)\b[^!?\n]{{0,60}} (?:to|and) )",
            r"(?:(?:download|install|update|upgrade|get) [^.!?\n]{{0,60}}?{APP}|install (?:the|this)(?: \w+)? file|(?:download|install|get) (?:it|here|now|from|via|through)\b)",
            r"|(?:សូម|មេត្តា|ជួយ|ត្រូវ|តម្រូវឱ្យ|អាច|ដោយ|ឱ្យ{READER_KM}|{READER_KM}|{START}|(?:ចុច|ស្កេន|បើក)[^។!?\n]{{0,40}}(?:ដើម្បី|ហើយ|រួច))\s?",
            r"{READER_KM}?(?:ត្រូវ|ជួយ|មេត្តា|អាច|គ្រាន់តែ)*\s?(?:ដំឡើង|តម្លើង|តំឡើង|ទាញយក|ដោនឡូត|អាប់ដេត|install|download|update)",
            r"(?:[^។!?\n]{{0,40}}?{APP}|\s?(?:វា\s?)?(?:តាម|ពី|នៅ|ទីនេះ|ខាងក្រោម|https?:))",
            r"|\s(?:ដំឡើង|ទាញយក)\s?(?:តាម|នៅ|ពី)?\s?(?:ទីនេះ|link|តំណ|លីង|qr|https?:)",
        ),
        START = start!(),
        READER = READER,
        READER_KM = READER_KM,
        APP = APP,
    ))
});
static A_FILE: LazyLock<Regex> =
    LazyLock::new(|| compile(r"\binstall (?:the|this)(?: \w+)? file\b"));
static AN_APP: LazyLock<Regex> = LazyLock::new(|| compile(APP));
/// The office's own app, or the office speaking. "Pay with ABA" in a shop's message is neither.
static IN_AN_OFFICES_NAME: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"{OFFICE}(?:['’]s)? ?(?:(?:mobile|pay|new|latest|official|digital|bank|banking|online|e-?\w+|super|id|tax|card|department|authority|service|security|verification|support|refund|bill|invoice|payment|update) ?){{0,4}}{APP}",
            r"|{APP} (?:of|from|by) (?:the |your )?(?:\w+ ){{0,2}}?{OFFICE}",
            r"|\b(?:it|this|that)(?:['’]s| is| comes) from (?:the |your )?(?:\w+ ){{0,2}}?{OFFICE}",
            r"|{APP}\s?(?:\S{{0,20}}\s?)?(?:របស់|នៃ|ពី|ខាង)\s?\S{{0,12}}{OFFICE}|{APP}\s?(?:ថ្មី|ទូរស័ព្ទ)?\s?{OFFICE}",
            r"|{SPEAKS}",
        ),
        OFFICE = format_args!("(?:{GOVERNMENT}|{BANK})"),
        SPEAKS = *SPEAKS,
        APP = APP,
    ))
});
static SPEAKS: LazyLock<String> = LazyLock::new(|| {
    format!(
        concat!(
            r"(?:\b(?:this is|we are|we['’]re|here is) (?:(?:the|a|an|your|from|calling|staff|officers?|of|at|with|general|department|national) )*{OFFICE}",
            r"|\b(?:i am|i['’]m|officer|staff|calling|message|notice) (?:\w+ ){{0,3}}?from (?:the |your )?(?:\w+ ){{0,3}}?{OFFICE}",
            r"|(?:^|\n)[^\p{{L}}\n]*{OFFICE}(?: ?(?:bank|department|authority|office|security|notice|alert|support|staff|customer|service|team|cambodia|update|important|mobile|official|announcement))*(?:\s*[\]|៖]|\s*:(?:\s|$)|\s[–—-]\s)",
            r"|(?:^|\n)[^\p{{L}}\n]*(?:អគ្គ)?{OFFICE}[^។!?\na-z]{{0,30}}[:៖]",
            r"|\bdear (?:valued )?{OFFICE}|{OFFICE} (?:customers|users)\b|អតិថិជន\s?{OFFICE}",
            r"|{OFFICE}(?: (?:department|authority|office|cambodia))? (?:now )?(?:requires?|asks?|needs?|has|have|launched|released) ",
            r"|{OFFICE}(?: (?:cyber|crime|unit|department|authority|office|support|security|team|staff|officer|hotline))* here\s*[.,!:]",
            r"|\b(?:new|national) government (?:program|service|system)\b",
            r"|(?:មកពី|ខាង|បុគ្គលិក|មន្ត្រី|ភ្នាក់ងារ|នេះគឺ(?:ជា)?|នេះជា|ខ្ញុំជា)\s?(?:មន្ត្រី|បុគ្គលិក)?\s?\S{{0,12}}?{OFFICE}",
            r"|{OFFICE}\S{{0,20}}\s?(?:តម្រូវឱ្យ|ត្រូវការឱ្យ|បានដាក់ឱ្យ|បានចេញ)",
            r"|(?:^|\n)[^\p{{L}}\n]*(?:អគ្គ)?{OFFICE}(?:\s?{OFFICE})?\S{{0,15}}\s?(?:ប្តូរ|មាន|ចេញ|ដាក់|ជូនដំណឹង))",
        ),
        OFFICE = format_args!("(?:{GOVERNMENT}|{BANK})"),
    )
});
/// "Install this app" alone is also what friends say about a bank's app.
static THIS_APP: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        r"\b(?:this|the following|the attached) (?:\w+ ){{0,2}}?{APP}|{APP}\s?(?:ថ្មី)?\s?(?:នេះ|ខាងក្រោម)"
    ))
});
static AN_OFFICE_SPEAKS: LazyLock<Regex> = LazyLock::new(|| compile(&SPEAKS));
static FOR_AN_ACCOUNT: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"\b(?:to|and) (?:verify|update|unlock|protect|secure|confirm|keep|restore|activate) (?:your|the) (?:\w+ )?{BANK}(?: \w+)? accounts?\b",
            r"|\byour (?:\w+ )?{BANK}(?: \w+)? accounts? (?:needs|must|will|has|is|was)\b",
            r"|គណនី\s?{BANK}[^។!?\n]{{0,25}}(?:ត្រូវ|នឹង)(?:បាន)?(?:ធ្វើបច្ចុប្បន្នភាព|បិទ|ផ្អាក|ចាក់សោ|ផុតកំណត់)",
            r"|ដើម្បី\s?(?:ផ្ទៀងផ្ទាត់|ធ្វើបច្ចុប្បន្នភាព|បញ្ជាក់|ដោះសោ|ការពារ)\s?គណនី\s?{BANK}",
        ),
        BANK = BANK,
    ))
});
static LINKED: LazyLock<Regex> = LazyLock::new(|| compile(FROM_A_LINK));
static IN_THE_CHAT: LazyLock<Regex> = LazyLock::new(|| compile(HANDED));
static IN_A_STORE: LazyLock<Regex> = LazyLock::new(|| compile(STORE));
static NOT_IN_A_STORE: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"(?:\bnot|n['’]t|\bno longer|\bremoved|\binstead of)\b[^.!?\n]{{0,30}}{STORE}",
            r"|(?:មិន|គ្មាន)[^។!?\n]{{0,25}}{STORE}|{STORE}[^។!?\n]{{0,10}}(?:មិន|អត់)(?:ទាន់)?មាន",
        ),
        STORE = STORE
    ))
});

static GOES_PAST_THE_WARNING: LazyLock<Regex> = LazyLock::new(|| {
    const WARNING: &str = r"(?:warnings?|alerts?|pop-?ups?)";
    const TELLS_TO: &str = r"(?:please |just |then |and |now |simply |kindly |you(?:['’]ll| will)? (?:can |should |must |need to |have to )?)";
    compile(&format!(
        concat!(
            r#"(?:(?:{START}|\b{TELLS_TO})(?:press|tap|click|choose|select|hit) (?:on )?|ចុច\s?(?:លើ\s?)?|\b(?:then|and) )["'“”‘’«]?install anyway"#,
            r"|(?:{START}|\b{TELLS_TO})(?:please |just )?(?:ignore|skip|bypass|dismiss|disregard|accept) (?:(?:any|all|the|your|this|that|those|its|phone['’]?s?|security|google|android|system) )*{WARNING}\b",
            r"|\b(?:don['’]?t|do not|no need to|never) (?:worry|mind|care|be (?:afraid|scared))(?: (?:about|of|if))?[^.!?\n]{{0,20}}\b{WARNING}\b",
            r"|\b{WARNING}\b[^!?\n]{{0,40}}\b(?:it|that|this)(?:['’]s| is) (?:just |totally |completely |all )?(?:normal|fine|ok|okay|nothing)\b",
            r"|(?:{START}|\b{TELLS_TO})(?:go to settings and )?(?:allow|enable|turn on|activate|grant|give)\b[^.!?\n]{{0,30}}\b(?:accessibility|unknown (?:sources?|apps?))\b",
            r"|(?:{START}|\b{TELLS_TO}|\bto )(?:turn off|disable|switch off|deactivate) (?:the |google )*play protect",
            r"|(?:កុំ|មិន(?:ចាំ)?បាច់)\s?(?:ខ្វល់|បារម្ភ|ភ័យ|ខ្លាច|អើពើ|ព្រួយ)[^។!?\n]{{0,25}}ព្រមាន",
            r"|ព្រមាន[^។!?\n]{{0,25}}(?:(?:កុំ|មិន(?:ចាំ)?បាច់)\s?(?:ខ្វល់|បារម្ភ|ភ័យ|ខ្លាច|អើពើ|ព្រួយ)|មិនអីទេ|ធម្មតា)",
            r"|ព្រមាន[^។!?\n]{{0,25}}រំលង|រំលង[^។!?\n]{{0,10}}ព្រមាន",
            r"|(?:បើក|អនុញ្ញាត)[^។!?\n]{{0,20}}(?:accessibility|unknown (?:sources?|apps?)|(?:ប្រភព|កម្មវិធី|app)\s?(?:ដែល)?មិនស្គាល់)",
            r"|បិទ\s?(?:google )?play protect",
        ),
        START = start!(),
        TELLS_TO = TELLS_TO,
        WARNING = WARNING,
    ))
});
/// Goes on whatever the warning is about.
static OPENS_THE_PHONE: LazyLock<Regex> = LazyLock::new(|| {
    compile(r"install anyway|\b(?:accessibility|unknown (?:sources?|apps?)|play protect)\b")
});
/// What a warning about a low battery or bad weather doesn't have beside it.
static INSTALLING: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        r"{APP}|(?-u:\b)(?:install\w*|download\w*)|ដំឡើង|តម្លើង|តំឡើង|ទាញយក"
    ))
});
static NOT_AN_APP: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"\bapplication (?:forms?|letters?|fees?|deadlines?)\b|កម្មវិធី\s?(?:បុណ្យ|ប្រជុំ|សិក្សា|ពិធី|សិក្ខាសាលា|មហោស្រព)",
    )
});
/// Not a phone's word on an app.
static ANOTHER_WARNING: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\b(?:battery|storage|memory|weather|rain|flood|data|update) (?:warnings?|alerts?)\b",
        r"|\bwarning (?:e-?mails?|letters?|signs?|labels?|lights?)\b",
        r"|\b(?:warnings?|alerts?)\b[^.!?\n]{0,20}\b(?:battery|storage|memory|weather|rain|flood)\b",
    ))
});

/// What the text doesn't tell the reader to do: a "don't", a question, or what someone else said.
static NOT_ASKED: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?P<end>\b(?:don['’]?t|do not|never|no need to) (?:worry|mind|care|be (?:afraid|scared)|forget|hesitate))",
        r"|\b(?:do not|don['’]?t|never|avoid)\b[^.!?។\n,]*(?:,[^.!?។\n]*\bor\b[^.!?។\n]*)?",
        r"|\b(?:they|he|she|someone|somebody|callers?|scammers?|(?:a|the|some) (?:man|woman|guy|caller|person)|people)(?: \w+)? (?:said|says?|told|tells?|asked|asks?|wanted|wants?)\b[^.!?\n]*",
        r"|(?:មាន)?គេ(?:បាន)?(?:ថា|ប្រាប់|ឱ្យ|និយាយ|ផ្ញើ)[^។!?\n]*",
        r"|[^.!?។\n]*\?(?:\s|$)",
    ))
});
/// The same in Khmer, where one sentence can go on with "please" after a "don't".
static NOT_ASKED_KM: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?:កុំ(?:ទាន់|អាល)?\s?(?:ដំឡើង|ទាញយក|ដោនឡូត|ចុច|បើក|អនុញ្ញាត|ជឿ|រំលង|install|download)|មិនត្រូវ|មិនដែល|មិនគួរ|ហាម",
        r"|ខ្ញុំ(?:បាន|ចង់|ត្រូវ|កំពុង|ទើប|មិន))[^។!?\n]*?(?:$|(?P<end>[។!?\n]|សូម))",
    ))
});
static SCAMMERS: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\b(?:scammers?|fraudsters?|criminals|thieves|hackers?|scams?|fake)\b",
        r"|ជន(?:ឆបោក|បោកប្រាស់|ខិលខូច|សង្ស័យ)|ក្លែង|បន្លំ|ឆបោក|បោកប្រាស់",
    ))
});

/// What a text says about where its app comes from.
struct Origin {
    has_link: bool,
    /// Has a link that leads to neither a store nor an official site.
    linked_elsewhere: bool,
    in_store: bool,
}

impl Origin {
    fn of(text: &Normalized) -> Self {
        static LINK: LazyLock<Regex> = LazyLock::new(|| {
            compile(r"https?://([^\s/?#:]+)|(?:^|[^@a-z0-9_.-])((?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+)")
        });
        // "photo.apk" is a file.
        let is_domain =
            |host: &str| psl::suffix(host.as_bytes()).is_some_and(|suffix| suffix.is_known());
        let in_store = text.matches(&IN_A_STORE) && !text.matches(&NOT_IN_A_STORE);
        let hosts: Vec<&str> = LINK
            .captures_iter(&text.spaced)
            .filter_map(|found| match found.get(1) {
                Some(host) => Some(host.as_str()),
                None => found
                    .get(2)
                    .map(|host| host.as_str())
                    .filter(|host| is_domain(host)),
            })
            .collect();
        let elsewhere = |host: &&str| match sites::identify(host).map(|site| site.kind) {
            // Only registered offices and companies get a .kh name.
            None => {
                !host.ends_with(".kh")
                    && !link::is_kept_for_governments(host)
                    // A bank's post names the store, then opens it through one of these.
                    && !(in_store && sites::opens_apps(host))
            }
            Some(Kind::Hosting | Kind::Shortener | Kind::Files | Kind::Code) => true,
            // A bank's post names the store, then its channel.
            Some(Kind::Messaging) => !in_store,
            Some(_) => false,
        };
        Self {
            has_link: !hosts.is_empty(),
            linked_elsewhere: hosts.iter().any(elsewhere),
            in_store,
        }
    }
}

/// `own` is what the text itself tells the reader to do.
fn asks_for_an_offices_app(text: &Normalized, own: &Normalized, origin: &Origin) -> bool {
    if !own.matches(&ASKS) || !(text.matches(&AN_APP) || own.matches(&A_FILE)) {
        return false;
    }
    let unnamed = !origin.has_link && !origin.in_store;
    let from_outside =
        origin.linked_elsewhere || own.matches(&IN_THE_CHAT) || unnamed && own.matches(&LINKED);
    let this_app = unnamed && own.matches(&THIS_APP);
    from_outside && text.matches(&IN_AN_OFFICES_NAME)
        || this_app && text.matches(&AN_OFFICE_SPEAKS)
        || (from_outside || this_app) && own.matches(&FOR_AN_ACCOUNT)
}

pub(super) struct Install {
    /// An office or a bank is named as where the app comes from.
    pub(super) an_offices: bool,
    pub(super) past_the_warning: bool,
}

/// Whether going past the warning also names an office or bank, or opens the phone to the app.
pub(super) fn takes_over(text: &Normalized) -> bool {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        compile(&format!(
            r"{GOVERNMENT}|{BANK}|(?-u:\b)(?:accessibility|play protect)(?-u:\b)"
        ))
    });
    text.matches(&NAMED)
}

/// What the text tells the reader to do about an app.
pub(super) fn asked(text: &Normalized) -> Option<Install> {
    if !text.matches(&INSTALLING) {
        return None;
    }
    let text = &text.leaving_out(&NOT_AN_APP);
    let origin = Origin::of(text);
    let is_a_warning = text.matches(&SCAMMERS) && text.matches(&TELLS_OF_SCAMS);
    if is_a_warning && !origin.linked_elsewhere {
        return None;
    }
    // "The app I sent" is no story about the writer.
    static THAT_I_SENT: LazyLock<Regex> =
        LazyLock::new(|| compile(r"(?P<end>ដែល\s?(?:ខ្ញុំ|អូន|យើង))\s?(?:បាន|ទើប(?:តែ)?)+"));
    let own = text
        .leaving_out(&THAT_I_SENT)
        .leaving_out(&NOT_ASKED)
        .leaving_out(&NOT_ASKED_KM);
    let past_the_warning = text.matches(&INSTALLING)
        && own.matches(&GOES_PAST_THE_WARNING)
        && (own.matches(&OPENS_THE_PHONE) || !own.matches(&ANOTHER_WARNING));
    let an_offices = past_the_warning && text.matches(&IN_AN_OFFICES_NAME)
        || asks_for_an_offices_app(text, &own, &origin);
    (an_offices || past_the_warning).then_some(Install {
        an_offices,
        past_the_warning,
    })
}
