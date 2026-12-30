use std::borrow::Cow;
use std::sync::LazyLock;
use std::time::Duration;

use regex::{Captures, Regex};

use url::Url;

use super::file::FileKind;
use super::llm::{self, Classifier};
use super::{Check, Signal, file, link, text};

/// Where a page's link to a program goes, and the kind if it shows.
pub(super) type Offer = (Url, Option<FileKind>);

/// Rule signals that mean a page wants a code, password, money, ID papers or remote access.
pub const ASKS: [Signal; 11] = [
    Signal::OtpRequest,
    Signal::EverydayCode,
    Signal::UpfrontFee,
    Signal::HiringFee,
    Signal::MoveMoneyOut,
    Signal::PaymentRedirect,
    Signal::PayBeforeMeeting,
    Signal::PayToVerify,
    Signal::PayToVerifyForWork,
    Signal::IdPhotoRequest,
    Signal::RemoteAccess,
];

const MAX_CHARS: usize = 4_000;
const MIN_LETTERS: usize = 40;
const MAX_PAGE_LINKS: usize = 2_000;
/// The weight one of the link's own signals needs before its page, or its message, can add to it.
pub(super) const LINK_LOOKS_BAD: f32 = 0.4;

/// Elements whose end is all a browser looks for, so what looks like a tag inside them is none.
const WHOLE: [&str; 9] = [
    "script", "style", "noscript", "title", "textarea", "iframe", "noembed", "noframes", "xmp",
];
/// Drawings and formulas, in which those are ordinary elements.
const FOREIGN: [&str; 2] = ["svg", "math"];
/// What they hold that isn't on the screen.
const UNDRAWN: [&str; 3] = ["title", "style", "script"];
static TITLE: LazyLock<Regex> = LazyLock::new(|| compile(r"<title(?:[\s/][^>]*)?>(.*?)</title"));
/// Where a line ends on screen, so a menu isn't read as part of the sentence after it.
const BLOCKS: [&str; 16] = [
    "p", "div", "nav", "li", "h1", "h2", "h3", "h4", "h5", "h6", "td", "tr", "form", "header",
    "footer", "section",
];
static ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"([a-z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#));
static ENTITY: LazyLock<Regex> =
    LazyLock::new(|| compile(r"&(?:#(?P<dec>\d{1,7})|#x(?P<hex>[0-9a-f]{1,6})|(?P<name>[a-z]+));"));

/// At most half a minute; a news page that reloads itself waits longer.
static REFRESH: LazyLock<Regex> = LazyLock::new(|| {
    compile(r#"^\s*0*(?:[12]?\d|30)?(?:\.\d*)?\s*[;,\s]\s*(?:url\s*=\s*)?["']?([^"'\s]+)"#)
});

static ASKING_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\b(?:cards?(?: ?(?:number|num|no|nr|holder|name|details|info|cvc|cvv|code|exp\w*))?",
        r"|(?:credit|debit|bank) ?card\w*|cc ?(?:number|num|no|csc|cvc|cvv|exp|name)\w*",
        r"|cvv2?|cvc2?|csc|mm +(?:yy){1,2}|mmyy|digits on the back|pin ?(?:code|number|no)?",
        r"|otp\w*|one time (?:code|password)|passcode",
        r"|(?:sms|verif\w*|security|login|confirm\w*)? ?codes?|iban",
        r"|bank ?acc(?:oun)?t\w*|acc(?:oun)?t ?(?:number|num|no|nr))\b",
        r"|លេខកាត|កាត(?:ធនាគារ|ឥណទាន|ឥណពន្ធ)|លេខសម្ងាត់|កូដ|លេខគណនី|គណនីធនាគារ",
    ))
});
/// Codes and cards that every shop asks for.
static ORDINARY_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\b(?:promo(?:tion)?|discount|coupon|voucher|gift|post(?:al)?|zip|country|area|referral",
        r"|invit\w+|product|item|student|class|course|booking|tracking|order|parcel|qr|bar",
        r"|colou?r|dial(?:ing)?|lang(?:uage)?|currency|airport|company) ?codes?\b",
        r"|\b(?:gift|business|loyalty|member(?:ship)?|library|student|id|sim|greeting|memory)",
        r" ?cards?(?: ?(?:number|num|no))?\b|(?:លេខ)?កូដ ?(?:បញ្ចុះតម្លៃ|ប្រៃសណីយ៍)",
    ))
});
static SEARCH_OR_NEWS: LazyLock<Regex> = LazyLock::new(|| {
    compile(r"\b(?:e ?mails?|newsletter|subscribe|search|query|q|s)\b|អ៊ីមែល|ស្វែងរក")
});
/// What opens someone's bank account, unlike a password that every site asks for.
static SECRET_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"\b(?:pin(?: ?(?:code|number|no))?|otp\w*|one time (?:code|password)|passcode|cvv2?|cvc2?",
        r"|(?:sms|verif\w*|security|login|confirm\w*) ?codes?|cards? ?(?:number|num|no|nr))\b",
        r"|(?m:^ ?code ?$)|លេខកាត|លេខកូដ|កូដសម្ងាត់",
    ))
});
static PASSWORD_FIELD: LazyLock<Regex> =
    LazyLock::new(|| compile(r"\b(?:password|passwd|pwd)\b|លេខសម្ងាត់"));
/// Boxes for one letter each are for a code.
const CODE_BOXES: usize = 4;
const SENDS_KM: &str = "ផ្ទេរ|វេរ|ដាក់|ផ្ញើ|បង់|កក់";
const PAY_KM: &str =
    r"(?:(?:ផ្ទេរ|វេរ|ដាក់|ផ្ញើ|បង់|កក់)\s?(?:ទឹក)?(?:ប្រាក់|លុយ)|(?:បង់|ផ្ញើ|ផ្ទេរ|វេរ)\s?ថ្លៃ|បង់\s?ពិន័យ)";
static AMOUNT: LazyLock<Regex> = LazyLock::new(|| compile(text::SUM));
/// Told to the reader, and not of someone else, as in "millers pay more".
static PAY: LazyLock<Regex> = LazyLock::new(|| {
    let lead = concat!(
        r"(?:^\W*|[,:;&–—] ?|\b(?:please|kindly|then|and|now|just|simply|first|must|should",
        r"|(?:need|have|required|here|below|button|link) to) )",
    );
    compile(&format!(
        concat!(
            r"{lead}(?:(?:pay|settle|transfer|deposit|top up|wire|remit)\b",
            r"|send\b.{{0,20}}(?:{SUM}|\b(?:money|payment|funds)\b)",
            r"|(?:enter|type|fill in|give|write|add|confirm|provide|submit|link)\b.{{0,40}}",
            r"\b(?:bank (?:account|details|card)|(?:account|card) (?:number|details)|cvv|cvc|pin)\b)",
            r"|{PAY_KM}|(?:{SENDS_KM}).{{0,6}}{SUM}",
            r"|(?:បញ្ចូល|បំពេញ|វាយ|ផ្ញើ|ដាក់|ផ្តល់|សរសេរ).{{0,20}}",
            r"(?:លេខគណនី|គណនីធនាគារ|លេខកាត|លេខសម្ងាត់|លេខកូដ)",
        ),
        lead = lead,
        SUM = text::SUM,
        PAY_KM = PAY_KM,
        SENDS_KM = SENDS_KM,
    ))
});
/// Paying that a page tells of, rules out, or leaves for the counter.
static NOT_ASKED: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        concat!(
            r"\bpay (?:(?:close|more) )?(?:attention|tribute|respects?|a visit)\b",
            r"|(?:\b(?:never|not|no|nothing|without)|n['’]t)(?: (?:need|have|asks?|you|to|ever|want|any)){{0,6}} (?:pay|transfer|deposit|send|enter|give|type)\b",
            r"|\b(?:told|tricked|asked|made|promised|persuaded|ordered)\b[^.,;!?\n]{{0,60}}\b(?:pay|transfer|deposit|send|enter)\b",
            r"|\b(?:pay|deposit)\b[^.,;!?\n]{{0,40}}\b(?:(?:at|in) (?:our|the|any) (?:\w+ )?(?:counter|office|desk|shop|store|branch|restaurant|reception|cashier)",
            r"|on (?:delivery|arrival|pick ?up)|in (?:cash|person)|when you (?:arrive|come|collect))\b",
            r"|(?:មិន|ពុំ|កុំ|គ្មាន|ឥត)(?:មាន|ត្រូវការ|ត្រូវ|បាច់|ចាំបាច់|ដែល|សុំ|ឱ្យ|ការ|អ្នក|\s)*(?:{PAY_KM}|{SENDS_KM}|បញ្ចូល)",
            r"|(?:ជនរងគ្រោះ|ជនសង្ស័យ)[^។៕\n]{{0,60}}(?:{SENDS_KM})|បាន(?:{SENDS_KM})",
            r"|{PAY_KM}[^។៕\n]{{0,30}}(?:នៅ\s?(?:បញ្ជរ|ហាង|ការិយាល័យ|សាលា|សាខា|ទីតាំង|ទីវត្ត)|ពេល\s?(?:ទទួល|មកដល់|មកយក))",
        ),
        PAY_KM = PAY_KM,
        SENDS_KM = SENDS_KM,
    ))
});

fn compile(pattern: &str) -> Regex {
    Regex::new(&format!("(?is){pattern}")).expect("valid regex")
}

/// What a page that asks for something says, for the model to judge once. Never kept, and without
/// `Debug` so it can't be logged.
#[derive(Clone)]
pub struct PageText {
    text: String,
    /// The asks its words show, the only signals the model can cite for a page.
    asks: Vec<Signal>,
}

impl PageText {
    /// `None` for a page with too few words, or one that asks for nothing and so can't count.
    /// Also whether that is all its words, since only the start and end of a long page are read.
    pub fn read(html: &str) -> (Option<Self>, bool) {
        let (text, all) = words(html);
        if text.chars().filter(|c| c.is_alphabetic()).count() < MIN_LETTERS {
            return (None, all);
        }
        // "News" in a menu clears nothing here, as the model sees the page before it counts.
        let fields = Fields::of(html);
        let asking = fields.asking
            || text::asks_whatever_clears_it(&text, &ASKS)
            || wants_money(&text, fields.any);
        let mut asks = text::check(&text).signals;
        asks.retain(|signal| ASKS.contains(signal));
        (asking.then_some(Self { text, asks }), all)
    }
}

/// Adds the model's answer to the link's check when it calls the page a scam. What the page asks
/// for counts only when the link looks bad too, since a quoted scam fools the rules and the model.
pub async fn judge(
    check: &mut Check,
    page: PageText,
    classifier: &dyn Classifier,
    timeout: Duration,
) {
    let PageText { text, asks } = page;
    let Ok((Some(model), _)) = llm::ask(&text, &asks, classifier, timeout).await else {
        return;
    };
    let Signal::Model { category, cited } = model else {
        return;
    };
    let supported = |signal: &Signal| signal.weight() >= LINK_LOOKS_BAD;
    let cited = cited && check.signals.iter().any(supported);
    check.signals.push(Signal::Model { category, cited });
    if cited {
        check.signals.extend(asks);
    }
}

/// The titles and descriptions, then the visible words. Pages built with JavaScript often have
/// only the first.
fn words(html: &str) -> (String, bool) {
    let (title, body) = shown(html);
    let mut parts: Vec<String> = Vec::new();
    let described = ["og:title", "description", "og:description"].map(|name| meta(html, name));
    for part in std::iter::once(title.map(str::to_owned))
        .chain(described)
        .flatten()
        .chain([body])
    {
        let part = decoded(&part).replace('\0', " ");
        let line = |line: &str| line.split_whitespace().collect::<Vec<_>>().join(" ");
        let lines = part.lines().map(line).filter(|line| !line.is_empty());
        let part = lines.collect::<Vec<_>>().join("\n");
        if !part.is_empty() && !parts.contains(&part) {
            parts.push(part);
        }
    }
    let text = parts.join("\n");
    let length = text.chars().count();
    if length <= MAX_CHARS {
        return (text, true);
    }
    let half = MAX_CHARS / 2;
    let start: String = text.chars().take(half - 1).collect();
    let end: String = text.chars().skip(length - half).collect();
    (format!("{start}\n{end}"), false)
}

/// A piece of a page, as a browser takes it apart.
enum Part<'a> {
    Text(&'a str),
    Title(&'a str),
    /// Also a comment, which has no name.
    Tag(&'a str),
}

/// Reads a page once from start to end, and leaves out what scripts and styles hold.
struct Parts<'a> {
    rest: &'a str,
    /// The element that was just opened, when only its end counts.
    whole: Option<&'static str>,
    /// How many drawings and formulas it is in.
    foreign: usize,
}

impl<'a> Iterator for Parts<'a> {
    type Item = Part<'a>;

    fn next(&mut self) -> Option<Part<'a>> {
        match self.whole.take() {
            Some("title") => return Some(Part::Title(self.take(end_of("title", self.rest)))),
            Some(shown @ ("textarea" | "xmp")) => {
                return Some(Part::Text(self.take(end_of(shown, self.rest))));
            }
            Some(hidden) => drop(self.take(end_of(hidden, self.rest))),
            None => {}
        }
        if self.rest.is_empty() {
            return None;
        }
        if !opens(self.rest.as_bytes()) {
            let end = (1..self.rest.len()).find(|&at| opens(&self.rest.as_bytes()[at..]));
            return Some(Part::Text(self.take(end.unwrap_or(self.rest.len()))));
        }
        const CDATA: &str = "<![CDATA[";
        if self.foreign > 0 && self.rest.starts_with(CDATA) {
            self.take(CDATA.len());
            let end = self.rest.find("]]>").unwrap_or(self.rest.len());
            let words = self.take(end);
            self.rest = self.rest.strip_prefix("]]>").unwrap_or(self.rest);
            return Some(Part::Text(words));
        }
        let tag = self.take(tag_end(self.rest));
        let is = |name: &&str| is_tag(tag, name);
        let closes = |name: &&str| tag.starts_with("</") && is_named(&tag[2..], name);
        let empty = tag.ends_with("/>");
        if FOREIGN.iter().any(closes) {
            self.foreign = self.foreign.saturating_sub(1);
        } else if FOREIGN.iter().any(is) && !empty {
            self.foreign += 1;
        } else if self.foreign == 0 {
            self.whole = WHOLE.into_iter().find(is);
        } else if UNDRAWN.iter().any(is) && !empty {
            let bytes = self.rest.as_bytes();
            let end = (0..bytes.len()).find(|&at| opens(&bytes[at..]));
            self.take(end.unwrap_or(bytes.len()));
        }
        Some(Part::Tag(tag))
    }
}

impl<'a> Parts<'a> {
    fn take(&mut self, bytes: usize) -> &'a str {
        let (taken, rest) = self.rest.split_at(bytes);
        self.rest = rest;
        taken
    }
}

fn opens(html: &[u8]) -> bool {
    matches!(html, [b'<', next, ..] if next.is_ascii_alphabetic() || b"/!?".contains(next))
}

/// Where the element's text ends, which is the end of a page that got cut off in it.
fn end_of(name: &str, html: &str) -> usize {
    let ends = |&(at, _): &(usize, &str)| {
        let end = &html[at + 1..];
        end.get(1..).is_some_and(|end| is_named(end, name))
    };
    html.match_indices("</")
        .find(ends)
        .map_or(html.len(), |(at, _)| at)
}

/// How long the tag or comment is that `html` starts with. A quote only opens a value right after
/// a `=`, and one that is never closed opens nothing.
fn tag_end(html: &str) -> usize {
    let bytes = html.as_bytes();
    let after = |end: Option<usize>| end.map_or(bytes.len(), |end| end + 1);
    if let Some(comment) = html.strip_prefix("<!--") {
        let empty = [">", "->"].into_iter().find(|end| comment.starts_with(end));
        let ends = |&(at, _): &(usize, &str)| {
            comment[at + 2..].starts_with('>') || comment[at + 2..].starts_with("!>")
        };
        let end = match empty {
            Some(end) => Some(end.len() - 1),
            None => comment
                .match_indices("--")
                .find(ends)
                .map(|(at, _)| at + 2 + usize::from(comment[at + 2..].starts_with('!'))),
        };
        return after(end.map(|end| end + 4));
    }
    let next = |from: usize, is: fn(&u8) -> bool| {
        let found = bytes.get(from..)?.iter().position(is)?;
        Some(from + found)
    };
    let name = 1 + usize::from(bytes[1] == b'/');
    if !bytes.get(name).is_some_and(u8::is_ascii_alphabetic) {
        return after(next(1, |byte| *byte == b'>'));
    }
    let mut at = next(name, |byte| is_space(byte) || b"/>".contains(byte));
    while let Some(name) = at.and_then(|at| next(at, |byte| !is_space(byte) && *byte != b'/')) {
        if bytes[name] == b'>' {
            return name + 1;
        }
        let ends_name = |byte: &u8| is_space(byte) || b"/>=".contains(byte);
        at = next(name + 1, ends_name);
        let Some(value) = at
            .and_then(|at| next(at, |byte| !is_space(byte)))
            .filter(|&at| bytes[at] == b'=')
            .and_then(|at| next(at + 1, |byte| !is_space(byte)))
        else {
            continue;
        };
        let closes = match bytes[value] {
            b'"' => next(value + 1, |byte| *byte == b'"'),
            b'\'' => next(value + 1, |byte| *byte == b'\''),
            _ => None,
        };
        at = match closes {
            Some(end) => Some(end + 1),
            None => next(value, |byte| is_space(byte) || *byte == b'>'),
        };
    }
    bytes.len()
}

fn is_space(byte: &u8) -> bool {
    byte.is_ascii_whitespace()
}

/// Whether this starts with a tag's whole name.
fn is_named(html: &str, name: &str) -> bool {
    let start = html.get(..name.len());
    let ends = |byte: &u8| is_space(byte) || b"/>".contains(byte);
    start.is_some_and(|start| start.eq_ignore_ascii_case(name))
        && html.as_bytes().get(name.len()).is_some_and(ends)
}

fn is_tag(tag: &str, name: &str) -> bool {
    is_named(&tag[1..], name)
}

fn parts(html: &str) -> Parts<'_> {
    Parts {
        rest: html,
        whole: None,
        foreign: 0,
    }
}

/// A page's first title, and the words on it. Browsers leave out null bytes in the words.
pub(super) fn shown(html: &str) -> (Option<&str>, String) {
    let mut title = None;
    let mut text = String::with_capacity(html.len());
    for part in parts(html) {
        match part {
            Part::Text(words) => text.extend(words.split('\0')),
            Part::Title(words) => title = title.or(Some(words)),
            Part::Tag(tag) => {
                let end = tag.strip_prefix("</");
                let ends = |name: &&str| end.is_some_and(|end| is_named(end, name));
                text.push(if BLOCKS.iter().any(ends) { '\n' } else { ' ' });
            }
        }
    }
    // Hidden or not, a name a page gives itself is never overlooked.
    let any = || Some(TITLE.captures(html)?.get(1)?.as_str());
    (title.or_else(any), text)
}

fn tags<'a>(html: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    parts(html).filter_map(move |part| match part {
        Part::Tag(tag) if is_tag(tag, name) => Some(tag),
        _ => None,
    })
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    ATTRIBUTE
        .captures_iter(tag)
        .find(|found| found[1].eq_ignore_ascii_case(name))
        .and_then(|found| found.iter().skip(2).flatten().next())
        .map(|value| value.as_str())
}

fn meta(html: &str, name: &str) -> Option<String> {
    tags(html, "meta")
        .find(|tag| {
            ["name", "property"]
                .iter()
                .any(|key| attribute(tag, key).is_some_and(|is| is.eq_ignore_ascii_case(name)))
        })
        .and_then(|tag| attribute(tag, "content"))
        .map(str::to_owned)
}

/// What a page has to type in.
#[derive(Default)]
struct Fields {
    /// One for a password, a file, a code, a card or a bank account. Honest order and booking
    /// forms want a phone number too.
    asking: bool,
    /// One that isn't for a search or a newsletter.
    any: bool,
    secret: bool,
    password: bool,
    letter_boxes: usize,
}

/// Who a page says it is and what it wants typed in, for a page whose title doesn't tell.
#[derive(Default)]
pub(super) struct Form {
    /// The first headings, the main ones first in each pair.
    pub headings: Vec<(bool, String)>,
    /// What its pictures show, and their file names.
    pub pictures: Vec<String>,
    pub files: Vec<String>,
    pub secret: bool,
    pub password: bool,
    pub forwards: Option<String>,
    /// Whether it has a script and nothing to type in.
    pub only_script: bool,
}

impl Form {
    pub fn of(html: &str) -> Self {
        const MOST: usize = 20;
        const LONGEST: usize = 200;
        let mut form = Self::default();
        let mut fields = Fields::default();
        let mut inputs = false;
        let mut script = false;
        let mut heading: Option<(bool, String)> = None;
        for part in parts(html) {
            let tag = match part {
                Part::Text(words) => {
                    if let Some((_, text)) = heading.as_mut().filter(|(_, t)| t.len() < LONGEST) {
                        text.extend(words.chars().take(LONGEST));
                    }
                    continue;
                }
                Part::Title(_) => continue,
                Part::Tag(tag) => tag,
            };
            if is_tag(tag, "input") || is_tag(tag, "textarea") {
                inputs = true;
                fields.add(tag);
            } else if is_tag(tag, "h1") || is_tag(tag, "h2") {
                heading = Some((is_tag(tag, "h1"), String::new()));
            } else if is_tag(tag, "/h1") || is_tag(tag, "/h2") {
                let ended = heading.take().filter(|_| form.headings.len() < MOST);
                form.headings
                    .extend(ended.map(|(main, text)| (main, decoded(&text).into_owned())));
            } else if is_tag(tag, "img") && form.files.len().max(form.pictures.len()) < MOST {
                let kept = |name: &&str| name.len() < LONGEST;
                let read = |name: &str| decoded(name).into_owned();
                let file = attribute(tag, "src").and_then(|src| src.rsplit('/').next());
                form.files.extend(file.filter(kept).map(read));
                form.pictures
                    .extend(attribute(tag, "alt").filter(kept).map(read));
            }
            if form.forwards.is_none() && is_tag(tag, "meta") {
                form.forwards = forwards(tag);
            }
            script |= is_tag(tag, "script");
        }
        form.secret = fields.secret || fields.letter_boxes >= CODE_BOXES;
        form.password = fields.password;
        form.only_script = script && !inputs;
        form
    }
}

/// Where a page sends the visitor on its own, before they could read it.
fn forwards(meta: &str) -> Option<String> {
    let refreshes = |kind: &str| kind.trim().eq_ignore_ascii_case("refresh");
    attribute(meta, "http-equiv").filter(|kind| refreshes(kind))?;
    let content = decoded(attribute(meta, "content")?).into_owned();
    Some(REFRESH.captures(&content)?[1].to_owned())
}

impl Fields {
    fn of(html: &str) -> Self {
        let mut fields = Self::default();
        for part in parts(html) {
            let Part::Tag(tag) = part else {
                continue;
            };
            if is_tag(tag, "input") || is_tag(tag, "textarea") {
                fields.add(tag);
            }
        }
        fields
    }

    fn add(&mut self, tag: &str) {
        const TELLING: [&str; 5] = ["name", "id", "placeholder", "aria-label", "autocomplete"];
        const TICKED_OR_HIDDEN: [&str; 8] = [
            "hidden", "submit", "button", "image", "reset", "checkbox", "radio", "search",
        ];
        let mut kind = None;
        let mut names = String::new();
        let mut one_letter = false;
        for found in ATTRIBUTE.captures_iter(tag) {
            let is = |name: &&str| found[1].eq_ignore_ascii_case(name);
            let Some(value) = found.iter().skip(2).flatten().next() else {
                continue;
            };
            if is(&"type") {
                kind.get_or_insert(value.as_str());
            } else if is(&"maxlength") {
                one_letter = value.as_str().trim() == "1";
            } else if TELLING.iter().any(is) {
                names.push('\n');
                add_words(&decoded(value.as_str()), &mut names);
            }
        }
        let kind = kind.unwrap_or("text").trim();
        let is = |names: &[&str]| names.iter().any(|name| kind.eq_ignore_ascii_case(name));
        if is(&TICKED_OR_HIDDEN) {
            return;
        }
        let names = ORDINARY_FIELD.replace_all(&names, " ");
        self.asking |= is(&["password", "file"]) || ASKING_FIELD.is_match(&names);
        self.secret |= SECRET_FIELD.is_match(&names);
        self.password |= is(&["password"]) || PASSWORD_FIELD.is_match(&names);
        self.letter_boxes += usize::from(one_letter);
        self.any |= !is(&["email"]) && !SEARCH_OR_NEWS.is_match(&names);
    }
}

/// Splits names like "cardNumber" and "card-number" into lowercase words.
fn add_words(name: &str, words: &mut String) {
    let mut small = false;
    for c in name.chars() {
        if small && c.is_uppercase() {
            words.push(' ');
        }
        small = c.is_lowercase();
        // The signs in Khmer letters aren't letters themselves.
        if c.is_alphanumeric() || matches!(c, '\u{1780}'..='\u{17D3}') {
            words.extend(c.to_lowercase());
        } else {
            words.push(' ');
        }
    }
}

/// Whether the words tell the reader to pay, or to give a card or bank account, with an amount in
/// the same sentence or a form to fill in. It only decides whether the model sees the page.
fn wants_money(text: &str, form: bool) -> bool {
    let text = text::Normalized::new(text).spaced;
    let text = NOT_ASKED.replace_all(&text, "x");
    text::SENTENCE.find_iter(&text).any(|sentence| {
        let sentence = sentence.as_str();
        PAY.is_match(sentence) && (form || AMOUNT.is_match(sentence))
    })
}

/// Where a page's plain link to a program goes, at a site the bot doesn't know, and which kind it
/// is if that shows. One that shows it comes before one that only has `download`.
pub(super) fn offered_program(html: &str, mut page: Url) -> Option<Offer> {
    // Only an empty link would need them, and each link copies the page's address.
    page.set_query(None);
    page.set_fragment(None);
    let links = tags(html, "a").filter_map(|tag| Some((tag, attribute(tag, "href")?)));
    let mut offers = links.take(MAX_PAGE_LINKS).filter_map(|(tag, href)| {
        let to = page.join(decoded(href).trim()).ok()?;
        let kind = match link::program_in_path(&to) {
            Some(kind) => Some(kind),
            None => saved_kind(tag, &to)?,
        };
        link::is_followable(&to).then_some((to, kind))
    });
    let first = offers.next()?;
    if first.1.is_some() {
        return Some(first);
    }
    Some(offers.find(|(_, kind)| kind.is_some()).unwrap_or(first))
}

/// The kind of program a link with `download` saves, or `Some(None)` when it could be one. Many
/// save a picture or a PDF.
fn saved_kind(tag: &str, to: &Url) -> Option<Option<FileKind>> {
    let named = attribute(tag, "download").map(decoded);
    let bare = ATTRIBUTE.replace_all(tag, " ");
    let mut words = bare.split(|c: char| c.is_whitespace() || matches!(c, '/' | '>' | '='));
    if named.is_none() && !words.any(|word| word.eq_ignore_ascii_case("download")) {
        return None;
    }
    let kind = named.and_then(|name| file::kind_from_name(&name));
    let kind = kind.or_else(|| file::kind_from_name(&link::name_in_path(to)));
    kind.is_none_or(file::is_program).then_some(kind)
}

fn decoded(text: &str) -> Cow<'_, str> {
    ENTITY.replace_all(text, |entity: &Captures| {
        let code = |name, radix| u32::from_str_radix(entity.name(name)?.as_str(), radix).ok();
        code("dec", 10)
            .or_else(|| code("hex", 16))
            .and_then(char::from_u32)
            .or_else(|| named(entity.name("name")?.as_str()))
            .map_or_else(|| entity[0].to_owned(), String::from)
    })
}

fn named(entity: &str) -> Option<char> {
    Some(match entity {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "lsquo" => '‘',
        "rsquo" => '’',
        "ldquo" => '“',
        "rdquo" => '”',
        "ndash" => '–',
        "mdash" => '—',
        "hellip" => '…',
        "bull" => '•',
        "middot" => '·',
        "copy" => '©',
        "euro" => '€',
        "dollar" => '$',
        "commat" => '@',
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use futures::future::BoxFuture;

    use super::*;
    use crate::analyzers::Subject;
    use crate::analyzers::llm::{Classification, Confidence, ScamCategory};
    use crate::verdict::{self, Level};

    const UPLOAD: &str = r#"<input type="file" name="papers">"#;
    const HIRED: &str = "Congratulations, you are hired at Acme! Send us your papers today";

    fn text(html: &str) -> Option<String> {
        PageText::read(html).0.map(|page| page.text)
    }

    #[test]
    fn a_page_offers_only_a_plain_link_to_a_program_elsewhere() {
        let page = Url::parse("https://evil.example/tax/index.html").unwrap();
        let offered =
            |html: &str| offered_program(html, page.clone()).map(|(to, _)| to.to_string());
        for (html, to) in [
            (
                r#"<a href="app.apk">Get</a>"#,
                "https://evil.example/tax/app.apk",
            ),
            (
                "<A class=x HREF=/a/Setup.EXE?v=1&amp;k=2>",
                "https://evil.example/a/Setup.EXE?v=1&k=2",
            ),
            (
                "<a href='//cdn.example/app.xapk'>",
                "https://cdn.example/app.xapk",
            ),
            (
                "<a href='/get?id=1' download>",
                "https://evil.example/get?id=1",
            ),
            ("<a download=tax.apk href=/get>", "https://evil.example/get"),
            (
                "<a href='https://play.google.com/x.apk'><a href=b.apk>",
                "https://evil.example/tax/b.apk",
            ),
        ] {
            assert_eq!(offered(html).as_deref(), Some(to), "{html}");
        }
        let decoy = "<a href=/menu download>Menu</a><a href=app.apk>";
        let offer = offered_program(decoy, page.clone());
        let apk = page.join("app.apk").unwrap();
        assert_eq!(offer, Some((apk, Some(FileKind::AndroidApp))));
        for html in [
            "<a href=/about>About</a>",
            "<a href=/download>Download</a>",
            "<a href=menu.pdf download>",
            "<a href=/get download='photo.jpg'>",
            "<a data-href=app.apk>",
            "<!-- <a href=app.apk> --><script>'<a href=app.apk>'</script>",
            "<a href='https://github.com/a/b/app.apk'>",
            "<a href='https://apps.apple.com/app.apk' download>",
            "<a href='https://me:pass@evil.example/app.apk'>",
            "<a href='http://192.168.1.1/app.apk'>",
            "<a href='http://[::1]/app.apk'>",
            "<a href='javascript:get(\"app.apk\")' download>",
            "<a href='data:application/octet-stream,app.apk' download>",
            "<a href='intent://x/app.apk'>",
            "<button onclick=\"location='app.apk'\">",
        ] {
            assert_eq!(offered(html), None, "{html}");
        }
    }

    #[test]
    fn a_page_is_its_titles_description_and_visible_words() {
        let page = format!(
            r#"<html><head><title>Acme &amp; Co</title>
            <meta property="og:title" content="Acme's jobs"><meta name=viewport content="width=1">
            <meta content='You&rsquo;re hired' name="Description">
            <meta property="og:description" content="You&rsquo;re hired">
            <style>p {{ color: red }}</style></head><body><!-- <p>old</p> -->
            <script>if (1 < 2) document.write("<p>secret</p>")</script>
            <noscript>Turn JavaScript on</noscript>
            <p title="a > b">ផ្ញើ&nbsp;&#6050;&#x178F;្ត   papers</p>
            <p>&amp;lt;{HIRED}</p>{UPLOAD}<script>var cut = "off"#
        );
        assert_eq!(
            text(&page).unwrap(),
            format!("Acme & Co\nAcme's jobs\nYou’re hired\nផ្ញើ អត្ត papers\n&lt;{HIRED}")
        );
    }

    #[test]
    fn long_khmer_pages_are_cut_between_letters() {
        let page = format!("{UPLOAD}<p>{}</p>", "ស្ដ្រី".repeat(2_000));
        let text = text(&page).unwrap();
        assert_eq!(text.chars().count(), 4_000);
        let (start, end) = text.split_once('\n').unwrap();
        assert!("ស្ដ្រី".repeat(2_000).starts_with(start));
        assert!("ស្ដ្រី".repeat(2_000).ends_with(end));
    }

    #[test]
    fn a_description_alone_is_enough_when_long_enough() {
        let page = |description: &str| {
            text(&format!(
                r#"<meta name="description" content="{description}"><div id="root"></div>"#
            ))
        };
        let ask = "Pay 10,000 riel to verify your bank account and get your first salary";
        assert_eq!(page(ask).as_deref(), Some(ask));
        assert_eq!(page("Pay to verify your account"), None);
    }

    #[test]
    fn only_pages_that_ask_for_something_are_read() {
        let with = |field: &str| text(&format!("<p>{HIRED}</p>{field}")).is_some();
        for field in [
            UPLOAD,
            "<input type=password>",
            "<INPUT class='a > b' TYPE='File'>",
            "<input/type=file>",
        ] {
            assert!(with(field), "{field}");
        }
        for field in [
            "",
            r#"<input type="tel" name="phone">"#,
            r#"<input name="customer_phone" placeholder="លេខទូរស័ព្ទ">"#,
            r#"<input name="file">"#,
            r#"<input-hint type="file">"#,
            r#"<input type="email" name="email">"#,
            r#"<script>form = '<input type="file">'</script>"#,
            r#"<!-- <input type="file"> -->"#,
        ] {
            assert!(!with(field), "{field}");
        }
    }

    #[test]
    fn markup_that_browsers_look_past_hides_nothing() {
        let page = format!("<p>{HIRED}</p>{UPLOAD}");
        for trick in [
            "<!-->",
            "<!--->",
            "<!-- a --!>",
            "<script-x></script-x>",
            "<style-x></style-x>",
            "<title-x></title-x>",
            "<script>1</script foo>",
            "<script>1</script/>",
            "<style>a{}</style foo='1'>",
            "<noscript>no</noscript foo>",
        ] {
            assert_eq!(
                text(&format!("{trick}{page}")).as_deref(),
                Some(HIRED),
                "{trick}"
            );
        }
        for hidden in ["<!-- > ", "<script/>", "<SCRIPT\nsrc=x>", "<style>"] {
            assert_eq!(text(&format!("{hidden}{page}")), None, "{hidden}");
        }
    }

    struct Cites(Vec<Signal>, Confidence);

    impl Classifier for Cites {
        fn classify<'a>(
            &'a self,
            _text: &'a str,
            _found: &'a [Signal],
        ) -> BoxFuture<'a, anyhow::Result<Classification>> {
            let answer = Classification {
                category: ScamCategory::Job,
                confidence: self.1,
                cited: self.0.clone(),
                intent: None,
                kind: None,
            };
            Box::pin(async move { Ok(answer) })
        }
    }

    /// What a link that already showed `before` has after its page is judged.
    async fn judged(html: &str, before: &[Signal], model: Cites) -> (Vec<Signal>, Level) {
        let mut check = Check {
            subject: Subject::Text,
            signals: before.to_vec(),
        };
        let page = PageText::read(html).0.unwrap();
        judge(&mut check, page, &model, Duration::from_secs(1)).await;
        let level = verdict::decide(&check);
        (check.signals, level)
    }

    const NEWS: &str = "<title>Police warn of fake bank calls</title><p>Callers say an account is \
        locked, then ask you to send the OTP code, police said on Monday</p>";
    const GUESS: Signal = Signal::Model {
        category: ScamCategory::Job,
        cited: false,
    };

    #[tokio::test]
    async fn a_guess_about_a_page_is_never_high_risk() {
        assert!(text::check(NEWS).signals.contains(&Signal::OtpRequest));
        for before in [vec![], vec![Signal::NewDomain], vec![Signal::TemporarySite]] {
            let (signals, level) = judged(NEWS, &before, Cites(vec![], Confidence::High)).await;
            assert_eq!(signals, [before, vec![GUESS]].concat());
            assert_eq!(level, Level::Suspicious);
        }
    }

    #[tokio::test]
    async fn citing_what_is_no_ask_counts_as_a_guess() {
        let page = format!(
            "<p>Like and follow channels, earn $5 per task at Acme, join us today</p>{UPLOAD}"
        );
        assert_eq!(text::check(&page).signals, [Signal::JobBait]);
        for before in [Signal::NewDomain, Signal::TemporarySite] {
            let cites = Cites(vec![Signal::JobBait], Confidence::High);
            let (signals, level) = judged(&page, &[before], cites).await;
            assert_eq!(signals, [before, GUESS]);
            assert_eq!(level, Level::Suspicious);
            let unsure = Cites(vec![Signal::JobBait], Confidence::Medium);
            assert_eq!(judged(&page, &[before], unsure).await.0, [before]);
        }
    }

    #[tokio::test]
    async fn a_cited_ask_is_high_risk_only_when_the_link_looks_bad_too() {
        const CITED: Signal = Signal::Model {
            category: ScamCategory::Job,
            cited: true,
        };
        for confidence in [Confidence::High, Confidence::Medium] {
            for before in [vec![], vec![Signal::PasswordPage]] {
                let cites = Cites(vec![Signal::OtpRequest], confidence);
                let (signals, level) = judged(NEWS, &before, cites).await;
                assert_eq!(signals, [before, vec![GUESS]].concat());
                assert_eq!(level, Level::Suspicious);
            }
            let cites = Cites(vec![Signal::OtpRequest], confidence);
            let (signals, level) = judged(NEWS, &[Signal::NewDomain], cites).await;
            assert_eq!(signals, [Signal::NewDomain, CITED, Signal::OtpRequest]);
            assert_eq!(level, Level::HighRisk);
        }
    }

    #[tokio::test]
    async fn honest_pages_that_quote_or_ask_are_suspicious_at_most() {
        for (page, ask) in [
            (NEWS, Signal::OtpRequest),
            (
                "<p>How the loan scam works. They say your loan is approved, but you must pay an \
                 insurance fee first before you receive the money. Then they vanish.</p>",
                Signal::UpfrontFee,
            ),
            (
                "<p>Apply for a loan online. Send a photo of your ID card and a selfie, and our \
                 officer will call you to visit a branch.</p>",
                Signal::IdPhotoRequest,
            ),
        ] {
            assert!(text::check(page).signals.contains(&ask), "{page}");
            let (_, level) = judged(page, &[], Cites(vec![ask], Confidence::High)).await;
            assert_eq!(level, Level::Suspicious, "{page}");
        }
    }

    #[test]
    fn pages_that_want_money_or_a_card_are_given_to_the_model() {
        let form = "<form><input name=address></form>";
        for (words, fields) in [
            (
                "Your parcel is waiting. Pay a small fee of $1.20 with your card so we can send it again.",
                "<input name=card placeholder='Card number'><input name=cvv placeholder=CVV>",
            ),
            (
                "ដាក់ប្រាក់ ១០០ ដុល្លារ ទទួលបាន ១៥០ ដុល្លារក្នុង ៣ ថ្ងៃ។ ផ្ទេរប្រាក់ទៅគណនីខាងក្រោម \
                 រួចបញ្ចូលលេខគណនីធនាគាររបស់អ្នក ដើម្បីដកប្រាក់។",
                "<input name=account>",
            ),
            (
                "You won an iPhone 17! Transfer $9 within 10 minutes and write your address here to receive the prize.",
                form,
            ),
            // By the words alone.
            (
                "The box is at our depot. To have it today, pay $2 by the button below.",
                "",
            ),
            (
                "Scan the code and transfer 40,000 riel, then come back to this page for your ticket.",
                "",
            ),
            (
                "Your fine for speeding is open. Please pay the 80,000 riel before Friday to stay out of court.",
                "",
            ),
            (
                "Double your savings in a week with us: deposit $50 now and watch it grow every day.",
                "",
            ),
            (
                "Last step before your loan arrives today. Send $15 to the account of our manager.",
                "",
            ),
            (
                "កញ្ចប់របស់អ្នកមកដល់ហើយ។ សូមបង់ថ្លៃដឹក ៥០០០ រៀល តាមគណនីខាងក្រោម ដើម្បីទទួលវា",
                "",
            ),
            ("សូមវេរលុយ ២០ ដុល្លារមុនម៉ោង ៥ ល្ងាច ដើម្បីរក្សាទុកកន្លែងធ្វើការរបស់អ្នក", ""),
            (
                "Power stops at six tonight. Settle the bill of $42 by the code below to keep it on.",
                "",
            ),
            ("លោកអ្នកឈ្នះម៉ូតូមួយគ្រឿង។ សូមផ្ញើថ្លៃដឹកជញ្ជូន ១៥ ដុល្លារ មុនថ្ងៃសុក្រ", ""),
            // With somewhere to type.
            (
                "We kept your winnings safe for you. Pay the delivery cost and tell us where you live.",
                form,
            ),
            (
                "Refunds for the power cut are ready. Enter your bank account and we send it tonight.",
                form,
            ),
            (
                "ប្រាក់ជំនួយសម្រាប់គ្រួសាររបស់អ្នករួចរាល់ហើយ។ សូមបញ្ចូលលេខគណនីធនាគាររបស់អ្នក",
                form,
            ),
            ("សូមផ្ទេរប្រាក់ថ្លៃសេវាសិន រួចសរសេរអាសយដ្ឋានរបស់អ្នកនៅទីនេះ", form),
        ] {
            let html = format!("<title>Welcome</title><p>{words}</p>{fields}");
            assert!(text(&html).is_some(), "{words}");
        }
        let quiet = "<p>Thank you for coming back to us. One more step and all of it is done.</p>";
        for field in [
            "<input name=card>",
            "<input name=ccnumber>",
            "<input name=cc-number>",
            "<input id=cardNumber>",
            "<input id=txtCVV2>",
            "<input name=card_cvc>",
            "<input aria-label='Security code'>",
            "<input placeholder='Your PIN'>",
            "<input type=tel name=pinCode>",
            "<input name=otp>",
            "<input placeholder='MM / YY'>",
            "<input name=sms_code>",
            "<input placeholder='Code from the SMS'>",
            "<input name=bank_account>",
            "<input name=accountNo>",
            "<input autocomplete='billing cc-csc'>",
            "<input autocomplete=one-time-code>",
            "<input placeholder='&#x179B;&#x17C1;&#x1781;&#x1780;&#x17B6;&#x178F;'>",
            "<input placeholder='លេខកូដ ៦ ខ្ទង់'>",
            "<textarea placeholder='លេខគណនីធនាគារ'></textarea>",
        ] {
            assert!(text(&format!("{quiet}{field}")).is_some(), "{field}");
        }
        assert!(text(&format!("{quiet}{form}")).is_none());
    }

    #[test]
    fn honest_pages_that_want_nothing_stay_unread() {
        let form = "<form><input name=name><input name=phone></form>";
        for (words, fields) in [
            (
                "Fish amok $4.50. Lok lak $5. Iced coffee $1.50. Please pay at our counter before you leave.",
                "",
            ),
            (
                "Phone cover $3. Charger $5. Screen repair $25. Open every day from 8 to 6 on Street 271.",
                "",
            ),
            (
                "Silk scarves from $22, handmade in Takeo. You can pay by card or with your bank app.",
                "",
            ),
            ("អាម៉ុក ១៥០០០ រៀល ឡុកឡាក់ ១៨០០០ រៀល។ បង់ប្រាក់នៅបញ្ជរ។ អរគុណច្រើន", ""),
            (
                "Millers pay $290 for a tonne of rice this week, more than at any time last year.",
                "",
            ),
            (
                "Police say the pair told victims to transfer $200 to receive a car they never saw.",
                "",
            ),
            (
                "The men told people to pay at once for goods that never came, and then left the town.",
                "<input type=email name=email><input type=search name=q><input type=hidden name=card>",
            ),
            ("ជនសង្ស័យបានប្រាប់ជនរងគ្រោះឱ្យផ្ទេរប្រាក់ ២០០ ដុល្លារ ដើម្បីទទួលរង្វាន់", ""),
            (
                "Leave your name and we call you back. There is nothing to pay for the first visit.",
                form,
            ),
            (
                "សូមចុះឈ្មោះ និងលេខទូរស័ព្ទ ដើម្បីយើងរៀបចំម៉ោងជូន។ មិនមានការបង់ប្រាក់អ្វីទេ។",
                form,
            ),
            (
                "The course takes twelve weeks and costs $60. Leave your name and we call you.",
                form,
            ),
            (
                "We never ask you to pay before the loan. Do not transfer money to anyone who calls you.",
                form,
            ),
            (
                "Please pay attention to the road signs near the school in the morning. Thank you.",
                form,
            ),
            (
                "Order your cake for the weekend and we keep it ready for you at the shop.",
                "<input name=promo_code><input name=zipCode><input placeholder='Gift card'><input name=pinned>",
            ),
        ] {
            let html = format!("<title>Welcome</title><p>{words}</p>{fields}");
            assert!(text(&html).is_none(), "{words}");
        }
    }

    #[test]
    fn a_card_field_adds_nothing_to_a_links_risk() {
        let html = "<title>Shop</title><p>Pay $5 now to have it today</p><input name=card><input name=cvv>";
        assert_eq!(link::html_signals(html), []);
        assert!(
            PageText::read(html)
                .0
                .is_none_or(|page| page.asks.is_empty())
        );
    }

    #[test]
    fn what_a_page_may_ask_for_can_be_cited() {
        for signal in ASKS {
            assert!(signal.rule_name().is_some(), "{signal:?}");
        }
    }

    /// The slowest pages found so far, each of 512 KB.
    fn worst_pages() -> Vec<(&'static str, String)> {
        const SIZE: usize = 512 * 1024;
        let filled = |with: &str| with.repeat(SIZE / with.len());
        let after = |start: &str, with: &str| start.to_owned() + &filled(with);
        vec![
            ("empty links", filled("<a href=\"\">")),
            ("links to programs", filled("<a href=/a.apk>")),
            ("downloads", filled("<a href=a download=a.txt>")),
            ("open quotes", filled("<a \">\"")),
            ("open quotes 2", filled("<a '>'")),
            ("scripts without end", filled("<script><style></style>")),
            ("titles without end", filled("<title><title")),
            ("one long tag", after("<a ", "a a= b='")),
            ("entities", filled("&#1;&amp;")),
            ("metas", filled("<meta property=\"og:title\" ")),
            ("metas 2", filled("<meta content=\"")),
            ("open angle", filled("<")),
            ("keys", after("robot ", "win+r ")),
            ("keys words", after("robot ", "windows key + r ")),
            ("copied", after("robot ", "clipboard.writeText")),
            ("copied 2", after("robot ", "powershell execCommand")),
            ("copied 3", after("robot ", "powershell ")),
            ("copied 4", after("robot ", "execCommand ")),
            ("inputs", filled("<input ")),
            ("one long input", after("<input ", "name=a id=b ")),
            (
                "named inputs",
                filled("<input name=a-b_c placeholder='&#1;'>"),
            ),
            ("payments", filled("pay $1, then transfer ")),
            ("payments 2", filled("សូមផ្ទេរប្រាក់ ")),
            ("asks", filled("send me the OTP code now $5 ")),
            ("comments", filled("<!-- -->")),
            ("lines", filled("a\n")),
            ("blocks", filled("</p")),
        ]
    }

    #[test]
    fn hostile_pages_are_read_in_one_pass() {
        let page = Url::parse("http://evil.example/a?b=c").unwrap();
        for (name, html) in worst_pages() {
            let started = std::time::Instant::now();
            PageText::read(&html);
            offered_program(&html, page.clone());
            link::html_signals(&html);
            assert!(started.elapsed().as_secs() < 20, "{name}");
        }
    }

    #[test]
    fn only_so_many_links_of_a_page_are_looked_at() {
        let page = Url::parse("http://evil.example/").unwrap();
        let offered = |before: usize| {
            let html = "<a href=/about>".repeat(before) + "<a href=/a.apk>";
            offered_program(&html, page.clone())
        };
        assert!(offered(MAX_PAGE_LINKS - 1).is_some());
        assert!(offered(MAX_PAGE_LINKS).is_none());
    }

    #[test]
    fn a_page_that_copies_a_command_is_found_as_before() {
        let pasted = |script: &str| {
            let html = format!("<p>I am not a robot</p><script>{script}</script>");
            link::html_signals(&html).contains(&Signal::PasteCommand)
        };
        let apart = |n: usize| " ".repeat(n);
        assert!(pasted("navigator.clipboard.writeText('PowerShell -enc')"));
        assert!(pasted("x = 'mshta http://a'; document.execCommand('copy')"));
        assert!(pasted(&format!("execCommand{}cmd /c", apart(2_000))));
        assert!(pasted(&format!(
            "execCommand{}curl",
            "ក".repeat(1_999) + " "
        )));
        assert!(!pasted(&format!("execCommand{}cmd /c", apart(2_001))));
        assert!(!pasted("curl http://a; execCommand('copy')"));
        assert!(!pasted("powershellish; execCommand('copy')"));
        assert!(!pasted("execCommand('copy')"));
    }

    #[test]
    fn stray_marks_hide_nothing_of_a_page() {
        const ASK: &str = "Your account is locked. Send me the OTP code now to keep your money.";
        let steps =
            "<h1>Verify you are human</h1>Press <b>Win</b> + <b>R</b>, then <b>Ctrl</b> + <b>V</b>";
        let page = format!("<p>{ASK}</p><input type=password>{steps}");
        for (before, after) in [
            ("", ""),
            ("<p '>", "<p '>"),
            ("<p class=a'>", "<p class=a'>"),
            ("<br\">", "<br\">"),
            ("</i '>", "</i '>"),
            ("<!it's>", "<!it's>"),
            ("<!doctype html '>", "<br '>"),
            ("<p ='>", "<p ='>"),
            ("<p a=\"b>", ""),
            ("<script>var a=1</script >", ""),
            ("<script>var a=1</script\n>", ""),
            ("<!-- <script> -->", ""),
            ("<!--<style>-->", ""),
            ("<!--><script></script>", ""),
            ("<script-x>", ""),
            ("<style-guide>", "</style-guide>"),
            ("<title><script></title>", ""),
            ("<title>x</title >", ""),
            ("<textarea><script></textarea>", ""),
            ("<p title='<style>'>", ""),
            ("<p title = \"<!--\">", ""),
        ] {
            let html = format!("{before}{page}{after}");
            let read = text(&html).unwrap_or_default();
            assert!(read.contains(ASK), "{before}: {read}");
            assert!(Fields::of(&html).asking, "{before}");
            let signals = link::html_signals(&html);
            assert!(signals.contains(&Signal::PasteCommand), "{before}");
        }
    }

    #[test]
    fn nothing_before_a_page_hides_its_name_or_its_words() {
        const ASK: &str = "Your account is locked. Send me the OTP code now to keep your money.";
        let page = format!("<title>ABA Bank login</title><p>{ASK}</p><input type=password>");
        for before in [
            "",
            "<iframe><!--</iframe>",
            "<iframe><style></iframe>",
            "<xmp><!--</xmp>",
            "<noembed><script></noembed>",
            "<noframes><style></noframes>",
            "<p></p title=\"><style>\">",
            "<p></p title='><!--'>",
            "<svg><style></svg>",
            "<svg><style/></svg>",
            "<svg><script/></svg>",
            "<svg><textarea></svg>",
            "<svg><title></svg>",
            "<svg><svg></svg><style></svg>",
            "<svg/>",
            "<math><style></math>",
            "<svg><![CDATA[><style>]]></svg>",
            "<sty\0le>",
        ] {
            let html = format!("{before}{page}");
            let read = text(&html).unwrap_or_default();
            assert!(read.contains(ASK), "{before}: {read}");
            assert!(Fields::of(&html).asking, "{before}");
            let check = Check {
                subject: Subject::Text,
                signals: link::html_signals(&html),
            };
            assert!(
                check.signals.contains(&Signal::BrandClaim("ABA")),
                "{before}"
            );
            assert_eq!(verdict::decide(&check), Level::Suspicious, "{before}");
        }
        // The rest of this one is a comment, and its name still counts.
        let hidden = format!("<!-- {page}");
        assert!(link::html_signals(&hidden).contains(&Signal::BrandClaim("ABA")));
    }

    #[test]
    fn only_words_on_the_screen_are_read() {
        for (html, words) in [
            ("<svg><title>Icon</title><style>.a{}</style></svg>b", "b"),
            ("<svg><text>A</text></svg>b", "A b"),
            ("<svg><![CDATA[A > B]]></svg>c", "A > B c"),
            ("<iframe>old browser</iframe>b", "b"),
            ("<xmp><b></xmp>c", "<b> c"),
            ("a</p b='>'>c", "a c"),
            ("a</ '>c", "a c"),
            ("O\0TP", "OTP"),
        ] {
            let read = shown(html).1;
            let read = read.split_whitespace().collect::<Vec<_>>().join(" ");
            assert_eq!(read, words, "{html}");
        }
    }

    #[test]
    fn what_a_browser_hides_is_not_read() {
        for hidden in [
            "<!-- x > {} -->",
            "<!-- {} --!>",
            "<script>'{}'</script>",
            "<SCRIPT src=a>{}</script-x></Script>",
            "<style>{}</style >",
            "<noscript>{}</noscript>",
            "<p title='>{}'>",
            "<p title = \">{}\" id=a>",
            "<script>{}",
            "<!-- {}",
        ] {
            let html = format!("<p>before</p>{}", hidden.replace("{}", "Hidden"));
            let (_, shown) = shown(&html);
            assert_eq!(shown.trim(), "before", "{hidden}");
        }
        let (title, body) = shown("<title>A <b> &amp; B</title>c<title>d</title>");
        assert_eq!((title, body.trim()), (Some("A <b> &amp; B"), "c"));
    }

    #[test]
    fn a_tag_ends_outside_its_quotes() {
        let shown = |html: &str| shown(html).1;
        assert_eq!(shown("a<b title='x>y'>c</b>d < e<3"), "a c d < e<3");
        assert_eq!(shown("a<b title='x>y"), "a y");
        assert_eq!(shown("a<b"), "a ");
        assert_eq!(shown("ក<!doctype \"'\">ខ<?x>គ<"), "ក ខ គ<");
        assert_eq!(shown(""), "");
    }

    #[test]
    #[ignore = "a measurement"]
    fn measure_the_worst_pages() {
        let page = Url::parse("http://evil.example/a?b=c").unwrap();
        for (name, html) in worst_pages() {
            let time = |work: &dyn Fn()| {
                let started = std::time::Instant::now();
                work();
                started.elapsed().as_millis()
            };
            let text = time(&|| drop(PageText::read(&html)));
            let offers = time(&|| drop(offered_program(&html, page.clone())));
            let parse = time(&|| drop(link::html_signals(&html)));
            eprintln!("{name:22} text {text:6} ms, offers {offers:6} ms, parse {parse:6} ms");
        }
    }
}
