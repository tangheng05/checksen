use std::borrow::Cow;
use std::sync::LazyLock;
use std::time::Duration;

use regex::{Captures, Regex};

use super::llm::{self, Classifier};
use super::{Check, Signal, text};

/// Rule signals that mean a page wants a code, password, money, ID papers or remote access.
pub const ASKS: [Signal; 9] = [
    Signal::OtpRequest,
    Signal::UpfrontFee,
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

/// A page that got cut off can end inside any of these.
static UNSEEN: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"<!--.*?(?:-->|\z)|<script\b.*?(?:</script\s*>|\z)|<style\b.*?(?:</style\s*>|\z)",
        r"|<noscript\b.*?(?:</noscript\s*>|\z)",
    ))
});
static TITLE: LazyLock<Regex> = LazyLock::new(|| compile(r"<title\b[^>]*>(.*?)(?:</title\s*>|\z)"));
static TAG: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"<[a-z/!?](?:"[^"]*"|'[^']*'|[^'">])*>|<[a-z/!?][^>]*(?:>|\z)"#));
static ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"([a-z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#));
static ENTITY: LazyLock<Regex> =
    LazyLock::new(|| compile(r"&(?:#(?P<dec>\d{1,7})|#x(?P<hex>[0-9a-f]{1,6})|(?P<name>[a-z]+));"));
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?:^|[^a-z])(?:tele)?phone(?:$|[^a-z]|num|no)|(?:^|[^a-z])tel(?:$|[^a-z])",
        r"|(?:^|[^a-z])mobile.?(?:num|no)|ទូរស័ព្ទ|ទូរសព្ទ",
    ))
});

fn compile(pattern: &str) -> Regex {
    Regex::new(&format!("(?is){pattern}")).expect("valid regex")
}

/// What a page that asks for something says, for the model to judge once. Never kept, and without
/// `Debug` so it can't be logged.
pub struct PageText {
    text: String,
    found: Vec<Signal>,
}

impl PageText {
    /// `None` for a page with too few words, or one that asks for nothing and so can't count.
    pub fn read(html: &str) -> Option<Self> {
        let html = UNSEEN.replace_all(html, " ");
        let text = words(&html);
        if text.chars().filter(|c| c.is_alphabetic()).count() < MIN_LETTERS {
            return None;
        }
        let found = text::check(&text).signals;
        let asks = found.iter().any(|signal| ASKS.contains(signal)) || has_asking_field(&html);
        asks.then_some(Self { text, found })
    }
}

/// Adds what the page shows to its link's check, only when the model calls it a scam.
pub async fn judge(
    check: &mut Check,
    page: PageText,
    classifier: &dyn Classifier,
    timeout: Duration,
) {
    let PageText { text, found } = page;
    let Ok((Some(model), _)) = llm::ask(&text, &found, classifier, timeout).await else {
        return;
    };
    check.signals.push(model);
    let asked = found.into_iter().filter(|signal| ASKS.contains(signal));
    check.signals.extend(asked);
}

/// The titles and descriptions, then the visible words. Pages built with JavaScript often have
/// only the first.
fn words(html: &str) -> String {
    let title = TITLE.captures(html).map(|found| found[1].to_owned());
    let mut parts: Vec<String> = Vec::new();
    let described = ["og:title", "description", "og:description"].map(|name| meta(html, name));
    let body = TITLE.replace_all(html, " ");
    let body = TAG.replace_all(&body, " ").into_owned();
    for part in std::iter::once(title)
        .chain(described)
        .flatten()
        .chain([body])
    {
        let part = decoded(&part);
        let part = part.split_whitespace().collect::<Vec<_>>().join(" ");
        if !part.is_empty() && !parts.contains(&part) {
            parts.push(part);
        }
    }
    parts.join("\n").chars().take(MAX_CHARS).collect()
}

fn tags<'a>(html: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    TAG.find_iter(html)
        .map(|tag| tag.as_str())
        .filter(move |tag| {
            tag.get(1..=name.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(name))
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

/// A field for a password, a file or a phone number.
fn has_asking_field(html: &str) -> bool {
    tags(html, "input").any(|tag| {
        let kind = attribute(tag, "type")
            .unwrap_or("text")
            .to_ascii_lowercase();
        match kind.as_str() {
            "password" | "file" | "tel" => true,
            "text" | "number" => ["name", "id", "placeholder", "aria-label", "autocomplete"]
                .iter()
                .filter_map(|key| attribute(tag, key))
                .any(|label| PHONE.is_match(label)),
            _ => false,
        }
    })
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
    use super::*;

    const UPLOAD: &str = r#"<input type="file" name="papers">"#;
    const HIRED: &str = "Congratulations, you are hired at Acme! Send us your papers today";

    fn text(html: &str) -> Option<String> {
        PageText::read(html).map(|page| page.text)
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
            format!("Acme & Co\nAcme's jobs\nYou’re hired\nផ្ញើ អត្ត papers &lt;{HIRED}")
        );
    }

    #[test]
    fn long_khmer_pages_are_cut_between_letters() {
        let page = format!("{UPLOAD}<p>{}</p>", "ស្ដ្រី".repeat(2_000));
        let text = text(&page).unwrap();
        assert_eq!(text.chars().count(), 4_000);
        assert!("ស្ដ្រី".repeat(2_000).starts_with(&text));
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
            "<INPUT class='a > b' TYPE='tel'>",
            r#"<input name="customer_phone">"#,
            r#"<input type="text" placeholder="លេខទូរស័ព្ទ">"#,
            r#"<input placeholder="Phone number *">"#,
        ] {
            assert!(with(field), "{field}");
        }
        for field in [
            "",
            r#"<input type="hidden" name="phone">"#,
            r#"<input type="search" placeholder="Search by phone">"#,
            r#"<input placeholder="Find headphones">"#,
            r#"<input name="hotel">"#,
            r#"<input type="email" name="email">"#,
            r#"<script>form = '<input type="file">'</script>"#,
            r#"<!-- <input type="file"> -->"#,
        ] {
            assert!(!with(field), "{field}");
        }
    }

    #[test]
    fn what_a_page_may_ask_for_can_be_cited() {
        for signal in ASKS {
            assert!(signal.rule_name().is_some(), "{signal:?}");
        }
    }
}
