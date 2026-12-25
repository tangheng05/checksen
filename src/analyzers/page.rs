use std::borrow::Cow;
use std::sync::LazyLock;
use std::time::Duration;

use regex::{Captures, Regex};

use url::Url;

use super::llm::{self, Classifier};
use super::{Check, Signal, file, link, text};

/// Rule signals that mean a page wants a code, password, money, ID papers or remote access.
pub const ASKS: [Signal; 10] = [
    Signal::OtpRequest,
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
/// The weight one of the link's own signals needs before its page, or its message, can add to it.
pub(super) const LINK_LOOKS_BAD: f32 = 0.4;

/// A page that got cut off can end inside any of these.
static UNSEEN: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"<!--(?:-?>|.*?(?:--!?>|\z))|<script[\s/>].*?(?:</script(?:[\s/][^>]*)?>|\z)",
        r"|<style[\s/>].*?(?:</style(?:[\s/][^>]*)?>|\z)",
        r"|<noscript[\s/>].*?(?:</noscript(?:[\s/][^>]*)?>|\z)",
    ))
});
static TITLE: LazyLock<Regex> =
    LazyLock::new(|| compile(r"<title(?:[\s/][^>]*)?>(.*?)(?:</title(?:[\s/][^>]*)?>|\z)"));
static TAG: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"<[a-z/!?](?:"[^"]*"|'[^']*'|[^'">])*>|<[a-z/!?][^>]*(?:>|\z)"#));
/// Where a line ends on screen, so a menu isn't read as part of the sentence after it.
static BLOCK: LazyLock<Regex> =
    LazyLock::new(|| compile(r"</(?:p|div|nav|li|h[1-6]|td|tr|form|header|footer|section)\s*>"));
static ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"([a-z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#));
static ENTITY: LazyLock<Regex> =
    LazyLock::new(|| compile(r"&(?:#(?P<dec>\d{1,7})|#x(?P<hex>[0-9a-f]{1,6})|(?P<name>[a-z]+));"));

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
        let html = UNSEEN.replace_all(html, " ");
        let (text, all) = words(&html);
        if text.chars().filter(|c| c.is_alphabetic()).count() < MIN_LETTERS {
            return (None, all);
        }
        // "News" in a menu clears nothing here, as the model sees the page before it counts.
        let asking = text::asks_whatever_clears_it(&text, &ASKS) || has_asking_field(&html);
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
    let title = TITLE.captures(html).map(|found| found[1].to_owned());
    let mut parts: Vec<String> = Vec::new();
    let described = ["og:title", "description", "og:description"].map(|name| meta(html, name));
    let body = TITLE.replace_all(html, " ");
    let body = BLOCK.replace_all(&body, "\n");
    let body = TAG.replace_all(&body, " ").into_owned();
    for part in std::iter::once(title)
        .chain(described)
        .flatten()
        .chain([body])
    {
        let part = decoded(&part);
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

fn tags<'a>(html: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    TAG.find_iter(html)
        .map(|tag| tag.as_str())
        .filter(move |tag| {
            let start = tag.get(1..=name.len());
            let ends =
                |rest: &str| rest.starts_with(['/', '>']) || rest.starts_with(char::is_whitespace);
            start.is_some_and(|start| start.eq_ignore_ascii_case(name))
                && tag.get(name.len() + 1..).is_some_and(ends)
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

/// A field for a password, a file, a code or a card number. Honest order and booking forms want a phone number too.
fn has_asking_field(html: &str) -> bool {
    tags(html, "input").any(|tag| {
        let is = |name, asking: [&str; 2]| {
            attribute(tag, name).is_some_and(|value| {
                let mut words = value.split_whitespace();
                words.any(|word| {
                    asking
                        .iter()
                        .any(|asking| word.eq_ignore_ascii_case(asking))
                })
            })
        };
        is("type", ["password", "file"]) || is("autocomplete", ["one-time-code", "cc-number"])
    })
}

/// Where the first plain link to a program at a site the bot doesn't know goes.
pub(super) fn offered_program(html: &str, page: &Url) -> Option<Url> {
    let html = UNSEEN.replace_all(html, " ");
    tags(&html, "a").find_map(|tag| {
        let to = page.join(decoded(attribute(tag, "href")?).trim()).ok()?;
        let offers = link::program_in_path(&to).is_some() || saves_program(tag, &to);
        Some(to).filter(|to| offers && link::is_followable(to))
    })
}

/// Whether a link with `download` could save a program. Many save a picture or a PDF.
fn saves_program(tag: &str, to: &Url) -> bool {
    let named = attribute(tag, "download").map(decoded);
    let bare = ATTRIBUTE.replace_all(tag, " ");
    let mut words = bare.split(|c: char| c.is_whitespace() || matches!(c, '/' | '>' | '='));
    if named.is_none() && !words.any(|word| word.eq_ignore_ascii_case("download")) {
        return false;
    }
    let kind = named.and_then(|name| file::kind_from_name(&name));
    kind.or_else(|| file::kind_from_name(&link::name_in_path(to)))
        .is_none_or(file::is_program)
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
        let offered = |html: &str| offered_program(html, &page).map(String::from);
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
    fn what_a_page_may_ask_for_can_be_cited() {
        for signal in ASKS {
            assert!(signal.rule_name().is_some(), "{signal:?}");
        }
    }
}
