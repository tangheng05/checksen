//! Apps and programs behind the links people ask about: read into memory, checked like a file
//! sent to the bot, and dropped. Never run, saved or named in a log.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use moka::ops::compute::Op;
use moka::sync::Cache;
use tokio::sync::{OnceCell, Semaphore};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;
use url::Url;

use checksen::analyzers::Check;
use checksen::analyzers::file::Unread;
use checksen::analyzers::link::{Download, LinkChecker, Program};

use crate::guard::{Guard, PROGRAM_BYTES};

const AT_ONCE: usize = 2;
/// Files in memory, on their way or waiting to be looked into.
const IN_MEMORY: usize = 4;
const KEPT: Duration = Duration::from_secs(10 * 60);

pub struct Limits {
    pub bytes: u32,
    /// For all the waiting before a download.
    pub turn: Duration,
    /// For the whole download.
    pub time: Duration,
    /// How long people wait before they see the link's own result.
    pub patience: Duration,
    /// For everything, where only one answer can be shown.
    pub one_answer: Duration,
    /// How long what was found is kept, and that a download failed.
    pub kept: Duration,
    pub failure_kept: Duration,
}

pub struct Programs {
    pub limits: Limits,
    places: Semaphore,
    room: Semaphore,
    found: Cache<u64, Arc<OnceCell<Found>>>,
    stopping: CancellationToken,
}

#[derive(Clone)]
pub struct Found {
    /// `None` when there was no program to be had.
    pub checks: Option<Arc<Vec<Check>>>,
    until: Instant,
}

/// A program someone asked about, and what is needed to get it.
pub struct Ask<'a> {
    /// The link as it was sent.
    pub link: Url,
    pub program: Program,
    pub chat: u64,
    pub asker: u64,
    /// The biggest file this server checks.
    pub max_file_bytes: u32,
    pub links: &'a LinkChecker,
    pub guard: &'a Guard,
}

impl Default for Programs {
    fn default() -> Self {
        Self {
            limits: Limits {
                bytes: PROGRAM_BYTES,
                turn: Duration::from_secs(20),
                time: Duration::from_secs(20),
                patience: Duration::from_secs(3),
                one_answer: Duration::from_secs(8),
                kept: KEPT,
                failure_kept: Duration::from_secs(60),
            },
            places: Semaphore::new(AT_ONCE),
            room: Semaphore::new(IN_MEMORY),
            found: Cache::builder()
                .max_capacity(1_000)
                .time_to_live(KEPT)
                .build(),
            stopping: CancellationToken::new(),
        }
    }
}

impl Programs {
    /// Lets go of every download, so the answers waiting for one are sent before the bot stops.
    pub fn stop(&self) {
        self.stopping.cancel();
    }

    /// What `inspect` finds in the program, once for everyone who asks about the same link.
    /// `None` leaves the link's own result: over a limit, or stopping.
    pub async fn check(
        &self,
        ask: Ask<'_>,
        inspect: impl AsyncFnOnce(Download) -> (Vec<Check>, bool),
    ) -> Option<Found> {
        let key = ask.guard.key(("program", ask.link.as_str()));
        let old =
            |cell: &OnceCell<Found>| cell.get().is_some_and(|had| had.until <= Instant::now());
        let entry = self.found.entry(key);
        let found = entry
            .and_compute_with(|cell| match cell {
                Some(cell) if !old(cell.value()) => Op::Nop,
                _ => Op::Put(Arc::default()),
            })
            .into_entry()?
            .into_value();
        let turn_by = Instant::now() + self.limits.turn;
        let look = found.get_or_try_init(|| self.look(ask, turn_by, inspect));
        tokio::select! {
            biased;
            () = self.stopping.cancelled() => None,
            found = look => found.ok().cloned(),
        }
    }

    /// An error is a limit of the one who asked, so the next one may still try.
    async fn look(
        &self,
        ask: Ask<'_>,
        turn_by: Instant,
        inspect: impl AsyncFnOnce(Download) -> (Vec<Check>, bool),
    ) -> Result<Found, ()> {
        // One at a time for each chat and each person, so nobody's links take both places.
        // Always the person's turn first: no chat waits for it, and nobody waits in a circle.
        let asker = ask.guard.turn(("a download for", ask.asker));
        let _asker = timeout_at(turn_by, asker).await.map_err(drop)?;
        let chat = ask.guard.turn(("a download in", ask.chat));
        let _chat = timeout_at(turn_by, chat).await.map_err(drop)?;
        // Held to the end, so no more than these files are in memory.
        let room = timeout_at(turn_by, self.room.acquire()).await;
        let _room = room.map_err(drop)?.map_err(drop)?;
        let place = timeout_at(turn_by, self.places.acquire()).await;
        let place = place.map_err(drop)?.map_err(drop)?;
        let most = self.limits.bytes.min(ask.max_file_bytes);
        let allowed = ask.guard.allow_program(ask.asker, most.into()).ok_or(())?;
        let (time, received) = (self.limits.time, &allowed.received);
        let file = ask
            .links
            .download(ask.program, most as usize, time, received)
            .await;
        drop((allowed, place));
        let Some(file) = file else {
            return Ok(self.found(None, false));
        };
        let failed = matches!(file.bytes, Err(Unread::DownloadFailed));
        let unread = file.bytes.is_err();
        // A file that breaks a parser must not take the link's result with it.
        let inspected = AssertUnwindSafe(inspect(file)).catch_unwind().await;
        Ok(match inspected {
            Ok((checks, complete)) => self.found(Some(checks), !failed && (complete || unread)),
            Err(_) => self.found(None, true),
        })
    }

    /// `lasting` when nothing failed, so another try would show the same.
    fn found(&self, checks: Option<Vec<Check>>, lasting: bool) -> Found {
        let kept = match lasting {
            true => self.limits.kept,
            false => self.limits.failure_kept,
        };
        Found {
            checks: checks.map(Arc::new),
            until: Instant::now() + kept,
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::borrow::Cow;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::future::{BoxFuture, join_all};
    use reqwest::dns::{Addrs, Name, Resolve, Resolving};
    use serde_json::{Value, json};
    use teloxide::prelude::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use checksen::analyzers::link::Visit;
    use checksen::analyzers::llm::{Media, Transcriber};
    use checksen::analyzers::{Signal, Subject};
    use checksen::verdict::{self, Lang};

    use super::*;
    use crate::bot::{self, Services};
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};

    /// Finds every name on this computer.
    struct Here;

    impl Resolve for Here {
        fn resolve(&self, _: Name) -> Resolving {
            let here = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            Box::pin(async move { Ok(Box::new(std::iter::once(here)) as Addrs) })
        }
    }

    /// Bytes to send, each after a wait in milliseconds.
    type Parts = Vec<(u64, Cow<'static, [u8]>)>;

    #[derive(Clone, Default)]
    pub struct Site {
        port: u16,
        /// The paths read as files; opening a link asks for a page.
        downloads: Arc<Mutex<Vec<String>>>,
        now: Arc<AtomicUsize>,
        at_most: Arc<AtomicUsize>,
    }

    impl Site {
        pub fn url(&self, path: &str) -> String {
            format!("http://app.example:{}{path}", self.port)
        }

        pub fn downloads(&self) -> Vec<String> {
            self.downloads.lock().unwrap().clone()
        }
    }

    pub async fn site(answer: impl Fn(&str) -> Parts + Send + Sync + 'static) -> Site {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site = Site {
            port: server.local_addr().unwrap().port(),
            ..Site::default()
        };
        let (at, answer) = (site.clone(), Arc::new(answer));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = server.accept().await {
                let (at, answer) = (at.clone(), answer.clone());
                tokio::spawn(async move {
                    let mut request = [0; 4096];
                    let read = socket.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..read]).into_owned();
                    let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
                    let file = request.starts_with("GET") && !request.contains("text/html");
                    let mut parts = answer(&path);
                    if file {
                        at.downloads.lock().unwrap().push(path.clone());
                        let now = at.now.fetch_add(1, Ordering::SeqCst) + 1;
                        at.at_most.fetch_max(now, Ordering::SeqCst);
                    } else if !path.starts_with("/held") {
                        // Who opens a link only sees how the answer starts.
                        parts.iter_mut().for_each(|(wait, _)| *wait = 0);
                    }
                    for (wait, part) in parts {
                        tokio::time::sleep(Duration::from_millis(wait)).await;
                        if socket.write_all(&part).await.is_err() {
                            break;
                        }
                    }
                    if file {
                        at.now.fetch_sub(1, Ordering::SeqCst);
                    }
                });
            }
        });
        site
    }

    pub fn http(status: &str, headers: &str, body: &[u8]) -> Parts {
        let head = format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n");
        vec![(0, [head.as_bytes(), body].concat().into())]
    }

    fn page(html: &str) -> Parts {
        http("200 OK", "Content-Type: text/html\r\n", html.as_bytes())
    }

    fn to(location: &str) -> Parts {
        http("302 Found", &format!("Location: {location}\r\n"), b"")
    }

    pub const APK: &str = "Content-Type: application/vnd.android.package-archive\r\n";

    /// A made-up app that only lists these permissions.
    pub fn app(permissions: &[&str]) -> Vec<u8> {
        let mut texts = Vec::new();
        let mut offsets = Vec::new();
        for name in permissions {
            offsets.extend((texts.len() as u32).to_le_bytes());
            texts.extend((name.len() as u16).to_le_bytes());
            texts.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
            texts.extend([0, 0]);
        }
        let start = 28 + offsets.len() as u32;
        let size = start + texts.len() as u32;
        let count = permissions.len() as u32;
        let words = [0x001c_0001, size, count, 0, 0, start, 0];
        let head = [0x0008_0003, size + 8].into_iter().chain(words);
        let manifest: Vec<u8> = head.flat_map(u32::to_le_bytes).collect();
        let manifest = [manifest, offsets, texts].concat();
        bot::tests::zipped(&[("AndroidManifest.xml", &manifest)])
    }

    pub fn trojan() -> Vec<u8> {
        app(&[
            "android.permission.READ_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
        ])
    }

    pub fn services() -> Services {
        Services {
            links: Arc::new(LinkChecker::with_resolver_for_tests(Here).unwrap()),
            max_file_bytes: 150 * 1024 * 1024,
            ..bot::tests::services()
        }
    }

    fn quick(time: u64, patience: u64) -> Programs {
        let mut programs = Programs::default();
        programs.limits.turn = Duration::from_millis(time);
        programs.limits.time = Duration::from_millis(time);
        programs.limits.patience = Duration::from_millis(patience);
        programs
    }

    /// Someone sending `text`, which is all one link, in their own chat or a group.
    pub fn sent(id: i64, chat: i64, person: u64, text: &str) -> Value {
        let kind = if chat < 0 { "group" } else { "private" };
        json!({
            "message_id": id, "date": 0, "text": text,
            "entities": [{"type": "url", "offset": 0, "length": text.len()}],
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": "Dara"},
            "from": {"id": person, "is_bot": false, "first_name": "Dara"},
        })
    }

    fn update(message: Value) -> Update {
        read(&json!({"update_id": 1, "message": message}))
    }

    pub async fn stand_in() -> (Bot, Calls) {
        telegram(|method, body| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "sendMessage" | "editMessageText" => {
                ok(sent(77, body["chat_id"].as_i64().unwrap(), 1, "sent"))
            }
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        })
        .await
    }

    /// Refuses what is too long for a message, as Telegram does, and what `refused` says.
    async fn strict(refused: impl Fn(&str, &str) -> bool + Send + Sync + 'static) -> (Bot, Calls) {
        telegram(move |method, body| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "sendMessage" | "editMessageText"
                if verdict::fits(body["text"].as_str().unwrap())
                    && !refused(method, body["text"].as_str().unwrap()) =>
            {
                ok(sent(77, body["chat_id"].as_i64().unwrap(), 1, "sent"))
            }
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        })
        .await
    }

    /// A payment code whose payee takes up much of a reply.
    fn payment(n: usize) -> String {
        let tag = |id: &str, value: &str| format!("{id}{:02}{value}", value.len());
        let dots = |length: usize| "a.".repeat(length / 2) + "a";
        let account = tag("00", &format!("{}@aba{n}", dots(24))) + &tag("02", &dots(40));
        let fields = [
            ("00", "01"),
            ("01", "11"),
            ("29", &account),
            ("52", "5999"),
            ("53", "116"),
            ("58", "KH"),
            ("59", &dots(98)),
            ("60", &dots(98)),
        ];
        let body = fields.map(|(id, value)| tag(id, value)).concat() + "6304";
        let crc = body.bytes().fold(0xffff_u16, |crc, byte| {
            (0..8).fold(crc ^ u16::from(byte) << 8, |crc, _| {
                crc << 1 ^ if crc & 0x8000 == 0 { 0 } else { 0x1021 }
            })
        });
        format!("{body}{crc:04X}")
    }

    /// A document with `links` to lookalikes, and a payment code for each of `payees`.
    fn full_pdf(links: usize, payees: usize) -> Vec<u8> {
        let long = |c: char| String::from(c).repeat(60);
        let mut pdf = b"%PDF-1.7\n".to_vec();
        for c in ('d'..).take(links) {
            let host = [long(c), long(c), long(c)].join(".");
            let link = format!("1 0 obj << /URI (https://ababank-login.{host}.top/x) >> endobj\n");
            pdf.extend(link.into_bytes());
        }
        for n in 0..payees {
            let png = khqr_core::to_png(&payment(n), 900).unwrap();
            let gray = image::load_from_memory(&png).unwrap().into_luma8();
            let (width, height) = gray.dimensions();
            let head = format!(
                "4 0 obj<</Subtype/Image/Width {width}/Height {height}/BitsPerComponent 8\
                 /ColorSpace/DeviceGray>>stream\n"
            );
            pdf.extend([head.as_bytes(), gray.as_raw(), b"\nendstream endobj\n"].concat());
        }
        pdf
    }

    /// Every text shown, oldest first.
    pub fn shown(calls: &Calls) -> Vec<String> {
        let texts = |method| {
            let calls = calls.of(method).into_iter();
            calls.map(|body| body["text"].as_str().unwrap().to_owned())
        };
        texts("sendMessage")
            .chain(texts("editMessageText"))
            .collect()
    }

    /// What one person is shown for a link in their own chat.
    async fn answers(link: &str, services: Services) -> Vec<String> {
        services.guard.language(7, Some(Lang::En));
        let (bot, calls) = stand_in().await;
        let message = update(sent(1, 7, 7, link));
        dispatch(&bot, &Arc::new(services), vec![message]).await;
        shown(&calls)
    }

    async fn answer(link: &str, services: Services) -> String {
        answers(link, services).await.pop().expect("an answer")
    }

    const NOT_INSIDE: &str = "look inside";
    const APP_MISSING: &str = "I couldn't check the app itself.";

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trojan_behind_a_link_is_found_however_it_is_reached() {
        let site = site(|path| match path {
            "/direct" => http("200 OK", APK, &trojan()),
            "/once" => to("/twice"),
            "/twice" => to("/ABA%20Mobile.apk"),
            "/ABA%20Mobile.apk" => http("200 OK", "Content-Type: text/plain\r\n", &trojan()),
            "/named" => http(
                "200 OK",
                "Content-Disposition: attachment; filename=\"tax.apk\"\r\n",
                &trojan(),
            ),
            "/page" => page("<h1>Our app</h1><a href='/direct' download>Download</a>"),
            "/nested.xapk" => {
                let nested = bot::tests::zipped(&[("base.apk", &trojan())]);
                http("200 OK", APK, &nested)
            }
            _ => http("404 Not Found", "", b""),
        })
        .await;
        for path in ["/direct", "/once", "/named", "/page", "/nested.xapk"] {
            let before = site.downloads().len();
            let text = answer(&site.url(path), services()).await;
            assert!(text.starts_with("<b>🔴"), "{path}: {text}");
            assert!(text.contains("SMS"), "{path}: {text}");
            if path != "/page" {
                assert!(text.contains("This link downloads"), "{path}: {text}");
            }
            assert_eq!(site.downloads().len(), before + 1, "{path}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_harmless_app_or_a_bomb_leaves_the_links_warning() {
        let zeros = vec![0; 80 * 1024 * 1024];
        let bomb = [("AndroidManifest.xml", &zeros[..]), ("x.apk", &zeros[..])];
        let bomb = bot::tests::zipped(&bomb);
        let site = site(move |path| match path {
            "/game.apk" => http("200 OK", APK, &app(&["android.permission.INTERNET"])),
            "/bomb.apk" => http("200 OK", APK, &bomb),
            "/gone.apk" => http("404 Not Found", "", b""),
            "/page.apk" => page("<!DOCTYPE html><h1>Our app</h1>"),
            _ => page("<h1>Our garden</h1><a href=/about>About</a>"),
        })
        .await;
        for path in ["/game.apk", "/bomb.apk", "/gone.apk", "/page.apk"] {
            let text = answer(&site.url(path), services()).await;
            assert!(text.starts_with("<b>🟠"), "{path}: {text}");
            assert!(text.contains("This link downloads"), "{path}: {text}");
            assert!(!text.contains(NOT_INSIDE), "{path}: {text}");
        }
        let before = site.downloads().len();
        answer(&site.url("/none"), services()).await;
        assert_eq!(site.downloads().len(), before);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_page_whose_app_cannot_be_had_keeps_a_warning() {
        let stall = |start| [http("200 OK", APK, start), vec![(60_000, Cow::default())]].concat();
        let site = site(move |path| match path {
            "/gone" => page("<h1>Our garden</h1><a href=/gone.apk>App</a>"),
            "/refused" => page("<h1>Our garden</h1><a href=/refused.apk>App</a>"),
            "/webpage" => page("<h1>Our garden</h1><a href=/webpage.apk>App</a>"),
            "/stall" => page("<h1>Our garden</h1><a href=/stall.apk>App</a>"),
            "/refused.apk" => http("403 Forbidden", "", b""),
            "/webpage.apk" => page("<!DOCTYPE html><h1>Our app</h1>"),
            "/stall.apk" => stall(b"PK"),
            // Nothing says this one is a program.
            "/unknown" => page("<h1>Our garden</h1><a href=/gone download>Menu</a>"),
            _ => http("404 Not Found", "", b""),
        })
        .await;
        for path in [
            "/gone", "/refused", "/webpage", "/stall", "/over", "/unknown",
        ] {
            let mut services = services();
            services.programs = quick(700, 60_000);
            let link = match path {
                "/over" => {
                    services.programs.stop();
                    site.url("/gone")
                }
                _ => site.url(path),
            };
            let text = answer(&link, services).await;
            let unknown = path == "/unknown";
            let mark = if unknown { "⚪" } else { "🟠" };
            assert!(text.starts_with(&format!("<b>{mark}")), "{path}: {text}");
            assert_eq!(
                text.contains("couldn't check the app itself"),
                !unknown,
                "{path}: {text}"
            );
            assert_eq!(
                text.contains("This link downloads"),
                !unknown,
                "{path}: {text}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_page_is_as_bad_as_the_app_link_on_it() {
        let site = site(|path| match path.split_once("?p=") {
            Some((_, port)) => page(&format!(
                "<h1>Our garden</h1><a href='//ababank-login.example:{port}/x.apk'>App</a>"
            )),
            None => http("200 OK", APK, &app(&["android.permission.INTERNET"])),
        })
        .await;
        for stopped in [false, true] {
            let services = services();
            if stopped {
                services.programs.stop();
            }
            let text = answer(&site.url(&format!("/?p={}", site.port)), services).await;
            assert!(text.starts_with("<b>🔴"), "{text}");
            assert!(text.contains("looks like ABA"), "{text}");
            assert!(text.contains("ababank-login[.]example"), "{text}");
            assert!(!text.contains("inside the file"), "{text}");
            assert!(!text.contains("send it to me"), "{text}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_app_link_on_every_page_of_a_message_is_judged() {
        let site = site(|path| match path.split_once("?p=") {
            Some((_, port)) => page(&format!("<a href='//ababank-login.example:{port}/x.apk'>")),
            None => page("<a href=/game.apk>App</a>"),
        })
        .await;
        let links = [
            site.url("/"),
            format!("http://other.example:{0}/?p={0}", site.port),
        ];
        let mut message = sent(1, 7, 7, &links.join(" "));
        let url = |offset: usize, link: &str| json!({"type": "url", "offset": offset, "length": link.len()});
        message["entities"] = json!([url(0, &links[0]), url(links[0].len() + 1, &links[1])]);
        let services = services();
        services.guard.language(7, Some(Lang::En));
        let (bot, calls) = stand_in().await;
        dispatch(&bot, &Arc::new(services), vec![update(message)]).await;
        let text = shown(&calls).pop().unwrap();
        assert!(text.contains("looks like ABA"), "{text}");
        assert_eq!(site.downloads(), ["/game.apk"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_app_a_page_offers_is_not_called_a_file_someone_sent() {
        let site = site(|path| match path {
            "/named" => page("<h1>Our garden</h1><a href=/game.apk>App</a>"),
            "/unnamed" => page("<h1>Our garden</h1><a href=/get download>App</a>"),
            "/decoy" => page("<a href=/menu download>Menu</a><a href=/game.apk>App</a>"),
            "/menu" => {
                let zip = bot::tests::zipped(&[("menu.txt", b"rice")]);
                http("200 OK", "Content-Type: application/zip\r\n", &zip)
            }
            _ => http("200 OK", APK, &app(&["android.permission.INTERNET"])),
        })
        .await;
        for path in ["/named", "/unnamed", "/decoy"] {
            let text = answer(&site.url(path), services()).await;
            assert!(text.starts_with("<b>🟠"), "{path}: {text}");
            let first = text.lines().nth(1).unwrap();
            assert!(first.starts_with("This link downloads"), "{path}: {text}");
            assert!(
                !text.contains("couldn't check the app itself"),
                "{path}: {text}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_too_big_or_too_slow_is_one_the_bot_could_not_look_inside() {
        let site = site(|path| match path {
            "/big.apk" => {
                let mut big = trojan();
                big.resize(61 * 1024 * 1024, 0);
                http("200 OK", APK, &big)
            }
            "/packed.apk" => {
                let headers = "Content-Type: application/vnd.android.package-archive\r\n\
                               Content-Encoding: gzip\r\n";
                http("200 OK", headers, b"\x1f\x8b\x08")
            }
            _ => [
                http("200 OK", APK, b"PK\x03\x04"),
                vec![(60_000, Cow::default())],
            ]
            .concat(),
        })
        .await;
        for (path, says) in [
            ("/big.apk", "over 60 MB"),
            ("/packed.apk", "download failed"),
            ("/stall.apk", "download failed"),
        ] {
            let mut services = services();
            if path == "/stall.apk" {
                services.programs = quick(600, 60_000);
            }
            let text = answer(&site.url(path), services).await;
            assert!(text.starts_with("<b>🟠"), "{path}: {text}");
            assert!(
                text.contains(NOT_INSIDE) && text.contains(says),
                "{path}: {text}"
            );
        }
        // This server's own limit is lower.
        let mut services = services();
        services.max_file_bytes = 20 * 1024 * 1024;
        let text = answer(&site.url("/big.apk"), services).await;
        assert!(text.contains("over 20 MB"), "{text}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_download_shows_the_links_result_first_and_only_gets_stricter() {
        let site = site(|path| {
            let trojan = trojan();
            let (start, rest) = trojan.split_at(9);
            let wait = if path == "/slow.apk" { 1_000 } else { 60_000 };
            [
                http("200 OK", APK, start),
                vec![(wait, rest.to_vec().into())],
            ]
            .concat()
        })
        .await;
        for (path, last) in [("/slow.apk", "🔴"), ("/stall.apk", "🟠")] {
            let services = Services {
                programs: quick(2_500, 200),
                ..services()
            };
            let shown = answers(&site.url(path), services).await;
            assert_eq!(shown.len(), 2, "{path}: {shown:?}");
            assert!(shown[0].starts_with("<b>🟠"), "{path}: {shown:?}");
            assert!(shown[0].ends_with("⏳ Download the file…"), "{shown:?}");
            assert!(shown[1].starts_with(&format!("<b>{last}")), "{shown:?}");
            assert!(!shown[1].contains('⏳'), "{path}: {shown:?}");
        }
    }

    /// Hears nothing, and counts how often it was asked.
    #[derive(Default)]
    struct Asked(AtomicUsize);

    impl Transcriber for Asked {
        fn transcribe<'a>(
            &'a self,
            _: &'a [u8],
            _: Media,
        ) -> BoxFuture<'a, anyhow::Result<Option<String>>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(None) })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_picture_named_like_an_app_never_goes_to_the_ai() {
        let site = site(|_| http("200 OK", APK, b"\x89PNG\r\n\x1a\n not a real one")).await;
        let mut services = services();
        let asked = Arc::new(Asked::default());
        services.transcriber = Some(asked.clone());
        let text = answer(&site.url("/a.apk"), services).await;
        assert!(text.starts_with("<b>🟠"), "{text}");
        assert_eq!(site.downloads().len(), 1);
        assert_eq!(asked.0.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_people_who_ask_get_a_download() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let link = site.url("/a.apk");
        let (bot, calls) = stand_in().await;
        let services = Arc::new(services());
        services.protected.set(
            ChatId(-5),
            Some(crate::protect::Choice {
                delete: false,
                ai: false,
            }),
        );

        // A protected group's own check, and an edit.
        let quiet = sent(1, -5, 8, &link);
        let mut edit = quiet.clone();
        edit["edit_date"] = 1.into();
        let edited = read(&json!({"update_id": 2, "edited_message": edit}));
        dispatch(&bot, &services, vec![update(quiet), edited]).await;
        assert!(!shown(&calls).iter().any(|text| text.contains("🔴")));
        // Someone's private chats.
        let private = serde_json::from_value(sent(2, 9, 9, &link)).unwrap();
        bot::check_private(&bot, &private, 7, Lang::En, &services).await;
        // Inline mode.
        let query = json!({"id": "q", "from": {"id": 7, "is_bot": false, "first_name": "Sok"},
                           "query": link, "offset": ""});
        dispatch(
            &bot,
            &services,
            vec![read(&json!({"update_id": 3, "inline_query": query}))],
        )
        .await;
        assert_eq!(calls.of("answerInlineQuery").len(), 1);
        assert_eq!(site.downloads(), Vec::<String>::new());

        // The same link once someone asks, by a tag in the group too.
        let mut asks = sent(4, -5, 8, "@CheckSen_bot");
        asks["entities"][0]["type"] = "mention".into();
        asks["reply_to_message"] = sent(1, -5, 8, &link);
        dispatch(&bot, &services, vec![update(asks)]).await;
        assert_eq!(site.downloads().len(), 1);
        assert!(shown(&calls).pop().unwrap().starts_with("<b>🔴"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn links_in_files_and_qr_codes_download_nothing() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let link = site.url("/a.apk");
        let folder = crate::downloads::tests::folder("behind");
        let qr = khqr_core::to_png(&link, 400).unwrap();
        let pdf = format!("%PDF-1.7 << /URI ({link}) >>").into_bytes();
        for (kind, bytes) in [("photo", qr), ("document", pdf)] {
            let path = folder.join(kind);
            std::fs::write(&path, &bytes).unwrap();
            let (bot, calls) = telegram(move |method, body| match method {
                "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
                "getFile" => ok(json!({"file_id": "f", "file_unique_id": "f",
                    "file_size": 900, "file_path": path})),
                "sendMessage" | "editMessageText" => {
                    ok(sent(77, body["chat_id"].as_i64().unwrap(), 1, "sent"))
                }
                _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
            })
            .await;
            let mut services = services();
            services.downloads = crate::downloads::Downloads::new(true);
            let message = sent_file(kind, "");
            dispatch(&bot, &Arc::new(services), vec![update(message)]).await;
            let last = shown(&calls).pop().unwrap();
            assert!(last.contains("app[.]example"), "{kind}: {last}");
            assert_eq!(site.downloads(), Vec::<String>::new(), "{kind}");
        }
    }

    /// Someone sending a file or picture, with a caption that is all one link if any.
    fn sent_file(kind: &str, caption: &str) -> Value {
        let mut message = sent(1, 7, 7, caption);
        let fields = message.as_object_mut().unwrap();
        fields.remove("text");
        let entities = fields.remove("entities").unwrap();
        if !caption.is_empty() {
            message["caption"] = caption.into();
            message["caption_entities"] = entities;
        }
        let file = json!({"file_id": "f", "file_unique_id": "f", "file_size": 900,
                          "width": 400, "height": 400, "file_name": "bill.pdf"});
        message[kind] = match kind {
            "photo" => json!([file]),
            _ => file,
        };
        message
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reply_too_long_for_a_message_loses_details_and_not_its_warning() {
        let site = site(|_| {
            let name = "Content-Disposition: attachment; filename=\"tax.exe\"\r\n";
            http("200 OK", name, &full_pdf(3, 3))
        })
        .await;
        let folder = crate::downloads::tests::folder("long");
        let path = folder.join("bill.pdf");
        // Behind a link, and sent as a file.
        for link in [Some(site.url("/tax.exe")), None] {
            std::fs::write(&path, full_pdf(3, 3)).unwrap();
            let path = path.clone();
            let (bot, calls) = telegram(move |method, body| match method {
                "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
                "getFile" => ok(json!({"file_id": "f", "file_unique_id": "f",
                    "file_size": 900, "file_path": path})),
                "sendMessage" | "editMessageText"
                    if verdict::fits(body["text"].as_str().unwrap()) =>
                {
                    ok(sent(77, 7, 1, "sent"))
                }
                _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
            })
            .await;
            let mut services = services();
            services.downloads = crate::downloads::Downloads::new(true);
            services.guard.language(7, Some(Lang::En));
            let words = "ABA Bank: your account will be locked today. Send me the OTP code now \
                         and pay the fee of $20 first to receive your prize. Install the app: ";
            let mut message = match &link {
                Some(link) => {
                    let mut message = sent(1, 7, 7, link);
                    message["text"] = format!("{words}{link}").into();
                    message["entities"][0]["offset"] = words.len().into();
                    message
                }
                None => {
                    let mut message = sent_file("document", "");
                    message["caption"] = words.into();
                    message
                }
            };
            message["forward_origin"] = json!({"type": "hidden_user", "date": 0,
                "sender_user_name": "ABA Bank Support ".repeat(3)});
            dispatch(&bot, &Arc::new(services), vec![update(message)]).await;
            let last = shown(&calls).pop().unwrap();
            assert!(last.starts_with("<b>🔴"), "{link:?}: {last}");
            assert!(verdict::fits(&last), "{link:?}: {last}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn when_the_whole_reply_is_refused_the_links_own_is_shown() {
        for patience in [100, 60_000] {
            let site = site(|_| [http("200 OK", APK, b""), vec![(400, trojan().into())]].concat());
            let site = site.await;
            let (bot, calls) = strict(|_, text| text.contains("🔓")).await;
            let services = Arc::new(Services {
                programs: quick(5_000, patience),
                ..services()
            });
            services.guard.language(7, Some(Lang::En));
            let message = update(sent(1, 7, 7, &site.url("/a.apk")));
            dispatch(&bot, &services, vec![message]).await;
            let last = match patience {
                100 => calls.of("editMessageText").pop(),
                _ => calls.of("sendMessage").pop(),
            };
            let last = last.unwrap()["text"].as_str().unwrap().to_owned();
            assert!(last.starts_with("<b>🟠"), "{last}");
            assert!(!last.contains(['⏳', '🔓']), "{last}");
            // A question about it is about what was shown.
            let remembered = services.guard.context(7).unwrap();
            let recap = remembered.recap(Lang::En);
            assert!(recap.contains("🟠"), "{recap}");
            assert_eq!(calls.of("deleteMessage").len(), 0);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_first_answer_stays_when_nothing_more_can_be_shown() {
        let site = site(|_| [http("200 OK", APK, b""), vec![(400, trojan().into())]].concat());
        let site = site.await;
        let (bot, calls) = strict(|_, text| !text.contains('⏳')).await;
        let services = Services {
            programs: quick(5_000, 100),
            ..services()
        };
        services.guard.language(7, Some(Lang::En));
        let message = update(sent(1, 7, 7, &site.url("/a.apk")));
        dispatch(&bot, &Arc::new(services), vec![message]).await;
        let first = &calls.of("sendMessage")[0]["text"];
        assert!(first.as_str().unwrap().starts_with("<b>🟠"), "{first}");
        assert_eq!(calls.of("deleteMessage").len(), 0);
        let failed = verdict::REPLY_FAILED.get(Lang::En);
        assert!(!shown(&calls).iter().any(|text| text == failed));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_payee_inside_a_download_is_not_offered_for_reporting() {
        let site = site(|_| {
            let name = "Content-Disposition: attachment; filename=\"tax.exe\"\r\n";
            http("200 OK", name, &full_pdf(0, 1))
        })
        .await;
        let link = site.url("/tax.exe");
        let folder = crate::downloads::tests::folder("payee");
        let path = folder.join("qr");
        std::fs::write(&path, khqr_core::to_png(&payment(5), 900).unwrap()).unwrap();
        let (bot, _calls) = telegram(move |method, _| match method {
            "getFile" => ok(json!({"file_id": "f", "file_unique_id": "f",
                "file_size": 900, "file_path": path})),
            _ => ok(json!(true)),
        })
        .await;
        let mut services = services();
        services.downloads = crate::downloads::Downloads::new(true);
        let own = Some(format!("{}@aba5", "a.".repeat(12) + "a"));
        for (message, account) in [
            (sent(1, 7, 7, &link), None),
            (sent_file("photo", &link), own),
        ] {
            let message: Message = serde_json::from_value(message).unwrap();
            let me = bot::tests::me();
            let reply = bot::guest_reply(&bot, &message, &me, 7, Lang::En, &services).await;
            assert!(reply.text.contains("@aba0"), "{}", reply.text);
            assert_eq!(reply.account, account);
            assert!(
                !reply
                    .reportable
                    .iter()
                    .any(|found| found.value.contains("aba0"))
            );
        }
    }

    /// What twenty people are shown last, each for their own link and all at once.
    async fn twenty_ask(
        services: &Arc<Services>,
        link: impl Fn(u64) -> String,
    ) -> Vec<(u64, String)> {
        let (bot, calls) = stand_in().await;
        let ask = |person: u64| {
            services.guard.language(person, Some(Lang::En));
            update(sent(1, person as i64, person, &link(person)))
        };
        dispatch(&bot, services, (101..=120).map(ask).collect()).await;
        let mut texts = calls.of("sendMessage");
        texts.extend(calls.of("editMessageText"));
        let last = |person: u64| {
            let body = texts.iter().rfind(|body| body["chat_id"] == person);
            (person, body.unwrap()["text"].as_str().unwrap().to_owned())
        };
        (101..=120).map(last).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn twenty_people_asking_about_one_link_share_one_download() {
        let site = site(|_| {
            let mut parts = http("200 OK", APK, &trojan());
            parts[0].0 = 300;
            parts
        })
        .await;
        let services = Arc::new(services());
        for (person, text) in twenty_ask(&services, |_| site.url("/a.apk")).await {
            assert!(text.starts_with("<b>🔴"), "{person}: {text}");
        }
        assert_eq!(site.downloads().len(), 1);
    }

    /// Twenty people with a link each to an app of this size. Returns how many had it looked into.
    async fn twenty_apps(mb: usize) -> usize {
        // What is in front of an app's zip doesn't make it another file.
        let site = site(move |_| {
            // Shared, so that only what the bot holds is measured.
            static ZEROS: [u8; 1024 * 1024] = [0; 1024 * 1024];
            let mut parts = http("200 OK", APK, b"PK\x03\x04");
            parts.extend((0..mb).map(|_| (0, Cow::Borrowed(&ZEROS[..]))));
            parts.push((0, trojan().into()));
            parts
        })
        .await;
        let services = Arc::new(Services {
            big_files: Semaphore::new(3),
            ..services()
        });
        let answers = twenty_ask(&services, |person| site.url(&format!("/{person}.apk"))).await;
        for (person, text) in &answers {
            assert!(text.contains(['🔴', '🟠']), "{person}: {text}");
        }
        assert!(site.at_most.load(Ordering::SeqCst) <= AT_ONCE);
        assert_eq!(services.programs.places.available_permits(), AT_ONCE);
        answers
            .iter()
            .filter(|(_, text)| text.contains('🔴'))
            .count()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn twenty_people_with_an_app_each_get_two_at_a_time() {
        assert!(twenty_apps(1).await >= AT_ONCE);
    }

    /// For the memory: /usr/bin/time -l (or -v), with MB=0 for what the test itself takes.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a measurement"]
    async fn measure_twenty_people_with_a_big_app_each() {
        let mb = std::env::var("MB").map_or(58, |mb| mb.parse().unwrap());
        let started = Instant::now();
        let looked = twenty_apps(mb).await;
        eprintln!("{mb} MB each: {looked} of 20 in {:?}", started.elapsed());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_person_over_the_days_limit_gets_the_links_own_result() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let services = Arc::new(services());
        services.guard.language(7, Some(Lang::En));
        let (bot, calls) = stand_in().await;
        for turn in 0..12 {
            // The first link again is no new download.
            let link = site.url(&format!("/{}.apk", if turn == 11 { 0 } else { turn }));
            dispatch(&bot, &services, vec![update(sent(turn, 7, 7, &link))]).await;
            let last = shown(&calls).pop().unwrap();
            let mark = if turn == 10 { "🟠" } else { "🔴" };
            assert!(last.starts_with(&format!("<b>{mark}")), "{turn}: {last}");
            assert!(!last.contains(NOT_INSIDE), "{turn}: {last}");
            assert_eq!(last.contains(APP_MISSING), turn == 10, "{turn}: {last}");
        }
        assert_eq!(site.downloads().len(), 10);
    }

    #[tokio::test]
    async fn a_page_that_is_slow_to_read_holds_up_nobody() {
        let slow = "លេខកូដ មនុស្សពិត win+r ".repeat(2_000);
        let read = || drop(checksen::analyzers::page::PageText::read(&slow));
        // The first time also gets the rules ready.
        read();
        let started = Instant::now();
        read();
        let reading = started.elapsed();
        let site = site(move |_| page(&slow)).await;
        let link = Url::parse(&site.url("/")).unwrap();
        let services = services();
        let done = CancellationToken::new();
        // Another task on the same and only worker, which must get its turn meanwhile.
        let ticks = tokio::spawn({
            let done = done.clone();
            async move {
                let mut late = Duration::ZERO;
                while !done.is_cancelled() {
                    let before = Instant::now();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    late = late.max(before.elapsed());
                }
                late
            }
        });
        services.links.open(link, Visit::Read).await;
        done.cancel();
        let late = ticks.await.unwrap();
        assert!(
            late < reading / 2,
            "{late:?}, and reading takes {reading:?}"
        );
    }

    #[tokio::test]
    async fn what_arrived_of_a_page_without_an_end_still_counts() {
        // Redirects use up most of the time, so the deadline comes before the client's timeout.
        let site = site(|path| {
            let next = |path| {
                let mut parts = to(path);
                parts[0].0 = 1_300;
                parts
            };
            match path {
                "/held" => next("/held/2"),
                "/held/2" => next("/held/3"),
                _ => {
                    let login = page("<title>ABA Bank login</title><input type=password>");
                    [login, vec![(60_000, Cow::default())]].concat()
                }
            }
        })
        .await;
        let link = Url::parse(&site.url("/held")).unwrap();
        let check = services().links.open(link, Visit::Asked).await.check;
        assert!(check.signals.contains(&Signal::PasswordPage), "{check:?}");
    }

    #[tokio::test]
    async fn a_late_and_slow_page_keeps_its_plain_signs() {
        let slow = "លេខកូដ មនុស្សពិត win+r ".repeat(7_000);
        let login = format!("<title>ABA Bank login</title><input type=password><p>human {slow}");
        let site = site(move |path| {
            let next = |path| {
                let mut parts = to(path);
                parts[0].0 = 1_300;
                parts
            };
            match path {
                "/held" => next("/held/2"),
                "/held/2" => next("/held/3"),
                _ => [page(&login), vec![(60_000, Cow::default())]].concat(),
            }
        })
        .await;
        let link = Url::parse(&site.url("/held")).unwrap();
        let check = services().links.open(link, Visit::Read).await.check;
        for sign in [Signal::PasswordPage, Signal::BrandClaim("ABA")] {
            assert!(check.signals.contains(&sign), "{sign:?}: {check:?}");
        }
        let unread = matches!(&check.subject, Subject::Link(link) if link.unread);
        assert!(unread, "{check:?}");
    }

    #[tokio::test]
    async fn a_download_may_take_longer_than_opening_a_link() {
        // Three seconds, and a page gets two.
        let site = site(|_| {
            let app = trojan();
            let parts = app.chunks(app.len().div_ceil(6));
            let parts = parts.map(|part| (500, part.to_vec().into()));
            http("200 OK", APK, b"").into_iter().chain(parts).collect()
        })
        .await;
        let program = Program {
            url: Url::parse(&site.url("/a.apk")).unwrap(),
            offered: false,
            kind: None,
        };
        let received = Default::default();
        let time = Duration::from_secs(30);
        let download = services()
            .links
            .download(program, 9_999, time, &received)
            .await;
        assert!(download.unwrap().bytes.is_ok());
    }

    #[tokio::test]
    async fn only_who_asks_has_a_pages_links_looked_at() {
        let site = site(|_| page("<a href=/a.apk>App</a>")).await;
        let services = services();
        for (how, offers) in [
            (Visit::Quiet, false),
            (Visit::Asked, true),
            (Visit::Read, true),
        ] {
            let link = Url::parse(&site.url("/")).unwrap();
            let visited = services.links.open(link, how).await;
            assert_eq!(visited.program.is_some(), offers);
        }
    }

    #[tokio::test]
    async fn links_on_known_sites_are_not_followed() {
        let site = site(|_| page("<a href='http://app.example/a.apk'>App</a>")).await;
        let services = services();
        for (host, offers) in [("evil.example", true), ("github.com", false)] {
            let link = Url::parse(&format!("http://{host}:{}/", site.port)).unwrap();
            let visited = services.links.open(link, Visit::Asked).await;
            assert_eq!(visited.program.is_some(), offers, "{host}");
        }
    }

    #[tokio::test]
    async fn a_very_long_address_is_judged_but_not_opened() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let site = site(move |path| {
            seen.lock().unwrap().push(path.to_owned());
            let port = path.split("p=").nth(1).unwrap_or_default();
            to(&format!(
                "http://ababank-login.example:{port}/x?{}",
                "a&".repeat(4_096)
            ))
        })
        .await;
        let link = Url::parse(&site.url(&format!("/go?p={}", site.port))).unwrap();
        let check = services().links.open(link, Visit::Asked).await.check;
        assert!(
            check.signals.contains(&Signal::Lookalike("ABA")),
            "{check:?}"
        );
        let asked = asked.lock().unwrap();
        assert!(
            asked.iter().all(|path| path.starts_with("/go")),
            "{asked:?}"
        );
    }

    async fn program(site: &Site, path: &str, services: &Services) -> Program {
        let link = Url::parse(&site.url(path)).unwrap();
        services
            .links
            .open(link, Visit::Asked)
            .await
            .program
            .unwrap()
    }

    fn ask<'a>(link: &str, chat: u64, program: Program, services: &'a Services) -> Ask<'a> {
        Ask {
            link: Url::parse(link).unwrap(),
            program,
            chat,
            asker: chat,
            max_file_bytes: 1024 * 1024,
            links: &services.links,
            guard: &services.guard,
        }
    }

    #[tokio::test]
    async fn a_chat_has_one_download_at_a_time_and_everyone_two() {
        let site = site(|_| {
            let mut parts = http("200 OK", APK, &trojan());
            parts[0].0 = 400;
            parts
        })
        .await;
        let mut services = services();
        services.programs = quick(5_000, 5_000);
        let checked = async |chat: u64, name: &str| {
            let program = program(&site, name, &services).await;
            let ask = Ask {
                asker: services.guard.key(name),
                ..ask(&site.url(name), chat, program, &services)
            };
            let done = async |_: Download| (Vec::new(), true);
            services.programs.check(ask, done).await.is_some()
        };
        let both = [checked(1, "/a.apk"), checked(1, "/b.apk")];
        assert_eq!(join_all(both).await, [true; 2]);
        assert_eq!(site.at_most.load(Ordering::SeqCst), 1);
        let more = [(2, "/c.apk"), (3, "/d.apk"), (4, "/e.apk")];
        let all = join_all(more.map(|(chat, name)| checked(chat, name))).await;
        assert_eq!(all, [true; 3]);
        assert_eq!(site.at_most.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn one_person_has_one_download_at_a_time_in_all_their_chats() {
        let site = site(|_| [http("200 OK", APK, b"PK"), vec![(300, trojan().into())]].concat());
        let site = site.await;
        let services = services();
        let checked = async |chat: u64, asker: u64, name: &str| {
            let program = program(&site, name, &services).await;
            let ask = Ask {
                asker,
                ..ask(&site.url(name), chat, program, &services)
            };
            let done = async |_: Download| (Vec::new(), true);
            services.programs.check(ask, done).await.is_some()
        };
        let both = [checked(1, 7, "/a.apk"), checked(2, 7, "/b.apk")];
        assert_eq!(join_all(both).await, [true; 2]);
        assert_eq!(site.at_most.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_limits_are_the_agreed_ones() {
        let limits = Programs::default().limits;
        assert_eq!(limits.bytes, 60 * 1024 * 1024);
        let times = [
            limits.turn,
            limits.time,
            limits.patience,
            limits.one_answer,
            limits.kept,
            limits.failure_kept,
        ];
        assert_eq!(times.map(|time| time.as_secs()), [20, 20, 3, 8, 600, 60]);
    }

    #[tokio::test]
    async fn redirects_and_the_file_share_one_deadline() {
        let site = site(|path| {
            let mut parts = match path {
                "/3.apk" => http("200 OK", APK, &trojan()),
                "/1.apk" => to("/2.apk"),
                _ => to("/3.apk"),
            };
            parts[0].0 = 200;
            parts
        })
        .await;
        let services = services();
        for (budget, had) in [(450, false), (30_000, true)] {
            let program = Program {
                url: Url::parse(&site.url("/1.apk")).unwrap(),
                offered: false,
                kind: None,
            };
            let time = Duration::from_millis(budget);
            let received = Default::default();
            let download = services.links.download(program, 9_999, time, &received);
            assert_eq!(download.await.unwrap().bytes.is_ok(), had, "{budget}");
        }
    }

    #[tokio::test]
    async fn the_wait_for_a_place_has_a_limit() {
        let site = site(|_| [http("200 OK", APK, b"PK"), vec![(60_000, Cow::default())]].concat());
        let site = site.await;
        let mut services = services();
        services.programs = quick(60_000, 60_000);
        services.programs.limits.turn = Duration::from_millis(100);
        let checked = async |chat: u64, name: &str| {
            let program = program(&site, name, &services).await;
            let ask = ask(&site.url(name), chat, program, &services);
            let done = async |_: Download| (Vec::new(), true);
            services.programs.check(ask, done).await.is_some()
        };
        let third = async {
            while site.downloads().len() < AT_ONCE {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let had = tokio::time::timeout(Duration::from_secs(5), checked(3, "/c.apk")).await;
            services.programs.stop();
            had
        };
        let (_, _, third) = tokio::join!(checked(1, "/a.apk"), checked(2, "/b.apk"), third);
        assert_eq!(third, Ok(false));
        assert_eq!(site.downloads().len(), AT_ONCE);
    }

    #[tokio::test]
    async fn a_place_is_free_once_the_bytes_are_here_but_the_room_is_not() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let services = services();
        let inside = tokio::sync::Barrier::new(IN_MEMORY + 1);
        let done = CancellationToken::new();
        let checked = async |chat: u64| {
            let name = format!("/{chat}.apk");
            let program = program(&site, &name, &services).await;
            let ask = ask(&site.url(&name), chat, program, &services);
            let wait = async |_: Download| {
                inside.wait().await;
                done.cancelled().await;
                (Vec::new(), true)
            };
            services.programs.check(ask, wait).await.is_some()
        };
        let looking = join_all((0..IN_MEMORY as u64).map(checked));
        let full = async {
            inside.wait().await;
            let free = [&services.programs.places, &services.programs.room];
            let free = free.map(Semaphore::available_permits);
            done.cancel();
            free
        };
        let both = async { tokio::join!(looking, full) };
        let (all, free) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .unwrap();
        assert_eq!(free, [AT_ONCE, 0]);
        assert!(all.into_iter().all(|had| had));
    }

    #[tokio::test]
    async fn a_failure_is_kept_for_less_time_than_a_result() {
        let site = site(|path| match path {
            "/good.apk" => http("200 OK", APK, &trojan()),
            "/cut.apk" => http("200 OK", "Content-Length: 999\r\n", b"PK"),
            _ => http("404 Not Found", "", b""),
        })
        .await;
        let mut services = services();
        services.programs.limits.failure_kept = Duration::ZERO;
        let downloads = async |services: &Services, path: &str| {
            let program = program(&site, path, services).await;
            let before = site.downloads().len();
            for person in 1..=2 {
                let ask = ask(&site.url(path), person, program.clone(), services);
                let done = async |_: Download| (Vec::new(), true);
                services.programs.check(ask, done).await.unwrap();
            }
            site.downloads().len() - before
        };
        assert_eq!(downloads(&services, "/good.apk").await, 1);
        assert_eq!(downloads(&services, "/cut.apk").await, 2);
        assert_eq!(downloads(&services, "/gone.apk").await, 2);
        services.programs.limits.kept = Duration::ZERO;
        services.programs.found.invalidate_all();
        assert_eq!(downloads(&services, "/good.apk").await, 2);
    }

    #[tokio::test]
    async fn a_failed_scan_is_tried_again_and_a_broken_parser_only_loses_the_file() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let mut services = services();
        services.programs.limits.failure_kept = Duration::ZERO;
        let had = async |path: &str, inspect: fn() -> (Vec<Check>, bool)| {
            let program = program(&site, path, &services).await;
            let ask = ask(&site.url(path), 1, program, &services);
            let inspect = async |_: Download| inspect();
            let found = services.programs.check(ask, inspect).await.unwrap();
            found.checks.is_some()
        };
        assert!(had("/a.apk", || (Vec::new(), false)).await);
        assert!(had("/a.apk", || (Vec::new(), true)).await);
        assert!(had("/a.apk", || unreachable!("kept")).await);
        assert_eq!(site.downloads().len(), 2);
        assert!(!had("/b.apk", || panic!("a crafted file")).await);
        assert!(!had("/b.apk", || unreachable!("kept")).await);
        assert_eq!(services.programs.places.available_permits(), AT_ONCE);
        assert_eq!(services.programs.room.available_permits(), IN_MEMORY);
    }

    /// Someone replying to the bot in a group with a link.
    fn asks_in_group(id: i64, chat: i64, person: u64, link: &str) -> Value {
        let mut asks = sent(id, chat, person, link);
        asks["reply_to_message"] = sent(9, chat, 1, "hi");
        asks["reply_to_message"]["from"] = serde_json::to_value(bot::tests::me().user).unwrap();
        asks
    }

    /// What is shown last under each of two messages with a link, sent right after each other.
    async fn two_links(services: Services, messages: [Value; 2]) -> [String; 2] {
        let ids = messages
            .clone()
            .map(|message| message["message_id"].clone());
        for message in &messages {
            let person = message["from"]["id"].as_u64().unwrap();
            services.guard.language(person, Some(Lang::En));
        }
        let (bot, calls) = telegram(|method, body| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "sendMessage" => {
                let id = body["reply_parameters"]["message_id"].as_i64().unwrap();
                ok(sent(100 + id, body["chat_id"].as_i64().unwrap(), 1, "sent"))
            }
            "editMessageText" => ok(sent(77, 7, 1, "sent")),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        })
        .await;
        dispatch(&bot, &Arc::new(services), messages.map(update).into()).await;
        ids.map(|id| {
            let id = id.as_i64().unwrap();
            let edits = calls.of("editMessageText").into_iter();
            let mut edits = edits.filter(|body| body["message_id"] == 100 + id);
            let sent = calls.of("sendMessage").into_iter();
            let mut sent = sent.filter(|body| body["reply_parameters"]["message_id"] == id);
            let last = edits.next_back().or_else(|| sent.next_back()).unwrap();
            last["text"].as_str().unwrap().to_owned()
        })
    }

    #[tokio::test]
    async fn waiting_for_ones_own_turn_holds_up_no_group() {
        let site = site(|path| {
            let wait = if path == "/slow.apk" { 60_000 } else { 0 };
            [http("200 OK", APK, b"PK"), vec![(wait, trojan().into())]].concat()
        })
        .await;
        let mut services = services();
        services.programs = quick(60_000, 60_000);
        let checked = async |chat: u64, asker: u64, name: &str| {
            let program = program(&site, name, &services).await;
            let ask = Ask {
                asker,
                ..ask(&site.url(name), chat, program, &services)
            };
            let done = async |_: Download| (Vec::new(), true);
            services.programs.check(ask, done).await.is_some()
        };
        let slow = checked(1, 7, "/slow.apk");
        let behind_it = checked(2, 7, "/a.apk");
        let other = async {
            while site.downloads().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let had = tokio::time::timeout(Duration::from_secs(5), checked(2, 8, "/b.apk")).await;
            services.programs.stop();
            had
        };
        let (_, _, other) = tokio::join!(slow, behind_it, other);
        assert_eq!(other, Ok(true), "someone else in the second group");
    }

    #[tokio::test]
    async fn nobody_waits_for_each_other_in_a_circle() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let mut services = services();
        services.programs = quick(60_000, 60_000);
        let program = program(&site, "/a.apk", &services).await;
        let checks = (0..40_u64).map(async |n| {
            let link = site.url(&format!("/{n}.apk"));
            let ask = Ask {
                // Under the day's ten for each person.
                asker: n % 10,
                ..ask(&link, n / 3 % 4, program.clone(), &services)
            };
            let done = async |_: Download| (Vec::new(), true);
            services.programs.check(ask, done).await.is_some()
        });
        let all = tokio::time::timeout(Duration::from_secs(30), join_all(checks)).await;
        assert_eq!(all.expect("no circle"), [true; 40]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_app_link_waits_its_turn_or_says_it_was_not_looked_into() {
        let site = site(|path| {
            let wait = if path.starts_with("/slow") {
                60_000
            } else {
                300
            };
            [http("200 OK", APK, b""), vec![(wait, trojan().into())]].concat()
        })
        .await;
        let private = |id: i64, path: &str| sent(id, 7, 7, &site.url(path));
        let group = |id: i64, path: &str| asks_in_group(id, -6, 7 + id as u64, &site.url(path));
        for [first, second] in [
            [private(1, "/a.apk"), private(2, "/b.apk")],
            [group(1, "/c.apk"), group(2, "/d.apk")],
        ] {
            for text in two_links(services(), [first, second]).await {
                assert!(text.starts_with("<b>🔴"), "{text}");
            }
        }
        let mut services = services();
        services.programs = quick(1_500, 100);
        services.programs.limits.turn = Duration::from_millis(200);
        let messages = [private(1, "/slow.apk"), private(2, "/b.apk")];
        let [_, second] = two_links(services, messages).await;
        assert!(
            second.starts_with("<b>🟠") && second.contains(APP_MISSING),
            "{second}"
        );
    }

    #[tokio::test]
    async fn the_wait_for_room_has_a_limit() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let mut services = services();
        services.programs = quick(60_000, 60_000);
        services.programs.limits.turn = Duration::from_millis(100);
        let _full = services.programs.room.acquire_many(IN_MEMORY as u32).await;
        let program = program(&site, "/a.apk", &services).await;
        let ask = ask(&site.url("/a.apk"), 1, program, &services);
        let done = async |_: Download| (Vec::new(), true);
        let checked = services.programs.check(ask, done);
        let had = tokio::time::timeout(Duration::from_secs(5), checked).await;
        assert!(had.expect("the wait has a limit").is_none());
        assert_eq!(site.downloads(), Vec::<String>::new());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_download_waits_for_a_big_files_place_only_once_it_is_here() {
        let site = site(|_| http("200 OK", APK, &trojan())).await;
        let services = Arc::new(Services {
            big_files: Semaphore::new(1),
            ..services()
        });
        services.guard.language(7, Some(Lang::En));
        let taken = services.big_files.acquire().await.unwrap();
        let (bot, calls) = stand_in().await;
        let waits = async {
            while site.downloads().is_empty() || services.programs.places.available_permits() == 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let early = shown(&calls);
            drop(taken);
            early
        };
        let message = update(sent(1, 7, 7, &site.url("/a.apk")));
        let (early, ()) = tokio::join!(waits, dispatch(&bot, &services, vec![message]));
        assert!(!early.iter().any(|text| text.contains("🔴")), "{early:?}");
        assert!(shown(&calls).pop().unwrap().starts_with("<b>🔴"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_without_its_download_is_not_kept() {
        for path in ["/cut.apk", "/gone.apk"] {
            let works = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let now = works.clone();
            let site = site(move |path| match (path, now.load(Ordering::SeqCst)) {
                ("/cut.apk", false) => {
                    http("200 OK", &format!("{APK}Content-Length: 99999\r\n"), b"PK")
                }
                ("/gone.apk", false) => http("404 Not Found", "", b""),
                _ => http("200 OK", APK, &trojan()),
            })
            .await;
            let mut services = services();
            services.programs.limits.failure_kept = Duration::ZERO;
            let message = serde_json::from_value(sent(1, 7, 7, &site.url(path))).unwrap();
            let (bot, _calls) = stand_in().await;
            let me = bot::tests::me();
            for mark in ["🟠", "🔴"] {
                let reply = bot::guest_reply(&bot, &message, &me, 7, Lang::En, &services).await;
                assert!(
                    reply.text.starts_with(&format!("<b>{mark}")),
                    "{path}: {}",
                    reply.text
                );
                works.store(true, Ordering::SeqCst);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_download_holds_up_no_chat() {
        let site = site(|path| match path {
            "/slow.apk" => [http("200 OK", APK, b"PK"), vec![(60_000, Cow::default())]].concat(),
            _ => page("<title>ABA Bank login</title><input type=password>"),
        })
        .await;
        for chat in [7, -6] {
            let services = Arc::new(Services {
                programs: quick(60_000, 60_000),
                ..services()
            });
            let (bot, calls) = stand_in().await;
            let scam = format!("http://ababank-login.example:{}/", site.port);
            let messages = match chat {
                7 => [sent(1, 7, 7, &site.url("/slow.apk")), sent(2, 7, 7, &scam)],
                _ => [
                    asks_in_group(1, chat, 7, &site.url("/slow.apk")),
                    asks_in_group(2, chat, 8, &scam),
                ],
            };
            let answered = async {
                let answers = |body: &Value| body["reply_parameters"]["message_id"] == 2;
                while !calls.of("sendMessage").iter().any(answers) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                services.programs.stop();
            };
            let all = dispatch(&bot, &services, messages.map(update).into());
            let both = async { tokio::join!(answered, all) };
            let ended = tokio::time::timeout(Duration::from_secs(20), both).await;
            assert!(ended.is_ok(), "{chat} waited for the download");
            // Letting go of the download still answers the first one.
            let first = |body: &Value| body["reply_parameters"]["message_id"] == 1;
            assert!(calls.of("sendMessage").iter().any(first));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_question_during_a_download_is_about_the_newest_answer() {
        let site = site(|path| match path {
            "/slow.apk" => [http("200 OK", APK, b"PK"), vec![(60_000, Cow::default())]].concat(),
            _ => page("<h1>Our garden</h1>"),
        })
        .await;
        for newer in [false, true] {
            let services = Arc::new(Services {
                programs: quick(60_000, 60_000),
                ..services()
            });
            services.guard.language(7, Some(Lang::En));
            let (bot, calls) = stand_in().await;
            let question = |id: i64| {
                let mut question = sent(id, 7, 7, "is it real?");
                question.as_object_mut().unwrap().remove("entities");
                question
            };
            let mut messages = vec![sent(1, 7, 7, &site.url("/slow.apk"))];
            if newer {
                messages.push(sent(2, 7, 7, &site.url("/garden")));
            }
            messages.push(question(3));
            let answer = |id: i64| {
                let sent = calls.of("sendMessage").into_iter();
                let mut sent = sent.filter(|body| body["reply_parameters"]["message_id"] == id);
                sent.next()
                    .map(|body| body["text"].as_str().unwrap().to_owned())
            };
            let asked = async {
                while answer(3).is_none() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                services.programs.stop();
            };
            let all = dispatch(&bot, &services, messages.into_iter().map(update).collect());
            tokio::join!(asked, all);
            dispatch(&bot, &services, vec![update(question(4))]).await;
            for id in [3, 4] {
                let text = answer(id).unwrap();
                assert_eq!(text.contains("🟠"), !newer, "{newer} {id}: {text}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_tag_elsewhere_waits_less_for_its_one_answer() {
        let site = site(|path| match path {
            "/held" => {
                let mut parts = to("/a.apk");
                parts[0].0 = 1_000;
                parts
            }
            _ => [http("200 OK", APK, b"PK"), vec![(60_000, Cow::default())]].concat(),
        })
        .await;
        let mut services = services();
        services.programs = quick(60_000, 60_000);
        services.programs.limits.one_answer = Duration::from_millis(1_500);
        let message = serde_json::from_value(sent(1, 7, 7, &site.url("/held"))).unwrap();
        let (bot, _calls) = stand_in().await;
        let me = bot::tests::me();
        let reply = bot::guest_reply(&bot, &message, &me, 7, Lang::En, &services);
        // The second that opening the link takes counts too.
        let started = Instant::now();
        let text = &reply.await.text;
        assert!(started.elapsed() < Duration::from_millis(2_200));
        assert!(
            text.starts_with("<b>🟠") && text.contains(APP_MISSING),
            "{text}"
        );
        assert_eq!(services.programs.places.available_permits(), AT_ONCE);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_download_holds_no_files_place_and_no_other_message() {
        let site = site(|path| match path {
            "/slow.apk" => [http("200 OK", APK, b"PK"), vec![(60_000, Cow::default())]].concat(),
            _ => page("<title>ABA Bank login</title><input type=password>"),
        })
        .await;
        let services = Arc::new(Services {
            programs: quick(4_000, 200),
            ..services()
        });
        services.protected.set(
            ChatId(-5),
            Some(crate::protect::Choice {
                delete: false,
                ai: false,
            }),
        );
        services.guard.language(8, Some(Lang::En));
        let (bot, calls) = stand_in().await;
        let asks = asks_in_group(1, -5, 8, &site.url("/slow.apk"));
        let scam = sent(
            2,
            -5,
            9,
            &format!("http://ababank-login.example:{}/", site.port),
        );
        let started = Instant::now();
        let warned = async {
            let is_warning = |body: &Value| body["reply_parameters"]["message_id"] == 2;
            while !calls.of("sendMessage").iter().any(is_warning) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let free = [
                &services.big_files,
                &services.small_files,
                &services.quiet_files,
            ];
            (started.elapsed(), free.map(Semaphore::available_permits))
        };
        let updates = vec![update(asks), update(scam)];
        let ((after, free), ()) = tokio::join!(warned, dispatch(&bot, &services, updates));
        assert!(after < Duration::from_millis(3_000), "{after:?}");
        assert_eq!(free, [1, 1, 1]);
        assert_eq!(site.downloads().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stopping_lets_go_of_a_download_and_still_gives_the_links_result() {
        let site = site(|_| {
            [
                http("200 OK", APK, b"PK\x03\x04"),
                vec![(60_000, Cow::default())],
            ]
            .concat()
        })
        .await;
        let link = site.url("/a.apk");
        let (bot, calls) = telegram(move |method, body| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "getWebhookInfo" => ok(json!({
                "url": "", "has_custom_certificate": false, "pending_update_count": 0,
            })),
            "getUpdates" if body["offset"] == 2 => ok(json!([])),
            "getUpdates" => ok(json!([{"update_id": 1, "message": sent(1, 7, 7, &link)}])),
            "sendMessage" | "editMessageText" => ok(sent(77, 7, 1, "sent")),
            _ => json!({"ok": false, "error_code": 400, "description": "Bad Request"}),
        })
        .await;
        let services = Arc::new(Services {
            programs: quick(60_000, 100),
            ..services()
        });
        services.guard.language(7, Some(Lang::En));
        let mut stopping = Instant::now();
        let shown_first = async {
            while shown(&calls).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            stopping = Instant::now();
        };
        let limit = Duration::from_secs(20);
        crate::run(bot, bot::tests::me(), services.clone(), shown_first, limit).await;
        assert!(stopping.elapsed() < Duration::from_secs(5));
        assert_eq!(site.downloads().len(), 1);
        let shown = shown(&calls);
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert!(shown[1].starts_with("<b>🟠") && !shown[1].contains('⏳'));
        assert_eq!(services.programs.places.available_permits(), AT_ONCE);
    }

    const CHILD: &str = "CHECKSEN_TEST_DOWNLOADS_HERE";

    /// Checks links to apps in another process, with its own log, folder and place for
    /// temporary files, all at the most talkative level.
    #[test]
    fn a_download_leaves_nothing_on_the_disk_or_in_the_log() {
        const TEST: &str = "a_download_leaves_nothing_on_the_disk_or_in_the_log";
        if std::env::var_os(CHILD).is_some() {
            crate::logs::start();
            crate::panics::hide_messages();
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(check_hidden_apps());
            return;
        }
        let folder = crate::downloads::tests::folder("programs");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg(format!("programs::tests::{TEST}"))
            .current_dir(&*folder)
            .env("TMPDIR", &*folder)
            .env(CHILD, "1")
            .env("RUST_LOG", "trace")
            .output()
            .unwrap();
        let logged = [output.stdout, output.stderr].concat();
        let logged = String::from_utf8_lossy(&logged).to_lowercase();
        assert!(output.status.success(), "{logged}");
        assert!(logged.contains("a trace line of the bot"), "{logged}");
        let lines = logged.lines();
        let leaks: Vec<&str> = lines.filter(|line| line.contains("hidden")).collect();
        assert!(leaks.is_empty(), "{leaks:#?}");
        assert_eq!(std::fs::read_dir(&*folder).unwrap().count(), 0);
    }

    async fn check_hidden_apps() {
        tracing::trace!("a trace line of the bot");
        let site = site(|path| match path {
            "/hidden-link" => to("/hidden-path/hidden-name.apk"),
            "/hidden-page" => page("<title>hidden-title</title><a href=/hidden-big.apk>App</a>"),
            "/hidden-big.apk" => http("200 OK", APK, &[7; 2 * 1024 * 1024]),
            "/hidden-loop.apk" => to("/hidden-loop.apk"),
            "/hidden-broken.apk" => http("200 OK", "Content-Length: 999\r\n", b"PK hidden"),
            _ => http("200 OK", APK, &app(&["hidden-content"])),
        })
        .await;
        let port = site.port;
        for path in ["link", "page", "loop.apk", "broken.apk"] {
            let mut services = services();
            services.max_file_bytes = 1024 * 1024;
            let link = format!("http://hidden-host.example:{port}/hidden-{path}");
            answer(&link, services).await;
        }
        assert!(site.downloads().len() > 3);
    }
}
