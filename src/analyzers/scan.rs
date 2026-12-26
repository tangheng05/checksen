use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, bail};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout};

use super::file::VirusTotal;
use crate::env_var;

const CHUNK_BYTES: usize = 64 * 1024;
const MAX_REPLY_BYTES: u64 = 4 * 1024;
const SKIP_AFTER_HANG: Duration = Duration::from_secs(60);
const PING_LIMIT: Duration = Duration::from_secs(5);

/// A clamd reached over its Unix socket (a path) or TCP (host:port). It gets the whole file, so it
/// should run on this server.
pub struct ClamAv {
    address: String,
    /// When it last hung, or was last asked whether it still does.
    hung: Mutex<Option<Instant>>,
}

impl ClamAv {
    pub fn from_env() -> Option<Self> {
        env_var("CLAMD_ADDRESS").map(Self::at)
    }

    pub fn at(address: String) -> Self {
        Self {
            address,
            hung: Mutex::default(),
        }
    }

    /// Whether files stay on this computer. A host name other than localhost may be anywhere.
    pub fn on_this_server(&self) -> bool {
        if self.address.starts_with('/') {
            return true;
        }
        match self.address.parse::<SocketAddr>() {
            Ok(address) => address.ip().is_loopback(),
            Err(_) => self.address.split_once(':').is_some_and(|(host, port)| {
                host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok()
            }),
        }
    }

    /// `None` when it was skipped: for a while after it hung, only one file at a time asks whether
    /// it works again.
    pub async fn scan(&self, bytes: &[u8], limit: Duration) -> anyhow::Result<Option<bool>> {
        if let Some(hung) = self.hung().as_mut() {
            if hung.elapsed() < SKIP_AFTER_HANG {
                return Ok(None);
            }
            // The others skip it while this file asks.
            *hung = Instant::now();
        }
        if let Ok(answer) = timeout(limit, self.is_clean(bytes)).await {
            *self.hung() = None;
            return answer.map(Some);
        }
        // A file that is slow to scan must not switch it off for everyone.
        let hangs = timeout(PING_LIMIT, self.is_clean(b"ping")).await.is_err();
        *self.hung() = hangs.then(Instant::now);
        bail!("took too long")
    }

    fn hung(&self) -> MutexGuard<'_, Option<Instant>> {
        self.hung.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn is_clean(&self, bytes: &[u8]) -> anyhow::Result<bool> {
        let reply = if self.address.starts_with('/') {
            #[cfg(unix)]
            {
                instream(tokio::net::UnixStream::connect(&self.address).await?, bytes).await?
            }
            #[cfg(not(unix))]
            bail!("Unix sockets need a Unix server")
        } else {
            instream(tokio::net::TcpStream::connect(&self.address).await?, bytes).await?
        };
        parse_clamd_reply(&reply)
    }
}

async fn instream(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    bytes: &[u8],
) -> anyhow::Result<String> {
    stream.write_all(b"zINSTREAM\0").await?;
    for chunk in bytes.chunks(CHUNK_BYTES) {
        stream
            .write_all(&(chunk.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(chunk).await?;
    }
    stream.write_all(&0u32.to_be_bytes()).await?;
    let mut reply = Vec::new();
    stream.take(MAX_REPLY_BYTES).read_to_end(&mut reply).await?;
    Ok(String::from_utf8_lossy(&reply)
        .trim_end_matches('\0')
        .trim()
        .to_owned())
}

fn parse_clamd_reply(reply: &str) -> anyhow::Result<bool> {
    if reply.ends_with("FOUND") {
        Ok(false)
    } else if reply.ends_with("OK") {
        Ok(true)
    } else {
        bail!("clamd replied {reply:?}")
    }
}

/// A file's SHA-256, the only thing sent to VirusTotal and MalwareBazaar.
pub fn fingerprint(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// VirusTotal by hash only: the file itself is never uploaded, so private documents stay private.
pub struct VirusTotalClient {
    http: Client,
    api_key: String,
}

impl VirusTotalClient {
    pub fn from_env(timeout: Duration) -> anyhow::Result<Option<Self>> {
        let Some(api_key) = env_var("VIRUSTOTAL_API_KEY") else {
            return Ok(None);
        };
        Ok(Some(Self {
            http: Client::builder().timeout(timeout).build()?,
            api_key,
        }))
    }

    #[doc(hidden)]
    pub fn with_client_for_tests(http: Client) -> Self {
        Self {
            http,
            api_key: String::new(),
        }
    }

    /// Its errors go to the log, so they never hold the address, which has the hash.
    pub async fn lookup(&self, sha256: &str) -> anyhow::Result<VirusTotal> {
        let response = self
            .http
            .get(format!("https://www.virustotal.com/api/v3/files/{sha256}"))
            .header("x-apikey", &self.api_key)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        match response.status() {
            StatusCode::NOT_FOUND => Ok(VirusTotal::Unknown),
            status if status.is_success() => {
                let body = response.bytes().await;
                parse_report(&body.map_err(reqwest::Error::without_url)?)
            }
            status => bail!("VirusTotal HTTP {status}"),
        }
    }
}

fn parse_report(body: &[u8]) -> anyhow::Result<VirusTotal> {
    let report: Value = serde_json::from_slice(body)?;
    let stats = &report["data"]["attributes"]["last_analysis_stats"];
    let count = |key: &str| u16::try_from(stats[key].as_u64().unwrap_or(0)).unwrap_or(u16::MAX);
    stats.as_object().context("no analysis stats")?;
    let malicious = count("malicious");
    let engines = ["malicious", "suspicious", "undetected", "harmless"]
        .into_iter()
        .map(count)
        .fold(0u16, u16::saturating_add);
    // Known but not analysed yet; "0/0" would read like a clean scan.
    if engines == 0 {
        return Ok(VirusTotal::Unknown);
    }
    Ok(VirusTotal::Seen { malicious, engines })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::analyzers::abusech::AbuseCh;
    use crate::analyzers::reputation::SafeBrowsing;

    #[tokio::test]
    async fn no_failed_lookup_names_what_was_looked_up() {
        use reqwest::dns::{Name, Resolve, Resolving};

        struct Nowhere;
        impl Resolve for Nowhere {
            fn resolve(&self, _: Name) -> Resolving {
                Box::pin(async { Err("offline".into()) })
            }
        }
        let http = Client::builder()
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(Nowhere))
            .build()
            .unwrap();
        let links = [url::Url::parse("https://secret.example/").unwrap()];
        let abusech = AbuseCh::with_client_for_tests(http.clone());
        let safe_browsing = SafeBrowsing::with_client_for_tests(http.clone());
        let virustotal = VirusTotalClient::with_client_for_tests(http);
        for error in [
            virustotal.lookup("secret").await.unwrap_err(),
            abusech.known_file("secret").await.unwrap_err(),
            abusech.known_link(&links).await.unwrap_err(),
            safe_browsing.lookup(&links).await.unwrap_err(),
        ] {
            let shown = format!("{error} {error:#} {error:?}");
            assert!(!shown.contains("secret"), "{shown}");
        }
    }

    #[test]
    fn reads_clamd_replies() {
        assert!(parse_clamd_reply("stream: OK").unwrap());
        assert!(!parse_clamd_reply("stream: Win.Test.EICAR_HDB-1 FOUND").unwrap());
        assert!(parse_clamd_reply("INSTREAM size limit exceeded. ERROR").is_err());
    }

    #[test]
    fn only_a_clamd_on_this_computer_is_on_this_server() {
        for (address, here) in [
            ("/var/run/clamav/clamd.ctl", true),
            ("127.0.0.1:3310", true),
            ("[::1]:3310", true),
            ("localhost:3310", true),
            ("LocalHost:3310", true),
            ("localhost", false),
            ("localhost:", false),
            ("localhost:clamd", false),
            ("10.0.0.5:3310", false),
            ("clamd.example:3310", false),
            ("localhost.example:3310", false),
        ] {
            let clamav = ClamAv::at(address.to_owned());
            assert_eq!(clamav.on_this_server(), here, "{address}");
        }
    }

    #[test]
    fn reads_virustotal_reports() {
        let body = br#"{"data":{"attributes":{"last_analysis_stats":
            {"malicious":41,"suspicious":2,"undetected":20,"harmless":0,"timeout":1,"type-unsupported":7}}}}"#;
        assert_eq!(
            parse_report(body).unwrap(),
            VirusTotal::Seen {
                malicious: 41,
                engines: 63
            }
        );
        let queued = br#"{"data":{"attributes":{"last_analysis_stats":
            {"malicious":0,"suspicious":0,"undetected":0,"harmless":0,"type-unsupported":0}}}}"#;
        assert_eq!(parse_report(queued).unwrap(), VirusTotal::Unknown);
        assert!(parse_report(br#"{"error":{"code":"QuotaExceededError"}}"#).is_err());
    }

    #[tokio::test]
    async fn talks_to_clamd_over_instream() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut command = [0; 10];
            socket.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"zINSTREAM\0");
            let mut received = Vec::new();
            loop {
                let length = socket.read_u32().await.unwrap() as usize;
                if length == 0 {
                    break;
                }
                let mut chunk = vec![0; length];
                socket.read_exact(&mut chunk).await.unwrap();
                received.extend(chunk);
            }
            let reply: &[u8] = if received.starts_with(b"X5O!") {
                b"stream: Eicar-Signature FOUND\0"
            } else {
                b"stream: OK\0"
            };
            socket.write_all(reply).await.unwrap();
        });
        let clamav = ClamAv::at(address);
        assert!(
            !clamav
                .is_clean(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR")
                .await
                .unwrap()
        );
    }

    /// Reads every file, and answers one only when `answers` says so.
    async fn clamd(answers: impl Fn(&[u8]) -> bool + Send + Sync + 'static) -> ClamAv {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap().to_string();
        let answers = Arc::new(answers);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = server.accept().await {
                let answers = answers.clone();
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    while !got.ends_with(&[0; 4]) {
                        socket.read_buf(&mut got).await.unwrap();
                    }
                    if !answers(&got) {
                        std::future::pending::<()>().await;
                    }
                    socket.write_all(b"stream: OK\0").await.unwrap();
                });
            }
        });
        ClamAv::at(address)
    }

    const LIMIT: Duration = Duration::from_secs(30);

    #[tokio::test(start_paused = true)]
    async fn a_hung_clamd_is_skipped_until_one_file_gets_an_answer() {
        let works = Arc::new(AtomicBool::new(false));
        let asked = Arc::new(AtomicUsize::new(0));
        let (answers, count) = (works.clone(), asked.clone());
        let clamav = clamd(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            answers.load(Ordering::SeqCst)
        })
        .await;
        assert!(clamav.scan(b"file", LIMIT).await.is_err());
        let before = asked.load(Ordering::SeqCst);
        let start = Instant::now();
        assert_eq!(clamav.scan(b"file", LIMIT).await.unwrap(), None);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(asked.load(Ordering::SeqCst), before);

        // A minute later only one file waits for it.
        tokio::time::advance(SKIP_AFTER_HANG).await;
        let (one, other) = tokio::join!(clamav.scan(b"1", LIMIT), clamav.scan(b"2", LIMIT));
        assert!(one.is_err() && other.unwrap().is_none());
        assert_eq!(asked.load(Ordering::SeqCst), before + 2, "it and a ping");
        assert_eq!(clamav.scan(b"file", LIMIT).await.unwrap(), None);

        works.store(true, Ordering::SeqCst);
        tokio::time::advance(SKIP_AFTER_HANG).await;
        tokio::time::resume();
        assert_eq!(clamav.scan(b"file", LIMIT).await.unwrap(), Some(true));
        let (one, other) = tokio::join!(clamav.scan(b"1", LIMIT), clamav.scan(b"2", LIMIT));
        assert_eq!((one.unwrap(), other.unwrap()), (Some(true), Some(true)));
    }

    #[tokio::test]
    async fn a_slow_file_does_not_switch_off_clamd() {
        let slow = |file: &[u8]| !file.windows(4).any(|part| part == b"slow");
        let clamav = clamd(slow).await;
        let limit = Duration::from_millis(100);
        assert!(clamav.scan(b"slow", limit).await.is_err());
        assert_eq!(clamav.scan(b"file", LIMIT).await.unwrap(), Some(true));
    }
}
