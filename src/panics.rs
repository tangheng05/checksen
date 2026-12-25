//! A panic's message can quote the text being checked, so only where it happened is logged,
//! with the calls that led there when RUST_BACKTRACE is set.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::panic::Location;

use checksen::alerts::{self, Problem};
use tokio::task::JoinError;

pub fn hide_messages() {
    std::panic::set_hook(Box::new(|panic| {
        alerts::note(Problem::Panic);
        let place = place(panic.location());
        let backtrace = Backtrace::capture();
        match backtrace.status() {
            BacktraceStatus::Captured => tracing::error!("panicked at {place}\n{backtrace}"),
            _ => tracing::error!("panicked at {place}"),
        }
    }));
}

fn place(location: Option<&Location<'_>>) -> String {
    location.map_or_else(|| "an unknown place".to_owned(), Location::to_string)
}

/// How a task ended early, without the message `JoinError` shows.
pub fn ended(error: &JoinError) -> &'static str {
    match error.is_panic() {
        true => "panicked",
        false => "cancelled",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHILD: &str = "CHECKSEN_TEST_PANICS_HERE";
    const PRIVATE: &str = "សារឯកជន private words";

    /// Panics quoting the text it was given, as a library may.
    fn slip(text: &str) {
        panic!("cannot read `{text}`");
    }

    #[tokio::test]
    async fn a_task_that_panicked_is_named_without_its_message() {
        let error = tokio::spawn(async { slip(PRIVATE) }).await.unwrap_err();
        assert!(error.to_string().contains("private words"));
        assert_eq!(ended(&error), "panicked");
        let waiting = tokio::spawn(std::future::pending::<()>());
        waiting.abort();
        assert_eq!(ended(&waiting.await.unwrap_err()), "cancelled");
    }

    /// Runs itself again as another process, since the hook is shared by every test in this one.
    #[test]
    fn a_panic_logs_only_where_it_happened() {
        if std::env::var_os(CHILD).is_some() {
            tracing_subscriber::fmt().with_ansi(false).init();
            hide_messages();
            assert!(std::thread::spawn(|| slip(PRIVATE)).join().is_err());
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg("panics::tests::a_panic_logs_only_where_it_happened")
            .env(CHILD, "1")
            .env("RUST_BACKTRACE", "1")
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        let logged = [output.stdout, output.stderr].concat();
        let logged = String::from_utf8_lossy(&logged);
        assert!(output.status.success(), "{logged}");
        assert!(logged.contains("panicked at src/panics.rs:"), "{logged}");
        assert!(logged.contains("panics::tests::slip"), "{logged}");
        assert!(!logged.contains("private words"), "{logged}");
    }
}
