//! The bot's own lines follow `RUST_LOG`. The libraries that make connections name the site in every
//! link at their lower levels, so theirs start at `info` whatever it says.

use tracing::Level;
use tracing_subscriber::filter::{Targets, filter_fn};
use tracing_subscriber::prelude::*;

pub fn start() {
    let wanted = std::env::var("RUST_LOG").ok();
    let wanted = wanted
        .and_then(|levels| levels.parse::<Targets>().ok())
        .unwrap_or_else(|| Targets::new().with_default(Level::INFO));
    let own = filter_fn(|line| {
        let krate = line.target().split("::").next();
        *line.level() <= Level::INFO || krate == Some("checksen")
    });
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(wanted)
        .with(own)
        .init();
}
