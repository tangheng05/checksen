//! A local Bot API server saves each file it hands out to the disk, where private messages must
//! not stay.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::bot::Services;

/// Files left behind longer than this are deleted, and looked for this often.
const LEFT_BEHIND: Duration = Duration::from_secs(60 * 60);

#[derive(Default)]
pub struct Downloads {
    /// The folders files came from, and when each was last cleared.
    folders: Mutex<HashMap<PathBuf, Instant>>,
    /// A file that couldn't be deleted.
    stuck: Mutex<Option<PathBuf>>,
}

impl Downloads {
    /// Reads a file the server saved, and deletes it.
    pub async fn take(&self, path: &Path) -> io::Result<Vec<u8>> {
        let bytes = tokio::fs::read(path).await;
        if !self.delete(path).await {
            tracing::warn!("could not delete a downloaded file");
        }
        if let Some(folder) = path.parent() {
            let cleared = self.folders().get(folder).copied();
            if cleared.is_none_or(|at| at.elapsed() >= LEFT_BEHIND) {
                self.sweep(folder).await;
            }
        }
        bytes
    }

    /// Clears the folders seen since the start.
    async fn sweep_all(&self) {
        let folders: Vec<PathBuf> = self.folders().keys().cloned().collect();
        for folder in folders {
            self.sweep(&folder).await;
        }
    }

    /// Whether files can be deleted, as far as is known. Tries again if the last one couldn't.
    pub async fn deletes(&self) -> bool {
        let stuck = self.stuck().clone();
        match stuck {
            Some(path) => self.delete(&path).await,
            None => true,
        }
    }

    /// Returns whether the file is gone.
    async fn delete(&self, path: &Path) -> bool {
        let deleted = tokio::fs::remove_file(path).await;
        let mut stuck = self.stuck();
        match deleted {
            Ok(()) => *stuck = None,
            // Another check of the same file was first, unless its folder can't be seen at all.
            Err(error)
                if error.kind() == ErrorKind::NotFound
                    && path.parent().is_some_and(Path::is_dir) =>
            {
                stuck.take_if(|stuck| stuck == path);
            }
            Err(_) => {
                *stuck = Some(path.to_owned());
                return false;
            }
        }
        true
    }

    async fn sweep(&self, folder: &Path) {
        self.folders().insert(folder.to_owned(), Instant::now());
        if let Err(error) = self.clear(folder).await {
            tracing::warn!(%error, "could not look for files left behind");
        }
    }

    /// Deletes files a stopped or failed check left in `folder`.
    async fn clear(&self, folder: &Path) -> io::Result<()> {
        let mut entries = tokio::fs::read_dir(folder).await?;
        let mut left = 0;
        while let Some(entry) = entries.next_entry().await? {
            // Neither of these follows a link.
            let (Ok(kind), Ok(metadata)) = (entry.file_type().await, entry.metadata().await) else {
                continue;
            };
            let age = metadata.modified().ok().and_then(|at| at.elapsed().ok());
            let old = age.is_some_and(|age| age > LEFT_BEHIND);
            if kind.is_file() && old && !self.delete(&entry.path()).await {
                left += 1;
            }
        }
        if left > 0 {
            tracing::warn!(left, "could not delete files left behind");
        }
        Ok(())
    }

    fn folders(&self) -> MutexGuard<'_, HashMap<PathBuf, Instant>> {
        self.folders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stuck(&self) -> MutexGuard<'_, Option<PathBuf>> {
        self.stuck.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Doesn't wait for the next file to clear what is left.
pub async fn keep_clear(services: Arc<Services>) {
    let mut every = tokio::time::interval(LEFT_BEHIND);
    every.tick().await;
    loop {
        every.tick().await;
        services.downloads.sweep_all().await;
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::SystemTime;

    use super::*;
    use crate::guest::tests::Log;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("checksen-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn save(path: &Path, minutes_ago: u64) {
        fs::write(path, "private").unwrap();
        let time = SystemTime::now() - Duration::from_secs(minutes_ago * 60);
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_modified(time).unwrap();
    }

    #[tokio::test]
    async fn files_left_behind_are_deleted_with_the_next_one_read_there() {
        let root = folder("left");
        let photos = root.join("photos");
        fs::create_dir_all(photos.join("older")).unwrap();
        let at = |name: &str| photos.join(name);
        save(&at("new"), 0);
        save(&at("left"), 61);
        save(&at("recent"), 59);
        save(&at("older/deep"), 61);
        save(&root.join("outside"), 61);
        std::os::unix::fs::symlink(root.join("outside"), at("link")).unwrap();
        let made_old = std::process::Command::new("touch")
            .args(["-h", "-t", "202001010000"])
            .args([at("link"), at("older")])
            .status();
        assert!(made_old.unwrap().success());

        let downloads = Downloads::default();
        assert_eq!(downloads.take(&at("new")).await.unwrap(), b"private");
        assert!(!at("new").exists() && !at("left").exists());
        for kept in ["recent", "older/deep", "link"] {
            assert!(at(kept).exists(), "{kept}");
        }
        assert!(root.join("outside").exists());

        // Not again within the hour, but another folder has its own turn.
        save(&at("left"), 61);
        save(&at("new"), 0);
        downloads.take(&at("new")).await.unwrap();
        assert!(at("left").exists());
        save(&root.join("new"), 0);
        downloads.take(&root.join("new")).await.unwrap();
        assert!(!root.join("outside").exists());
        assert!(downloads.deletes().await);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn files_left_behind_are_deleted_every_hour_without_another_one() {
        let root = folder("timer");
        let services = Arc::new(crate::bot::tests::services());
        let clearing = tokio::spawn(keep_clear(services.clone()));
        for name in ["photos", "documents", "unseen"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        for name in ["photos/new", "documents/new"] {
            save(&root.join(name), 0);
            services.downloads.take(&root.join(name)).await.unwrap();
        }
        for hour in 0..2 {
            for name in ["photos/left", "documents/left", "unseen/left"] {
                save(&root.join(name), 61);
            }
            save(&root.join("photos/recent"), 1);
            tokio::time::sleep(LEFT_BEHIND - Duration::from_secs(60 * (1 + hour))).await;
            assert!(root.join("photos/left").exists());
            tokio::time::sleep(Duration::from_secs(120)).await;
            assert!(!root.join("photos/left").exists(), "hour {hour}");
            assert!(!root.join("documents/left").exists(), "hour {hour}");
            assert!(root.join("photos/recent").exists());
            assert!(root.join("unseen/left").exists(), "never read from");
        }
        clearing.abort();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_deleted_is_remembered_until_a_delete_works() {
        let root = folder("stuck");
        // A folder can't be deleted as a file.
        let stuck = root.join("secret-name");
        let downloads = Downloads::default();
        let log = Log::default();
        let logging = log.start();
        for freed_by_another in [true, false] {
            fs::create_dir(&stuck).unwrap();
            assert!(downloads.take(&stuck).await.is_err());
            assert!(!downloads.deletes().await);
            assert!(!downloads.deletes().await);
            if freed_by_another {
                save(&root.join("other"), 0);
                downloads.take(&root.join("other")).await.unwrap();
            } else {
                fs::remove_dir(&stuck).unwrap();
            }
            assert!(downloads.deletes().await);
            let _ = fs::remove_dir(&stuck);
        }
        // Another check of the same file deleted it first.
        assert!(downloads.take(&root.join("gone")).await.is_err());
        assert!(downloads.deletes().await);
        // The server's folder can't be seen from here, so nothing in it can be deleted.
        assert!(downloads.take(&root.join("nowhere/file")).await.is_err());
        assert!(!downloads.deletes().await);
        drop(logging);
        let log = log.text();
        assert!(log.contains("could not delete"), "{log}");
        assert!(
            !log.contains("secret-name") && !log.contains("checksen-stuck"),
            "{log}"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
