//! What's inside 7z, tar and gzip archives, read in memory with caps against bombs.

use std::io::{Cursor, Read};
use std::time::Instant;

use flate2::read::GzDecoder;
use sevenz_rust2::{Archive, ArchiveReader, Error, Password};

use super::file::{self, Entries};
use super::pictures;

const MAX_7Z_MEMORY_KB: usize = 64 * 1024;
/// A file in a 7z can only be reached by unpacking everything before it.
const MAX_7Z_UNPACKED_BYTES: u64 = 128 * 1024 * 1024;
/// The memory it takes to unpack one file.
pub(super) const MAX_7Z_COST: u64 = MAX_7Z_MEMORY_KB as u64 * 1024 + MAX_7Z_UNPACKED_BYTES;
const MAX_INFLATED_BYTES: u64 = 64 * 1024 * 1024;
const HEAD_BYTES: u64 = 512;

pub(super) const SEVEN_Z: &[u8] = b"7z\xbc\xaf\x27\x1c";
pub(super) const GZIP: &[u8] = b"\x1f\x8b";

pub(super) fn is_tar(bytes: &[u8]) -> bool {
    bytes.get(257..262) == Some(b"ustar")
}

pub(super) fn sevenz_entries(bytes: &[u8], max: usize) -> Option<Entries> {
    // For its unpacked list, and for unpacking it.
    let most = 2 * MAX_7Z_MEMORY_KB as u64 * 1024;
    let _room = pictures::room(most, &mut Instant::now());
    let read = Archive::read_with_memory_limit(
        &mut Cursor::new(bytes),
        &Password::empty(),
        MAX_7Z_MEMORY_KB,
    );
    match read {
        Ok(archive) => Some(Entries {
            encrypted: (0..archive.files.len()).any(|index| archive.is_file_encrypted(index)),
            names: archive
                .files
                .into_iter()
                .filter(|file| !file.is_directory)
                .take(max)
                .map(|file| file.name)
                .collect(),
            ..Entries::default()
        }),
        // The list of names can be locked too.
        Err(error) if needs_password(&error) => Some(Entries {
            encrypted: true,
            ..Entries::default()
        }),
        Err(_) => None,
    }
}

fn needs_password(error: &Error) -> bool {
    match error {
        Error::PasswordRequired => true,
        Error::UnsupportedCompressionMethod(method) => method.contains("AES"),
        _ => false,
    }
}

pub(super) fn sevenz_entry(bytes: &[u8], name: &str, cap: u64) -> Option<Vec<u8>> {
    let mut reader = ArchiveReader::new_with_memory_limit(
        Cursor::new(bytes),
        Password::empty(),
        MAX_7Z_MEMORY_KB,
    )
    .ok()?;
    reader.set_thread_count(1);
    let files = &reader.archive().files;
    let total = files
        .iter()
        .fold(0u64, |total, file| total.saturating_add(file.size));
    let size = files.iter().find(|file| file.name == name)?.size;
    if size > cap || total > MAX_7Z_UNPACKED_BYTES {
        return None;
    }
    reader.read_file(name).ok()
}

pub(super) fn gzip_entries(bytes: &[u8], max: usize) -> Option<Entries> {
    let mut inflated = GzDecoder::new(bytes).take(MAX_INFLATED_BYTES);
    let mut head = Vec::new();
    inflated
        .by_ref()
        .take(HEAD_BYTES)
        .read_to_end(&mut head)
        .ok()?;
    if is_tar(&head) {
        let most = pictures::unpacked(bytes, MAX_INFLATED_BYTES);
        let mut entries = tar_entries(head.chain(inflated.by_ref()), most, max);
        entries.cut |= inflated.limit() == 0;
        return Some(entries);
    }
    let name = inflated.get_ref().header()?.filename().unwrap_or_default();
    Some(Entries {
        names: vec![String::from_utf8_lossy(name).into_owned()],
        kinds: file::kind_from_bytes(&head).into_iter().collect(),
        ..Entries::default()
    })
}

/// A single name can be as long as everything in the tar, `most` bytes.
pub(super) fn tar_entries(reader: impl Read, most: u64, max: usize) -> Entries {
    let _room = pictures::room(4 * most, &mut Instant::now());
    let mut entries = Entries::default();
    let mut archive = tar::Archive::new(reader);
    let Ok(files) = archive.entries() else {
        entries.cut = true;
        return entries;
    };
    for file in files.take(max) {
        let Ok(file) = file else {
            entries.cut = true;
            break;
        };
        let name = String::from_utf8_lossy(&file.path_bytes()).into_owned();
        entries.names.push(name);
    }
    entries
}
