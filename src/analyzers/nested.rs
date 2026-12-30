//! What packed files really are, whatever they are named, also in an archive within an archive.
//! Everything is read in memory, with caps against bombs.

use std::io::{Cursor, Read};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use flate2::read::GzDecoder;
use sevenz_rust2::{ArchiveReader, EntryDecision, Password};

use super::file::{self, Entries, FileKind};
use super::inside::{self, ARCHIVE_BUDGET, Inside, OLE};
use super::{Signal, maker, packed, pictures, rar, scan};

/// Unpacked and kept at the same time, for one file.
const MAX_HELD_BYTES: u64 = 150 * 1024 * 1024;
const MAX_7Z_KB: usize = 64 * 1024;
const MAX_DEPTH: u8 = 3;
const MAX_FILES: usize = 2_000;
const MAX_APPS: usize = 3;
const MAX_PROGRAMS: usize = 3;
const HEAD_BYTES: u64 = 512;
/// Real names are far shorter, and one can be as long as the archive.
const MAX_NAME_BYTES: usize = 1024;
const MAX_TAR_HEADER_BYTES: u64 = 64 * 1024;
/// Reading a page takes several times its size.
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
const ZIP: &[u8] = b"PK\x03\x04";
/// Pieces of compiled code that nobody can open, in many code projects.
const CODE_PIECES: [&str; 4] = [".class", ".so", ".o", ".a"];

#[derive(Default)]
pub(super) struct Found {
    /// What archives inside the archive hold.
    pub entries: Entries,
    /// Programs named as something else, or as nothing known.
    pub programs: Vec<(String, FileKind)>,
    pub apps: Vec<Inside>,
    /// What documents and web pages do when opened.
    pub signals: Vec<Signal>,
}

/// The program to look up, as it is in the archive.
pub(super) struct Program {
    pub name: String,
    pub fingerprint: String,
    pub makers: Vec<String>,
    disguised: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Goal {
    Everything,
    /// The apps in an app bundle, or hidden in an app.
    Apps,
    Program,
}

struct Walk {
    goal: Goal,
    started: Instant,
    /// How much more may be unpacked while what's open stays open.
    left: u64,
    /// Inside a 7z that is itself packed.
    in_7z: bool,
    is_zip: bool,
    files: usize,
    programs: usize,
    program: Option<Program>,
    found: Found,
}

pub(super) fn look(bytes: &[u8]) -> Found {
    walk(bytes, Goal::Everything).found
}

pub(super) fn apps(bytes: &[u8]) -> Found {
    walk(bytes, Goal::Apps).found
}

/// One that pretends to be something else, or else the first.
pub(super) fn program(bytes: &[u8]) -> Option<Program> {
    walk(bytes, Goal::Program).program
}

fn walk(bytes: &[u8], goal: Goal) -> Walk {
    let mut started = Instant::now();
    let dictionary = match bytes.starts_with(packed::SEVEN_Z) {
        true => MAX_7Z_KB as u64 * 1024,
        false => 0,
    };
    // All of it at once: two files that each wait for more while holding some would wait forever.
    let most = pictures::unpacked(bytes, MAX_HELD_BYTES);
    let _room = pictures::room(dictionary + most, &mut started);
    let mut walk = Walk {
        goal,
        started,
        left: most,
        in_7z: false,
        is_zip: bytes.starts_with(ZIP),
        files: 0,
        programs: 0,
        program: None,
        found: Found::default(),
    };
    walk.open(bytes, 0);
    walk
}

impl Walk {
    fn open(&mut self, bytes: &[u8], depth: u8) {
        let read = if bytes.starts_with(ZIP) {
            self.zip(bytes, depth)
        } else if bytes.starts_with(packed::SEVEN_Z) {
            self.sevenz(bytes, depth)
        } else if bytes.starts_with(packed::GZIP) {
            self.gzip(bytes, depth)
        } else if packed::is_tar(bytes) {
            self.tar(bytes, depth)
        } else if bytes.starts_with(b"Rar!") {
            self.rar(bytes, depth)
        } else {
            None
        };
        if read.is_none() {
            self.found.entries.cut = true;
        }
    }

    fn may_go_on(&mut self) -> bool {
        self.files += 1;
        let done = match self.goal {
            Goal::Everything => self.files > MAX_FILES,
            Goal::Apps => false,
            Goal::Program => {
                self.programs >= MAX_PROGRAMS || self.program.as_ref().is_some_and(|p| p.disguised)
            }
        };
        let stop = done || self.started.elapsed() > ARCHIVE_BUDGET;
        self.found.entries.cut |= stop;
        !stop
    }

    fn zip(&mut self, bytes: &[u8], depth: u8) -> Option<()> {
        let mut archive = file::open_zip(bytes)?;
        for index in 0..archive.len() {
            if !self.may_go_on() {
                break;
            }
            let Ok(entry) = archive.by_index_raw(index) else {
                self.found.entries.cut = true;
                continue;
            };
            let name = entry.name().map(|name| name.into_owned());
            let name = name.unwrap_or_default();
            let (locked, is_dir) = (entry.encrypted(), entry.is_dir());
            drop(entry);
            if is_dir {
                continue;
            }
            if locked {
                self.named(&name, depth);
                self.found.entries.encrypted = true;
                continue;
            }
            match archive.by_index(index) {
                Ok(mut entry) => self.file(&name, &mut entry, depth),
                Err(_) => {
                    self.named(&name, depth);
                    self.found.entries.cut = true;
                }
            }
        }
        Some(())
    }

    fn sevenz(&mut self, bytes: &[u8], depth: u8) -> Option<()> {
        if depth == 0 {
            return self.sevenz_files(bytes, depth);
        }
        if self.in_7z {
            return None;
        }
        let _turn = self.turn();
        self.in_7z = true;
        let read = self.sevenz_files(bytes, depth);
        self.in_7z = false;
        read
    }

    /// Held for the memory beside the files themselves, used by one at a time.
    fn turn(&mut self) -> Option<MutexGuard<'static, ()>> {
        static TURN: Mutex<()> = Mutex::new(());
        // Its own 7z holds it already.
        if self.in_7z {
            return None;
        }
        let asked = Instant::now();
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        self.started += asked.elapsed();
        Some(turn)
    }

    fn sevenz_files(&mut self, bytes: &[u8], depth: u8) -> Option<()> {
        let source = Cursor::new(bytes);
        let reader = ArchiveReader::new_with_memory_limit(source, Password::empty(), MAX_7Z_KB);
        let mut reader = match reader {
            Err(error) if packed::needs_password(&error) => {
                self.found.entries.encrypted = true;
                return Some(());
            }
            reader => reader.ok()?,
        };
        reader.set_thread_count(1);
        let files = &reader.archive().files;
        let sizes = files.iter().map(|file| file.size);
        let total = sizes.fold(0, u64::saturating_add);
        if (0..files.len()).any(|index| reader.archive().is_file_encrypted(index)) {
            let names: Vec<_> = files.iter().map(|file| file.name.clone()).collect();
            let names = names.iter().take(MAX_FILES);
            names.for_each(|name| self.named(name, depth));
            self.found.entries.encrypted = true;
            return Some(());
        }
        if total > packed::MAX_7Z_UNPACKED_BYTES {
            let names: Vec<_> = files.iter().map(|file| file.name.clone()).collect();
            let names = names.iter().take(MAX_FILES);
            names.for_each(|name| self.named(name, depth));
            return None;
        }
        let read = reader.for_each_entries_with_decision(|entry, file| {
            if !self.may_go_on() {
                return Ok(EntryDecision::Stop);
            }
            if !entry.is_directory {
                self.file(&entry.name, file, depth);
            }
            Ok(EntryDecision::Continue)
        });
        read.ok()
    }

    fn gzip(&mut self, bytes: &[u8], depth: u8) -> Option<()> {
        let mut inflated = GzDecoder::new(bytes).take(packed::MAX_INFLATED_BYTES);
        let mut head = Vec::new();
        let read = inflated.by_ref().take(HEAD_BYTES).read_to_end(&mut head);
        read.ok()?;
        if packed::is_tar(&head) {
            self.tar(head.chain(inflated.by_ref()), depth)?;
        } else {
            let name = inflated.get_ref().header()?.filename().unwrap_or_default();
            let name = String::from_utf8_lossy(name).into_owned();
            self.file(&name, &mut head.chain(inflated.by_ref()), depth);
        }
        self.found.entries.cut |= inflated.limit() == 0;
        Some(())
    }

    fn tar(&mut self, reader: impl Read, depth: u8) -> Option<()> {
        let mut archive = tar::Archive::new(reader);
        // Raw, or the library would keep a name as long as the whole archive.
        let mut long_name = None;
        for file in archive.entries().ok()?.raw(true) {
            if !self.may_go_on() {
                break;
            }
            let mut file = file.ok()?;
            let kind = file.header().entry_type();
            if kind.is_gnu_longname() || kind.is_pax_local_extensions() {
                let mut header = Vec::new();
                let most = MAX_TAR_HEADER_BYTES;
                file.by_ref().take(most).read_to_end(&mut header).ok()?;
                self.found.entries.cut |= header.len() as u64 == most;
                long_name = match kind.is_gnu_longname() {
                    true => Some(header.split(|&byte| byte == 0).next()?.to_vec()),
                    false => tar::PaxExtensions::new(&header)
                        .flatten()
                        .find(|header| header.key_bytes() == b"path")
                        .map(|header| header.value_bytes().to_vec())
                        .or(long_name),
                };
                continue;
            }
            if kind.is_gnu_longlink() || kind.is_pax_global_extensions() {
                continue;
            }
            let name = long_name.take();
            if kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse() {
                let name = name.unwrap_or_else(|| file.header().path_bytes().into_owned());
                self.file(&String::from_utf8_lossy(&name), &mut file, depth);
            }
        }
        Some(())
    }

    /// Only its list can be read.
    fn rar(&mut self, bytes: &[u8], depth: u8) -> Option<()> {
        let entries = rar::entries(bytes, MAX_FILES)?;
        let kind = |name: &String| file::kind_from_name(name);
        let packed = |name| kind(name) == Some(FileKind::Archive);
        self.found.entries.cut |= entries.names.iter().any(packed);
        self.found.entries.encrypted |= entries.encrypted;
        self.found.entries.escapes |= entries.escapes;
        entries
            .names
            .iter()
            .for_each(|name| self.named(name, depth));
        Some(())
    }

    fn named(&mut self, name: &str, depth: u8) {
        if depth > 0 && self.goal == Goal::Everything {
            self.found.entries.names.push(short(name));
        }
    }

    fn file(&mut self, name: &str, packed: &mut dyn Read, depth: u8) {
        self.named(name, depth);
        let named = file::kind_from_name(name);
        let is_program = named.is_some_and(file::is_program);
        let is_app = named == Some(FileKind::AndroidApp);
        let lower = name.to_ascii_lowercase();
        if CODE_PIECES.iter().any(|piece| lower.ends_with(piece))
            || self.goal == Goal::Everything && is_program && !is_app
            || self.goal == Goal::Apps && is_split(name)
        {
            return;
        }
        let mut head = Vec::new();
        if packed.take(HEAD_BYTES).read_to_end(&mut head).is_err() {
            self.found.entries.cut = true;
            return;
        }
        let known = file::kind_from_bytes(&head);
        // A zip's own pages are read elsewhere.
        let is_page = self.goal == Goal::Everything
            && (named == Some(FileKind::WebPage) || known == Some(FileKind::WebPage))
            && (depth > 0 || !self.is_zip);
        let whole = match self.goal {
            Goal::Apps => head.starts_with(ZIP),
            Goal::Everything | Goal::Program => {
                // The start doesn't tell an app or an installer from a document.
                is_app
                    || is_page
                    || head.starts_with(ZIP)
                    || head.starts_with(OLE)
                    || head.starts_with(file::RTF)
                    || known == Some(FileKind::Archive)
                    || self.goal == Goal::Program
                        && (is_program || known.is_some_and(file::is_installable))
            }
        };
        if !whole {
            self.found.entries.cut |= named == Some(FileKind::Archive);
            self.tell(name, known);
            return;
        }
        let mut bytes = head;
        let most = self.left.saturating_sub(HEAD_BYTES);
        let read = packed.take(most).read_to_end(&mut bytes);
        if read.is_err() || read.is_ok_and(|read| read as u64 == most) {
            self.found.entries.cut = true;
            self.tell(name, known);
            return;
        }
        let real = file::kind_from_bytes(&bytes);
        let held = bytes.len() as u64;
        self.left -= held;
        match real {
            Some(FileKind::Archive) if self.goal == Goal::Apps => {}
            Some(FileKind::Archive) if !is_program || is_app => match depth + 1 < MAX_DEPTH {
                true => self.open(&bytes, depth + 1),
                false => self.found.entries.cut = true,
            },
            Some(FileKind::AndroidApp) if self.goal != Goal::Program => {
                match self.found.apps.len() < MAX_APPS {
                    true => {
                        let _turn = self.turn();
                        self.found.apps.push(inside::single_app(&bytes));
                    }
                    false => self.found.entries.cut |= !is_split(name),
                }
            }
            Some(FileKind::Document) if self.goal == Goal::Everything => {
                let _turn = self.turn();
                let document = inside::document(&bytes);
                self.found.entries.encrypted |= document.locked;
                self.found.signals.extend(document.signals);
            }
            _ if is_page => match bytes.len() <= MAX_PAGE_BYTES {
                true => {
                    let _turn = self.turn();
                    let page = inside::web_page(&bytes);
                    self.found.signals.extend(page.signals);
                }
                false => self.found.entries.cut = true,
            },
            _ => self.found.entries.cut |= named == Some(FileKind::Archive) && real.is_none(),
        }
        self.left += held;
        self.tell(name, real);
        let installable = real.is_some_and(file::is_installable);
        if self.goal == Goal::Program && (is_program || installable) {
            self.programs += 1;
            let disguised = !is_program || file::disguise_inside(name).is_some();
            if self.program.is_none() || disguised {
                self.program = Some(Program {
                    name: short(name),
                    fingerprint: scan::fingerprint(&bytes),
                    makers: maker::makers(&bytes),
                    disguised,
                });
            }
        }
    }

    fn tell(&mut self, name: &str, real: Option<FileKind>) {
        let named_so = file::kind_from_name(name).is_some_and(file::is_program);
        if let Some(real) = real.filter(|&real| !named_so && file::is_installable(real)) {
            self.found.programs.push((short(name), real));
        }
    }
}

/// The end of a name, which tells its type.
fn short(name: &str) -> String {
    let mut from = name.len().saturating_sub(MAX_NAME_BYTES);
    while !name.is_char_boundary(from) {
        from += 1;
    }
    name[from..].to_owned()
}

/// The parts of an app bundle for one language or phone.
fn is_split(name: &str) -> bool {
    name.starts_with("config.") || name.starts_with("split_")
}

#[cfg(test)]
mod tests {
    use super::super::file::tests::{gzipped, sevenz_with, tar_with};
    use super::super::file::{Content, FileInfo, Scans, Unread, inspect, packed_fingerprint};
    use super::super::inside::Power;
    use super::super::inside::tests::{manifest, zipped};
    use super::super::{Check, Subject};
    use super::*;

    const EXE: &[u8] = b"MZ\x90\0 program";
    const TEXT: &[u8] = b"See you at the river";

    fn check(name: &str, bytes: &[u8]) -> Check {
        inspect(name, None, Content::Bytes(bytes), Scans::default())
    }

    fn info(check: &Check) -> &FileInfo {
        match &check.subject {
            Subject::File(file) => file,
            _ => panic!("not a file"),
        }
    }

    fn app(package: &str, permissions: &[&str]) -> Vec<u8> {
        zipped(&[("AndroidManifest.xml", &manifest(package, permissions))])
    }

    fn game() -> Vec<u8> {
        app("org.example.game", &["android.permission.INTERNET"])
    }

    fn trojan() -> Vec<u8> {
        app(
            "com.aba.update",
            &[
                "android.permission.RECEIVE_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
            ],
        )
    }

    #[test]
    fn programs_named_as_documents_are_found_in_every_archive() {
        let files: &[(&str, &[u8])] = &[("notes.txt", TEXT), ("invoice.pdf", EXE)];
        for (name, bytes) in [
            ("a.zip", zipped(files)),
            ("a.7z", sevenz_with(files)),
            ("a.tar", tar_with(files)),
            ("a.tgz", gzipped(None, &tar_with(files))),
            ("a.gz", gzipped(Some("invoice.pdf"), EXE)),
        ] {
            let found = check(name, &bytes);
            let disguise = Signal::DisguisedInArchive {
                shown: FileKind::Pdf,
                real: FileKind::WindowsProgram,
            };
            assert_eq!(found.signals, [disguise], "{name}");
            assert_eq!(info(&found).inside, [FileKind::WindowsProgram], "{name}");
            let (looked_up, print, _) = packed_fingerprint(&bytes).unwrap();
            assert_eq!(looked_up, "invoice.pdf", "{name}");
            assert_eq!(print, scan::fingerprint(EXE), "{name}");
        }
    }

    #[test]
    fn apps_and_installers_with_other_names_are_found() {
        let found = check("a.zip", &zipped(&[("invoice.docx", &trojan())]));
        assert!(found.signals.contains(&Signal::DisguisedInArchive {
            shown: FileKind::Document,
            real: FileKind::AndroidApp,
        }));
        assert!(found.signals.contains(&Signal::StealsCodes));
        let found = check("a.zip", &zipped(&[("data.bin", EXE)]));
        assert_eq!(found.signals, [Signal::ProgramInArchive]);
    }

    #[test]
    fn ordinary_files_inside_archives_stay_quiet() {
        let document = zipped(&[("[Content_Types].xml", b"<Types/>")]);
        let files: &[(&str, &[u8])] = &[
            ("notes.txt", TEXT),
            ("letter.docx", &document),
            ("photo.jpg", b"\xff\xd8\xff\xe0"),
            ("Main.class", b"\xca\xfe\xba\xbe"),
            ("lib/libapp.so", b"\x7fELF"),
            ("gradlew", b"#!/bin/sh"),
        ];
        for (name, bytes) in [
            ("a.zip", zipped(files)),
            ("a.7z", sevenz_with(files)),
            ("a.tar.gz", gzipped(None, &tar_with(files))),
            ("a.zip", zipped(&[("b.zip", &zipped(files))])),
        ] {
            let found = check(name, &bytes);
            assert_eq!(found.signals, [], "{name}");
            assert_eq!(info(&found).unread, None, "{name}");
            assert_eq!(packed_fingerprint(&bytes), None, "{name}");
        }
    }

    #[test]
    fn archives_inside_archives_are_opened() {
        let inner = zipped(&[("update.apk", &trojan())]);
        for bytes in [
            zipped(&[("b.zip", &inner)]),
            zipped(&[("b.7z", &sevenz_with(&[("update.apk", &trojan())]))]),
            sevenz_with(&[("b.zip", &inner)]),
            zipped(&[("photo.jpg", &inner)]),
            zipped(&[("c.zip", &zipped(&[("b.zip", &inner)]))]),
        ] {
            let found = check("a.zip", &bytes);
            assert!(found.signals.contains(&Signal::ProgramInArchive));
            assert!(found.signals.contains(&Signal::StealsCodes));
            assert_eq!(info(&found).unread, None);
            assert_eq!(packed_fingerprint(&bytes).unwrap().0, "update.apk");
        }
    }

    #[test]
    fn archives_too_deep_or_damaged_say_so() {
        let mut deep = zipped(&[("update.apk", &trojan())]);
        for _ in 0..4 {
            deep = zipped(&[("b.zip", &deep)]);
        }
        for bytes in [deep, zipped(&[("b.rar", b"Rar? no")])] {
            assert_eq!(info(&check("a.zip", &bytes)).unread, Some(Unread::Part));
        }
    }

    #[test]
    fn a_harmless_app_in_front_hides_nothing() {
        for name in ["a.zip", "a.xapk"] {
            let bytes = zipped(&[("game.apk", &game()), ("update.apk", &trojan())]);
            let found = check(name, &bytes);
            assert!(found.signals.contains(&Signal::StealsCodes), "{name}");
            let powers = &info(&found).powers;
            assert_eq!(*powers, [Power::ReadsSms, Power::ControlsScreen], "{name}");
        }
        let bytes = zipped(&[("setup.exe", EXE), ("invoice.pdf", b"MZ another")]);
        assert_eq!(packed_fingerprint(&bytes).unwrap().0, "invoice.pdf");
    }

    #[test]
    fn an_app_hidden_in_an_app_is_found() {
        let own = manifest("org.example.game", &[]);
        for name in ["assets/base.apk", "assets/data.bin"] {
            let app = zipped(&[("AndroidManifest.xml", &own), (name, &trojan())]);
            let found = check("game.apk", &app);
            assert!(found.signals.contains(&Signal::ProgramInArchive), "{name}");
            assert!(found.signals.contains(&Signal::StealsCodes), "{name}");
            let package = info(&found).package.as_deref();
            assert_eq!(package, Some("org.example.game"), "{name}");
        }
        let assets = zipped(&[("page.html", b"<html>")]);
        let app = zipped(&[("AndroidManifest.xml", &own), ("assets/a.zip", &assets)]);
        let found = check("game.apk", &app);
        assert_eq!(found.signals, [Signal::DangerousFile(FileKind::AndroidApp)]);
        assert_eq!(info(&found).unread, None);
    }

    #[test]
    fn pages_and_documents_in_archives_within_are_read() {
        let page: &[u8] = br#"<html><form action="https://api.telegram.org/bot1:a/sendMessage">
            <input type="password"></form></html>"#;
        let direct = check("login.html", page).signals;
        let macros = zipped(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/vbaProject.bin", b"x"),
        ]);
        let files: &[(&str, &[u8])] = &[("login.html", page), ("letter.docx", &macros)];
        for bytes in [
            sevenz_with(files),
            tar_with(files),
            zipped(&[("b.zip", &zipped(files))]),
        ] {
            let found = check("a.zip", &bytes).signals;
            assert!(found.contains(&Signal::MacroDocument), "{found:?}");
            let caught = |signal: &Signal| signal.is_hard();
            assert!(
                direct.iter().any(caught) && found.iter().any(caught),
                "{found:?}"
            );
        }
    }

    #[test]
    fn a_bundle_inside_a_zip_is_opened() {
        let bundle = zipped(&[("config.en.apk", &game()), ("base.apk", &trojan())]);
        let found = check("a.zip", &zipped(&[("game.xapk", &bundle)]));
        assert!(found.signals.contains(&Signal::StealsCodes));
        assert_eq!(info(&found).unread, None);
    }

    #[test]
    fn long_names_in_a_tar_are_read_but_not_kept_whole() {
        let mut tar = tar::Builder::new(Vec::new());
        for name in [
            format!("{}invoice.pdf", "a/".repeat(100)),
            "b".repeat(3_000),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(EXE.len() as u64);
            tar.append_data(&mut header, name, EXE).unwrap();
        }
        let tar = tar.into_inner().unwrap();
        let found = look(&zipped(&[("b.tar", &tar)]));
        assert!(found.programs[0].0.ends_with("/invoice.pdf"));
        let longest = found.entries.names.iter().map(String::len).max();
        assert_eq!(longest, Some(MAX_NAME_BYTES));
    }

    #[test]
    fn a_long_name_outlasts_the_header_after_it() {
        let mut tar = tar::Builder::new(Vec::new());
        let mut add = |kind, bytes: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            tar.append(&header, bytes).unwrap();
        };
        add(tar::EntryType::GNULongName, b"photo.jpg\0");
        add(tar::EntryType::GNULongLink, b"x\0");
        add(tar::EntryType::Regular, EXE);
        let found = look(&zipped(&[("b.tar", &tar.into_inner().unwrap())]));
        assert_eq!(found.programs[0].0, "photo.jpg");
    }

    #[test]
    fn a_bomb_inside_an_archive_is_cut_short() {
        let mut bomb = ZIP.to_vec();
        bomb.resize(151 * 1024 * 1024, 0);
        let started = Instant::now();
        let bytes = zipped(&[("b.zip", &bomb)]);
        let packed_in = started.elapsed();
        assert_eq!(info(&check("a.zip", &bytes)).unread, Some(Unread::Part));
        assert!(started.elapsed() - packed_in < 4 * ARCHIVE_BUDGET);
    }
}
