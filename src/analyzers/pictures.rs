//! Pictures inside PDFs, searched for QR codes.

use std::io::Read;
use std::sync::LazyLock;
use std::time::Instant;

use flate2::read::ZlibDecoder;
use image::{DynamicImage, GrayImage, ImageDecoder};
use regex::bytes::Regex;
use tokio::sync::{Semaphore, SemaphorePermit};

use super::inside::ARCHIVE_BUDGET;
use super::khqr;

const MAX_HEADER: usize = 2_000;
const MAX_PIXELS: u64 = 60_000_000;
const MAX_RAW_BYTES: u64 = 256 * 1024 * 1024;
/// Room for a 108-megapixel phone photo, also a progressive one.
const MAX_OPEN_BYTES: u64 = 640 * MB;
/// A progressive JPEG goes over its pixels again for every scan; most have about ten.
const MAX_SCANNED_PIXELS: u64 = 2_000_000_000;
/// The biggest JPEG packed once more in a PDF.
const MAX_PACKED_JPEG_BYTES: u64 = 32 * MB;
const MAX_EXTRAS_BYTES: u64 = 8 * MB;
/// The code tables of a real WebP take far less.
const MAX_TABLES_BYTES: usize = 512 * 1024;
/// Where the packed data of a WebP with nothing else in it starts.
const WEBP_DATA: usize = 20;
const MB: u64 = 1024 * 1024;
/// The smallest QR code has 21 squares a side, and some PDFs store one pixel per square.
const MIN_SIDE: u32 = 21;
/// Below this a picture is likely an icon, so failing to open it isn't worth a mention.
const ICON_SIDE: u32 = 100;

static STREAM_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)>>\s*stream\r?\n").expect("valid regex"));
static STREAM_END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)endstream").expect("valid regex"));
static IS_PICTURE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)/Subtype\s*/Image\b").expect("valid regex"));
static FILTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)/(ASCIIHex|ASCII85|LZW|Flate|RunLength|CCITTFax|JBIG2|DCT|JPX|Crypt)Decode")
        .expect("valid regex")
});
/// The second group is there when the number is kept in another object.
static NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)/(Width|Height|BitsPerComponent|Predictor)\s+(\d{1,6})\b(\s+\d+\s+R)?")
        .expect("valid regex")
});
static MASK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)/ImageMask\s+true").expect("valid regex"));

/// Held while up to `bytes` are unpacked or decoded, so many files at once can't fill the memory.
/// Less than a megabyte never waits. Moves `started` on by the wait, which counts for no budget.
pub(super) fn room(bytes: u64, started: &mut Instant) -> SemaphorePermit<'static> {
    static ROOM: Semaphore = Semaphore::const_new((MAX_OPEN_BYTES / MB) as usize);
    let asked = Instant::now();
    let room = ROOM.acquire_many((bytes.min(MAX_OPEN_BYTES) / MB) as u32);
    let room = futures::executor::block_on(tokio::task::unconstrained(room));
    *started += asked.elapsed();
    room.expect("never closed")
}

/// The most that `bytes` can unpack to, but at most `cap`.
pub(super) fn unpacked(bytes: &[u8], cap: u64) -> u64 {
    const MAX_RATIO: u64 = 1032;
    (bytes.len() as u64 * MAX_RATIO).min(cap)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Pictures {
    #[default]
    None,
    /// All were searched for QR codes; words in them still aren't read.
    Searched,
    /// Some couldn't be opened.
    Unread,
}

/// One stream of a PDF: its settings, its data, and where both sit in the file.
pub(super) struct Stream<'a> {
    settings: &'a [u8],
    pub data: &'a [u8],
    pub start: usize,
    pub end: usize,
}

pub(super) fn streams(bytes: &[u8]) -> impl Iterator<Item = Stream<'_>> {
    let mut from = 0;
    std::iter::from_fn(move || {
        let start = STREAM_START.find_at(bytes, from)?;
        let end = STREAM_END.find_at(bytes, start.end())?;
        let earliest = start.start().saturating_sub(MAX_HEADER).max(from);
        from = end.end();
        let before = &bytes[earliest..start.end()];
        let object = before.windows(3).rposition(|part| part == b"obj");
        Some(Stream {
            settings: &before[object.unwrap_or(0)..],
            data: &bytes[start.end()..end.start()],
            start: start.end(),
            end: end.start(),
        })
    })
}

impl Stream<'_> {
    fn number(&self, name: &str) -> Option<u32> {
        let found = NUMBER
            .captures_iter(self.settings)
            .find(|found| &found[1] == name.as_bytes() && found.get(3).is_none())?;
        std::str::from_utf8(&found[2]).ok()?.parse().ok()
    }

    /// `started` is as in `room`.
    fn picture(&self, started: &mut Instant) -> Option<Opened> {
        let filters: Vec<&[u8]> = FILTER
            .captures_iter(self.settings)
            .filter_map(|found| Some(found.get(1)?.as_bytes()))
            .collect();
        match filters.as_slice() {
            [b"DCT"] => open(self.data, started),
            [b"Flate", b"DCT"] => {
                // All of it, since what the JPEG takes is only known once it is unpacked.
                let room = room(MAX_OPEN_BYTES, started);
                let jpeg = inflate(self.data, MAX_PACKED_JPEG_BYTES);
                let decoder = decoder(&jpeg)?;
                cost(&jpeg, &decoder)?;
                tables_come_early(&jpeg).then_some(())?;
                decode(decoder, room)
            }
            [b"Flate"] => {
                let raw = unpacked(self.data, self.plain_cap()?);
                let room = room(self.plain_cost(raw)?, started);
                Some(ready(self.plain(inflate(self.data, raw))?, room))
            }
            [] => {
                let room = room(self.plain_cost(self.data.len() as u64)?, started);
                Some(ready(self.plain(self.data.to_vec())?, room))
            }
            _ => None,
        }
    }

    /// The memory `plain` takes: the bytes twice, for the copy without its row filters, and the
    /// pixels as numbers and as shades.
    fn plain_cost(&self, raw: u64) -> Option<u64> {
        let pixels = u64::from(self.number("Width")?) * u64::from(self.number("Height")?);
        (pixels <= MAX_PIXELS).then_some(2 * raw + 3 * pixels)
    }

    /// The most bytes `plain` accepts, plus one to tell when there are more.
    fn plain_cap(&self) -> Option<u64> {
        let (width, height) = (self.number("Width")?, self.number("Height")?);
        Some(((u64::from(width) * 4 + 1) * u64::from(height) + 3).min(MAX_RAW_BYTES))
    }

    /// A picture stored as bare pixels, as shades of gray stretched from black to white. A palette's
    /// colours aren't looked up, since stretching its numbers already tells two colours apart.
    fn plain(&self, mut raw: Vec<u8>) -> Option<GrayImage> {
        let (width, height) = (self.number("Width")?, self.number("Height")?);
        let bits = match self.number("BitsPerComponent") {
            _ if MASK.is_match(self.settings) => 1,
            Some(bits @ (1 | 2 | 4 | 8)) => bits as usize,
            None => 8,
            Some(_) => return None,
        };
        let filtered = match self.number("Predictor") {
            None | Some(1) => 0,
            Some(10..=15) => 1,
            Some(_) => return None,
        };
        let (columns, rows) = (width as usize, height as usize);
        let row_bytes = |colors: usize| (columns * colors * bits).div_ceil(8);
        // A line break before "endstream" can add a byte or two.
        let colors = [1, 3, 4].into_iter().find(|&colors| {
            let size = (row_bytes(colors) + filtered) * rows;
            (size..=size + 2).contains(&raw.len())
        })?;
        let row = row_bytes(colors);
        if filtered == 1 {
            raw = unfilter(&raw, row, (colors * bits).div_ceil(8))?;
        }
        let sample = |line: &[u8], at: usize| {
            let bit = at * bits;
            let shift = 8 - bits - bit % 8;
            let value = (line[bit / 8] >> shift) & (0xffu16 >> (8 - bits)) as u8;
            u16::from(value)
        };
        let mut shades = Vec::with_capacity(columns * rows);
        for line in raw.chunks_exact(row).take(rows) {
            shades.extend((0..columns).map(|column| {
                let sum: u16 = (0..colors.min(3))
                    .map(|color| sample(line, column * colors + color))
                    .sum();
                let ink = if colors == 4 {
                    3 * sample(line, column * colors + 3)
                } else {
                    0
                };
                sum + ink
            }));
        }
        let (low, high) = (*shades.iter().min()?, *shades.iter().max()?);
        let spread = (high - low).max(1);
        let gray = shades
            .iter()
            .map(|shade| (u32::from(shade - low) * 255 / u32::from(spread)) as u8)
            .collect();
        GrayImage::from_raw(width, height, gray)
    }
}

pub(super) fn inflate(data: &[u8], cap: u64) -> Vec<u8> {
    let mut out = Vec::new();
    // Readers show what they can of a damaged stream, so what came out still counts.
    let _ = ZlibDecoder::new(data).take(cap).read_to_end(&mut out);
    out
}

/// Undoes PNG's row filters.
fn unfilter(raw: &[u8], row: usize, step: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut above = vec![0; row];
    for line in raw.chunks_exact(row + 1) {
        let (kind, line) = (line[0], &line[1..]);
        let mut current = vec![0u8; row];
        for at in 0..row {
            let left = if at >= step { current[at - step] } else { 0 };
            let corner = if at >= step { above[at - step] } else { 0 };
            let up = above[at];
            let guess = match kind {
                0 => 0,
                1 => left,
                2 => up,
                3 => u8::midpoint(left, up),
                4 => paeth(left, up, corner),
                _ => return None,
            };
            current[at] = line[at].wrapping_add(guess);
        }
        out.extend(&current);
        above = current;
    }
    Some(out)
}

fn paeth(left: u8, up: u8, corner: u8) -> u8 {
    let guess = i16::from(left) + i16::from(up) - i16::from(corner);
    let off = |value: u8| (guess - i16::from(value)).abs();
    if off(left) <= off(up) && off(left) <= off(corner) {
        left
    } else if off(up) <= off(corner) {
        up
    } else {
        corner
    }
}

/// A picture ready to be searched, and the room to do it in.
type Opened = (GrayImage, SemaphorePermit<'static>);

fn ready(picture: GrayImage, mut room: SemaphorePermit<'static>) -> Opened {
    let picture = khqr::framed(picture);
    // The search makes a copy and a map of it.
    let needed = (3 * picture.len() as u64).div_ceil(MB) as usize;
    let kept = room.split(needed.min(room.num_permits()));
    (picture, kept.unwrap_or(room))
}

/// A JPEG, PNG or WebP in shades of gray, unless opening it takes too much memory or work.
/// `started` is as in `room`.
pub(super) fn open(bytes: &[u8], started: &mut Instant) -> Option<Opened> {
    let decoder = decoder(bytes)?;
    let room = room(cost(bytes, &decoder)?, started);
    tables_come_early(bytes).then_some(())?;
    decode(decoder, room)
}

fn decoder(bytes: &[u8]) -> Option<impl ImageDecoder> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    // For what a PNG holds beside its pixels, which is unpacked right here.
    limits.max_alloc = Some(MAX_EXTRAS_BYTES);
    reader.limits(limits);
    reader.into_decoder().ok()
}

/// Whether the code tables of a big lossless WebP all fit into its start, as `webp_kept` counts on.
/// Only then does unpacking just the start give any pixels.
fn tables_come_early(bytes: &[u8]) -> bool {
    let end = WEBP_DATA + MAX_TABLES_BYTES;
    if !is_plain_lossless(bytes) || bytes.len() <= end {
        return true;
    }
    let mut start = bytes[..end].to_vec();
    start[4..8].copy_from_slice(&(end as u32 - 8).to_le_bytes());
    start[16..20].copy_from_slice(&(MAX_TABLES_BYTES as u32).to_le_bytes());
    // Marked as see-through, it is unpacked right into `pixels`, which keep what came before the end.
    start[WEBP_DATA + 4] |= 0x10;
    let Some(decoder) = decoder(&start) else {
        return false;
    };
    let mut pixels = vec![0; decoder.total_bytes() as usize];
    let _ = decoder.read_image(&mut pixels);
    pixels.iter().any(|&byte| byte != 0)
}

/// A WebP that is nothing but one lossless picture.
fn is_plain_lossless(bytes: &[u8]) -> bool {
    bytes.starts_with(b"RIFF") && bytes.get(8..16) == Some(b"WEBPVP8L")
}

fn decode(decoder: impl ImageDecoder, room: SemaphorePermit<'static>) -> Option<Opened> {
    let picture = DynamicImage::from_decoder(decoder).ok()?;
    Some(ready(gray(picture)?, room))
}

/// The memory it takes to decode a picture, or None when that is too much memory or work.
fn cost(bytes: &[u8], decoder: &impl ImageDecoder) -> Option<u64> {
    let (width, height) = decoder.dimensions();
    let pixels = u64::from(width) * u64::from(height);
    let kept = match bytes {
        [0xff, 0xd8, ..] => jpeg_kept(bytes, width, height)?,
        [b'R', b'I', b'F', b'F', ..] => webp_kept(bytes, pixels),
        _ => 0,
    };
    // Then it is turned gray, in two steps when parts are see-through.
    let copies = 1 + u64::from(decoder.color_type().has_alpha());
    let cost = decoder.total_bytes() + kept.max(copies * pixels);
    (cost <= MAX_OPEN_BYTES).then_some(cost)
}

/// The memory a WebP needs beside its pixels: copies of them, more for an animation, and tables of
/// up to 4 KB that a lossless one can ask for in 12 bytes each. A lossy one is unpacked by the
/// size it gives itself, which may not be the picture's.
fn webp_kept(bytes: &[u8], pixels: u64) -> u64 {
    if is_plain_lossless(bytes) {
        return 8 * pixels + 360 * bytes.len().min(MAX_TABLES_BYTES) as u64;
    }
    let copies = match bytes.windows(4).any(|part| part == b"ANMF") {
        true => 12,
        false => 8,
    };
    let (mut packed, mut inner) = (0, 0);
    for at in 0..bytes.len().saturating_sub(8) {
        match &bytes[at..at + 4] {
            b"VP8L" | b"ALPH" => {
                let size = [at + 4, at + 5, at + 6, at + 7].map(|at| bytes[at]);
                packed = packed.max(u32::from_le_bytes(size));
            }
            b"VP8 " if bytes.len() >= at + 18 => {
                let side = |at: usize| u64::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
                let sides = (side(at + 14) & 0x3fff, side(at + 16) & 0x3fff);
                inner = inner.max(sides.0 * sides.1);
            }
            _ => {}
        }
    }
    let packed = u64::from(packed).min(bytes.len() as u64);
    copies * pixels + 2 * inner + 360 * packed
}

/// The memory a JPEG needs beside its pixels, which is a lot when its scans build on each other,
/// or None when there are too many scans. Reads more into odd bytes rather than less, since a
/// crafted file may hide its real start from us.
fn jpeg_kept(bytes: &[u8], width: u32, height: u32) -> Option<u64> {
    let pixels = u64::from(width) * u64::from(height);
    let is_scan = |part: &&[u8]| {
        part[..2] == [0xda, 0] && (1..=4).contains(&part[3]) && part[2] == 6 + 2 * part[3]
    };
    let scans: Vec<u8> = bytes
        .windows(4)
        .filter(is_scan)
        .map(|part| part[3])
        .collect();
    let fewest = scans.iter().min();
    let ([_, _, h1, h2], [_, _, w1, w2]) = (height.to_be_bytes(), width.to_be_bytes());
    let mut most = None;
    for at in 3..bytes.len().saturating_sub(5) {
        if bytes[at..at + 5] != [8, h1, h2, w1, w2] {
            continue;
        }
        let colors = bytes[at + 5];
        let samples = || {
            let parts = bytes[at + 6..]
                .as_chunks::<3>()
                .0
                .iter()
                .take(colors.into());
            parts.map(|part| (u64::from(part[1] >> 4), u64::from(part[1] & 15)))
        };
        let builds_on =
            !matches!(bytes[at - 3], 0xc0 | 0xc1) || fewest.is_some_and(|&n| n < colors);
        let kept = if builds_on {
            if pixels * scans.len() as u64 > MAX_SCANNED_PIXELS {
                return None;
            }
            let across = samples().map(|(across, _)| across).max()?;
            let down = samples().map(|(_, down)| down).max()?;
            let all: u64 = samples().map(|(across, down)| across * down).sum();
            2 * pixels * all / (across * down).max(1)
        } else {
            0
        };
        most = most.max(Some(kept));
    }
    most
}

fn gray(picture: DynamicImage) -> Option<GrayImage> {
    if !picture.color().has_alpha() {
        return Some(picture.into_luma8());
    }
    let picture = picture.into_luma_alpha8();
    let (width, height) = picture.dimensions();
    let on_white = |&image::LumaA([shade, alpha]): &image::LumaA<u8>| {
        ((u32::from(shade) * u32::from(alpha) + 255 * (255 - u32::from(alpha))) / 255) as u8
    };
    GrayImage::from_raw(width, height, picture.pixels().map(on_white).collect())
}

pub(super) fn is_picture(stream: &Stream) -> bool {
    IS_PICTURE.is_match(stream.settings)
}

pub(super) fn qr_codes(bytes: &[u8]) -> (Vec<String>, Pictures) {
    let mut started = Instant::now();
    let mut found: Vec<String> = Vec::new();
    let mut state = Pictures::None;
    for stream in streams(bytes).filter(is_picture) {
        let sides = (stream.number("Width"), stream.number("Height"));
        let side = match sides {
            (Some(width), Some(height)) => width.min(height),
            _ => ICON_SIDE,
        };
        if side < MIN_SIDE {
            continue;
        }
        let picture = (started.elapsed() < ARCHIVE_BUDGET)
            .then(|| stream.picture(&mut started))
            .flatten();
        match picture {
            Some((picture, _room)) => {
                for payload in khqr::payloads_from_framed(picture, started + ARCHIVE_BUDGET) {
                    if !found.contains(&payload) {
                        found.push(payload);
                    }
                }
                if started.elapsed() > ARCHIVE_BUDGET {
                    state = Pictures::Unread;
                } else if side >= ICON_SIDE && state == Pictures::None {
                    state = Pictures::Searched;
                }
            }
            None if side >= ICON_SIDE => state = Pictures::Unread,
            None => {}
        }
    }
    found.truncate(khqr::MAX_QRS_PER_IMAGE);
    (found, state)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::time::Duration;

    use super::*;
    use crate::analyzers::khqr::tests::ABA_MERCHANT;

    fn qr() -> image::GrayImage {
        let png = khqr_core::to_png(ABA_MERCHANT, 400).unwrap();
        image::load_from_memory(&png).unwrap().into_luma8()
    }

    fn object(settings: &str, data: &[u8]) -> Vec<u8> {
        let mut out =
            format!("4 0 obj<</Type/XObject/Subtype/Image{settings}>>stream\n").into_bytes();
        out.extend(data);
        out.extend(b"\nendstream endobj\n");
        out
    }

    fn deflated(data: &[u8]) -> Vec<u8> {
        let mut out = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        out.write_all(data).unwrap();
        out.finish().unwrap()
    }

    pub fn pdf_with_qr() -> Vec<u8> {
        let mut jpeg = Vec::new();
        qr().write_to(
            &mut std::io::Cursor::new(&mut jpeg),
            image::ImageFormat::Jpeg,
        )
        .unwrap();
        let (width, height) = qr().dimensions();
        let mut pdf = b"%PDF-1.7\n".to_vec();
        pdf.extend(object(
            &format!("/Width {width}/Height {height}/Filter/DCTDecode"),
            &jpeg,
        ));
        pdf
    }

    /// The start of a JPEG: its kind of frame, sides, the sampling of each colour, and how many
    /// scans there are, each with one colour after the first `whole` ones.
    fn jpeg(
        kind: u8,
        (width, height): (u16, u16),
        samples: &[u8],
        whole: usize,
        scans: usize,
    ) -> Vec<u8> {
        let colors = samples.len() as u8;
        let mut out = vec![0xff, 0xd8, 0xff, 0xdb, 0, 67, 0];
        out.extend([1; 64]);
        out.extend([0xff, kind, 0, 8 + 3 * colors, 8]);
        out.extend(height.to_be_bytes());
        out.extend(width.to_be_bytes());
        out.push(colors);
        out.extend((1..).zip(samples).flat_map(|(id, &sample)| [id, sample, 0]));
        for scan in 0..scans {
            let colors = if scan < whole { colors } else { 1 };
            out.extend([0xff, 0xda, 0, 6 + 2 * colors, colors]);
            out.extend((1..=colors).flat_map(|id| [id, 0]));
            out.extend([0, 63, 0, 0]);
        }
        out
    }

    #[test]
    fn made_up_headers_in_a_picture_take_no_time() {
        let mut picture = jpeg(0xc0, (64, 64), &[0x11], 1, 1);
        for _ in 0..500_000 {
            picture.extend([0xda, 0, 14, 4]);
        }
        for _ in 0..200_000 {
            picture.extend([0xc0, 0, 17, 8, 0, 64, 0, 64, 1]);
        }
        let start = std::time::Instant::now();
        jpeg_kept(&picture, 64, 64);
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }

    #[test]
    fn pictures_that_take_too_much_to_open_are_refused() {
        let (baseline, progressive) = (0xc0, 0xc2);
        let (rgb, phone) = (&[0x11, 0x11, 0x11][..], &[0x22, 0x11, 0x11][..]);
        let (small, big) = ((4000, 3000), (12000, 9000));
        for (kind, sides, samples, whole, scans, opened) in [
            (baseline, small, phone, 1, 1, true),
            (baseline, big, phone, 1, 1, true),
            (baseline, big, rgb, 1, 1, true),
            (progressive, small, rgb, 1, 10, true),
            (progressive, big, phone, 1, 10, true),
            (progressive, (65000, 8000), &[0x11][..], 1, 1, false),
            (progressive, big, phone, 1, 90, false),
            // Its colours come one after another, so all of it is kept until the last.
            (baseline, (12000, 12000), rgb, 1, 1, true),
            (baseline, (12000, 12000), rgb, 0, 3, false),
            (baseline, (20000, 20000), phone, 1, 1, false),
        ] {
            let jpeg = jpeg(kind, sides, samples, whole, scans);
            let reader = image::ImageReader::new(std::io::Cursor::new(&jpeg));
            let decoder = reader
                .with_guessed_format()
                .unwrap()
                .into_decoder()
                .unwrap();
            let case = format!("{kind:x} {sides:?} {samples:?} {scans}");
            assert_eq!(cost(&jpeg, &decoder).is_some(), opened, "{case}");
        }
    }

    #[test]
    fn a_webp_is_counted_with_all_it_unpacks() {
        let chunk = |name: &[u8; 4], body: &[u8]| {
            let size = (body.len() as u32).to_le_bytes();
            [name, &size, body].concat()
        };
        let webp = |chunks: &[Vec<u8>]| {
            let body = chunks.concat();
            let size = (body.len() as u32 + 4).to_le_bytes();
            [b"RIFF", &size, &b"WEBP"[..], &body].concat()
        };
        let lossless = |side: u32, rest: usize| {
            let sides = (side - 1) | (side - 1) << 14;
            let body = [&[0x2f], &sides.to_le_bytes()[..], &vec![0; rest]].concat();
            chunk(b"VP8L", &body)
        };
        let canvas = |flags: u8, side: u32| {
            let side = &(side - 1).to_le_bytes()[..3];
            chunk(b"VP8X", &[&[flags, 0, 0, 0], side, side].concat())
        };
        let animated = |side: u32| {
            let sides = (side - 1).to_le_bytes();
            let place = [&[0; 6], &sides[..3], &sides[..3], &[0; 4]].concat();
            let frame = chunk(b"ANMF", &[place, lossless(side, 9)].concat());
            webp(&[canvas(2, side), chunk(b"ANIM", &[0; 6]), frame])
        };
        let lossy = |side: u16| {
            let side = side.to_le_bytes();
            chunk(
                b"VP8 ",
                &[&[0x10, 0, 0, 0x9d, 1, 0x2a], &side[..], &side].concat(),
            )
        };
        for (case, bytes, opened) in [
            ("sticker", webp(&[lossless(512, 100_000)]), true),
            ("photo", webp(&[lossless(4_000, 1_000_000)]), true),
            ("flat", webp(&[lossless(12_900, 9)]), false),
            (
                "many tables",
                webp(&[canvas(0, 8), lossless(8, 3_000_000)]),
                false,
            ),
            ("animation", animated(5_000), true),
            ("big animation", animated(6_900), false),
            (
                "the same size",
                webp(&[canvas(0, 4_000), lossy(4_000)]),
                true,
            ),
        ] {
            let decoder = decoder(&bytes).expect(case);
            assert_eq!(cost(&bytes, &decoder).is_some(), opened, "{case}");
        }
        let endless = webp(&[lossless(8, 3_000_000)]);
        assert!(!tables_come_early(&endless));
        // What is unpacked is much bigger than the picture says it is.
        let bytes = webp(&[canvas(0, 8), lossy(16_383)]);
        assert!(cost(&bytes, &decoder(&bytes).unwrap()).unwrap() > 400 * MB);
    }

    #[test]
    fn a_big_colour_profile_is_not_unpacked() {
        let mut png = Vec::new();
        let picture = image::GrayImage::new(8, 8);
        let mut out = std::io::Cursor::new(&mut png);
        picture.write_to(&mut out, image::ImageFormat::Png).unwrap();
        let profile = deflated(&vec![0; 2 * MAX_EXTRAS_BYTES as usize]);
        let chunk = [&b"iCCPp\0\0"[..], &profile].concat();
        let mut crc = flate2::Crc::new();
        crc.update(&chunk);
        let size = (chunk.len() as u32 - 4).to_be_bytes();
        let chunk = [&size[..], &chunk, &crc.sum().to_be_bytes()].concat();
        png.splice(33..33, chunk);
        let mut decoder = decoder(&png).expect("a picture without its profile");
        assert!(decoder.icc_profile().unwrap().is_none());
    }

    #[test]
    fn waiting_for_room_uses_up_no_budget() {
        let held = room(u64::MAX, &mut Instant::now());
        let waiting = std::thread::spawn(|| {
            let asked = Instant::now();
            let mut started = asked;
            drop(room(MB, &mut started));
            started - asked
        });
        std::thread::sleep(Duration::from_millis(200));
        drop(held);
        assert!(waiting.join().unwrap() >= Duration::from_millis(100));
    }

    #[test]
    fn qr_codes_in_jpeg_pictures_are_read() {
        assert_eq!(
            qr_codes(&pdf_with_qr()),
            (vec![ABA_MERCHANT.to_owned()], Pictures::Searched)
        );
    }

    #[test]
    fn qr_codes_in_plain_pictures_are_read_however_they_are_stored() {
        let qr = qr();
        let (width, height) = qr.dimensions();
        let gray = qr.as_raw().clone();
        let rgb: Vec<u8> = gray.iter().flat_map(|&v| [v, v, v]).collect();
        // Every row starts with its filter: 1 stores each byte as the step from the one before.
        let stepped: Vec<u8> = gray
            .chunks(width as usize)
            .flat_map(|row| {
                let before = std::iter::once(0).chain(row.iter().copied());
                let steps = row.iter().zip(before).map(|(&v, p)| v.wrapping_sub(p));
                std::iter::once(1).chain(steps).collect::<Vec<u8>>()
            })
            .collect();
        let bits: Vec<u8> = gray
            .chunks(width as usize)
            .flat_map(|row| {
                row.chunks(8)
                    .map(|eight| {
                        eight
                            .iter()
                            .enumerate()
                            .fold(0, |byte, (at, &v)| byte | (u8::from(v > 127) << (7 - at)))
                    })
                    .collect::<Vec<u8>>()
            })
            .collect();
        // A two-colour palette, where the numbers alone are nearly the same shade.
        let palette: Vec<u8> = gray.iter().map(|&v| u8::from(v > 127)).collect();
        for (settings, data) in [
            ("/ColorSpace/DeviceGray/BitsPerComponent 8", &gray),
            ("/ColorSpace/DeviceRGB/BitsPerComponent 8", &rgb),
            (
                "/BitsPerComponent 8/DecodeParms<</Predictor 15/Colors 1>>",
                &stepped,
            ),
            ("/ImageMask true/BitsPerComponent 1", &bits),
            (
                "/ColorSpace[/Indexed/DeviceRGB 1 9 0 R]/BitsPerComponent 8",
                &palette,
            ),
        ] {
            let settings = format!("/Width {width}/Height {height}/Filter/FlateDecode{settings}");
            assert_eq!(
                qr_codes(&object(&settings, &deflated(data))),
                (vec![ABA_MERCHANT.to_owned()], Pictures::Searched),
                "{settings}"
            );
        }
    }

    #[test]
    fn qr_codes_stored_one_pixel_per_square_are_read() {
        let qr = qr();
        let dark: Vec<(u32, u32)> = qr
            .enumerate_pixels()
            .filter(|(_, _, shade)| shade.0[0] < 128)
            .map(|(x, y, _)| (x, y))
            .collect();
        let left = dark.iter().map(|p| p.0).min().unwrap();
        let top = dark.iter().map(|p| p.1).min().unwrap();
        // The corner square is seven modules wide.
        let run = (left..)
            .take_while(|&x| qr.get_pixel(x, top).0[0] < 128)
            .count() as u32;
        let module = run / 7;
        let side = (dark.iter().map(|p| p.0).max().unwrap() - left + 1) / module;
        let small: Vec<u8> = (0..side * side)
            .map(|at| {
                let (x, y) = (at % side, at / side);
                qr.get_pixel(
                    left + x * module + module / 2,
                    top + y * module + module / 2,
                )
                .0[0]
            })
            .collect();
        let settings = format!("/Width {side}/Height {side}/Filter/FlateDecode/BitsPerComponent 8");
        let (found, _) = qr_codes(&object(&settings, &deflated(&small)));
        assert_eq!(found, [ABA_MERCHANT], "{side}");
    }

    #[test]
    fn pictures_that_cannot_be_opened_are_not_called_searched() {
        for settings in [
            "/Width 600/Height 600/Filter/JPXDecode",
            "/Width 600/Height 600/Filter/DCTDecode",
            "/Width 60000/Height 60000/Filter/FlateDecode/BitsPerComponent 8",
            "/Width 5 0 R/Height 600/Filter/DCTDecode",
        ] {
            let pdf = object(settings, b"not a picture");
            assert_eq!(qr_codes(&pdf), (vec![], Pictures::Unread), "{settings}");
        }
        let icon = object("/Width 24/Height 24/Filter/JPXDecode", b"x");
        assert_eq!(qr_codes(&icon), (vec![], Pictures::None));
        assert_eq!(qr_codes(b"%PDF-1.7\n"), (vec![], Pictures::None));
    }
}
