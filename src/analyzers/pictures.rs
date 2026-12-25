//! Pictures inside PDFs, searched for QR codes.

use std::io::Read;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use flate2::read::ZlibDecoder;
use image::GrayImage;
use regex::bytes::Regex;

use super::khqr;

const MAX_HEADER: usize = 2_000;
const MAX_PIXELS: u64 = 60_000_000;
const MAX_RAW_BYTES: u64 = 256 * 1024 * 1024;
/// Room for a 108-megapixel phone photo.
const MAX_OPEN_BYTES: u64 = 512 * 1024 * 1024;
/// The smallest QR code has 21 squares a side, and some PDFs store one pixel per square.
const MIN_SIDE: u32 = 21;
/// Below this a picture is likely an icon, so failing to open it isn't worth a mention.
const ICON_SIDE: u32 = 100;
const BUDGET: Duration = Duration::from_secs(15);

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

/// Held while something small may unpack to hundreds of MB, so many at once can't fill the memory.
pub(super) fn one_at_a_time() -> MutexGuard<'static, ()> {
    static UNPACKING: Mutex<()> = Mutex::new(());
    UNPACKING.lock().unwrap_or_else(PoisonError::into_inner)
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

    fn picture(&self) -> Option<GrayImage> {
        let filters: Vec<&[u8]> = FILTER
            .captures_iter(self.settings)
            .filter_map(|found| Some(found.get(1)?.as_bytes()))
            .collect();
        match filters.as_slice() {
            [b"DCT"] => open(self.data),
            [b"Flate", b"DCT"] => open(&inflate(self.data, MAX_RAW_BYTES)),
            [b"Flate"] => self.plain(inflate(self.data, self.plain_cap()?)),
            [] => self.plain(self.data.to_vec()),
            _ => None,
        }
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
        if u64::from(width) * u64::from(height) > MAX_PIXELS {
            return None;
        }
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

/// A JPEG, PNG or WebP in shades of gray, with a cap on the memory it may take.
pub(super) fn open(bytes: &[u8]) -> Option<GrayImage> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_OPEN_BYTES);
    reader.limits(limits);
    let picture = reader.decode().ok()?;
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
    let started = Instant::now();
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
        let picture = (started.elapsed() < BUDGET)
            .then(|| {
                let _turn = one_at_a_time();
                stream.picture().map(khqr::framed)
            })
            .flatten();
        match picture {
            Some(picture) => {
                for payload in khqr::payloads_from_framed(picture) {
                    if !found.contains(&payload) {
                        found.push(payload);
                    }
                }
                if side >= ICON_SIDE && state == Pictures::None {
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
