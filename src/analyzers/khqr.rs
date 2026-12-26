use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use image::GrayImage;
use khqr_core::KhqrError;
use rxing::common::cpp_essentials::{
    ConcentricPattern, FindLeftGuardBy, FixedPattern, GetPatternRowTP, IsPattern,
    LocateConcentricPattern, PatternRow, PatternView,
};
use rxing::common::{BitMatrix, DetectorRXingResult, HybridBinarizer};
use rxing::qrcode::cpp_port::{decoder::Decode, detector};
use rxing::qrcode::decoder::qrcode_decoder::decode_bitmatrix_with_hints;
use rxing::qrcode::detector::Detector;
use rxing::{Binarizer, DecodeHints, Luma8LuminanceSource, Point, point};

use super::{Check, Signal, Subject, pictures};

pub(super) const MAX_QRS_PER_IMAGE: usize = 3;
/// Bigger pictures are shrunk first, so the search stays quick. Only the short side counts, since
/// the codes in a long screenshot are small.
const MAX_SHORT_SIDE: u32 = 3_000;
const MAX_SEARCHED_PIXELS: u32 = 36_000_000;
const MIN_SIDE: u32 = 200;
/// A code has three, and what looks like one is found in many photos.
const MAX_CORNERS: usize = 1_000;
/// Tests run without optimizations, often on a busy computer.
const SEARCH_BUDGET: Duration = Duration::from_secs(if cfg!(test) { 60 } else { 3 });
const EMV_HEADER: &str = "000201";

pub fn looks_like_khqr(text: &str) -> bool {
    text.trim().starts_with(EMV_HEADER)
}

/// `None` when the picture couldn't be opened, or would take too much memory.
pub fn payloads_from_image(bytes: &[u8]) -> Option<Vec<String>> {
    let (picture, _room) = pictures::open(bytes, &mut Instant::now())?;
    let until = Instant::now() + SEARCH_BUDGET;
    Some(payloads_from_framed(picture, until))
}

/// Also tries the picture with black and white swapped, as some PDFs store it.
pub(super) fn payloads_from_framed(mut picture: GrayImage, until: Instant) -> Vec<String> {
    let until = until.min(Instant::now() + SEARCH_BUDGET);
    let found = search(&picture, until);
    if !found.is_empty() {
        return found;
    }
    image::imageops::invert(&mut picture);
    search(&picture, until)
}

/// At a size that's quick to search, with the white edge a QR code needs around it.
pub(super) fn framed(picture: GrayImage) -> GrayImage {
    let (width, height) = picture.dimensions();
    let longest = width.max(height).max(1);
    let pixels = f64::from(width) * f64::from(height);
    let scale = (f64::from(MAX_SHORT_SIDE) / f64::from(width.min(height).max(1)))
        .min((f64::from(MAX_SEARCHED_PIXELS) / pixels.max(1.0)).sqrt())
        // The library counts a row's pixels in 16 bits.
        .min(f64::from(u16::MAX) / f64::from(longest));
    if scale < 1.0 {
        let side = |side: u32| ((f64::from(side) * scale) as u32).max(1);
        return image::imageops::thumbnail(&picture, side(width), side(height));
    }
    if longest >= MIN_SIDE {
        return picture;
    }
    let (scale, edge) = (6, 30);
    GrayImage::from_fn(
        width * scale + 2 * edge,
        height * scale + 2 * edge,
        |x, y| {
            let at =
                |v: u32, side: u32| v.checked_sub(edge).map(|v| v / scale).filter(|&v| v < side);
            match (at(x, width), at(y, height)) {
                (Some(x), Some(y)) => *picture.get_pixel(x, y),
                _ => image::Luma([255]),
            }
        },
    )
}

fn search(picture: &GrayImage, until: Instant) -> Vec<String> {
    // One odd picture shouldn't stop the rest of the file from being checked.
    let found = std::panic::catch_unwind(|| codes(picture, until));
    payloads(found.ok().and_then(Result::ok).unwrap_or_default())
}

/// The library's own steps, but with an end: it tries every three corners that may belong together,
/// which takes minutes and hundreds of MB in a small picture full of them.
fn codes(picture: &GrayImage, until: Instant) -> rxing::common::Result<Vec<String>> {
    let (width, height) = picture.dimensions();
    let luma = Luma8LuminanceSource::new(picture.as_raw().clone(), width, height)?;
    let binarizer = HybridBinarizer::new(luma);
    let squares = binarizer.get_black_matrix()?;
    let mut corners = corners(squares, until);
    corners.sort_by_key(|corner| std::cmp::Reverse(corner.size));
    corners.truncate(MAX_CORNERS);
    let mut used = Vec::new();
    let mut found = Vec::new();
    for set in detector::GenerateFinderPatternSets(&mut corners) {
        if Instant::now() > until {
            break;
        }
        let corners = [set.bl, set.tl, set.tr];
        if corners.iter().any(|corner| used.contains(corner)) {
            continue;
        }
        let code = detector::SampleQR(squares, &set).and_then(|code| Decode(code.getBits()));
        if let Ok(code) = code
            && code.isValid()
        {
            used.extend(corners);
            found.push(code.text());
        }
    }
    if found.is_empty() && Instant::now() < until {
        found.push(second_reader(squares, until)?);
    }
    Ok(found)
}

/// The library's older reader finds fewer codes, but some that are noisy or low in contrast.
fn second_reader(squares: &BitMatrix, until: Instant) -> rxing::common::Result<String> {
    let seen = AtomicUsize::new(0);
    // It compares every three corners and can only be stopped from in here; `search` catches it.
    let on_corner = move |_| {
        if seen.fetch_add(1, Ordering::Relaxed) >= MAX_CORNERS || Instant::now() > until {
            std::panic::resume_unwind(Box::new("too many corners"));
        }
    };
    let hints = DecodeHints {
        TryHarder: Some(true),
        NeedResultPointCallback: Some(Arc::new(on_corner)),
        ..DecodeHints::default()
    };
    let code = Detector::new(squares).detect_with_hints(&hints)?;
    let code = decode_bitmatrix_with_hints(code.getBits(), &hints)?;
    Ok(code.getText().to_owned())
}

/// `detector::FindFinderPatterns`, which compares each corner with all before it, until a set time.
fn corners(squares: &BitMatrix, until: Instant) -> Vec<ConcentricPattern> {
    const CORNER: FixedPattern<5, 7, false> = FixedPattern::new([1, 1, 3, 1, 1]);
    let is_corner = |view: &PatternView, space: Option<f32>| {
        let [left, a, middle, b, right] = [0usize, 1, 2, 3, 4].map(|at| view[at]);
        middle >= 3
            && middle / 2 >= left.max(right)
            && middle >= a.max(b)
            && IsPattern::<true, 5, 7, false>(view, &CORNER, space, 0.1, 0.0, 0.0) != 0.0
    };
    let mut found: Vec<ConcentricPattern> = Vec::new();
    let mut row = PatternRow::default();
    for y in (2..squares.height()).step_by(3) {
        if Instant::now() > until {
            break;
        }
        GetPatternRowTP(squares, y, &mut row, false);
        let mut next = PatternView::new(&row);
        while let Ok(view) = FindLeftGuardBy::<5, _>(next, 5, is_corner)
            && view.isValid()
        {
            next = view;
            let left = next.pixelsInFront() + next[0] + next[1];
            let center = point(f32::from(left) + f32::from(next[2]) / 2.0, y as f32 + 0.5);
            let known =
                |old: &ConcentricPattern| Point::distance(center, old.p) < old.size as f32 / 2.0;
            if !found.iter().any(known) {
                let widest = 3 * i32::from(next.iter().sum::<u16>());
                found.extend(LocateConcentricPattern::<true, 5, 7>(
                    squares,
                    &CORNER.into(),
                    center,
                    widest,
                ));
            }
            next.skipPair();
            next.skipPair();
            next.extend();
        }
    }
    found
}

fn payloads(found: Vec<String>) -> Vec<String> {
    let mut payloads: Vec<String> = Vec::new();
    for text in found {
        if !payloads.contains(&text) {
            payloads.push(text);
        }
    }
    // A login code must be noticed however many codes are around it.
    payloads.sort_by_key(|payload| !is_telegram_login(payload));
    payloads.truncate(MAX_QRS_PER_IMAGE);
    payloads
}

pub fn is_telegram_login(payload: &str) -> bool {
    let payload = payload.trim().to_ascii_lowercase();
    payload.starts_with("tg://login") || payload.starts_with("tg:login")
}

pub fn check(payload: &str) -> Check {
    let payload = payload.trim();
    if !looks_like_khqr(payload) {
        let signal = if is_telegram_login(payload) {
            Signal::TelegramLogin
        } else {
            Signal::NotKhqr
        };
        return Check {
            subject: Subject::Unreadable,
            signals: vec![signal],
        };
    }

    match khqr_core::decode(payload) {
        Ok(decoded) => {
            let signals = if decoded.is_expired(now_ms()) {
                vec![Signal::Expired]
            } else {
                Vec::new()
            };
            Check {
                subject: Subject::Khqr(Box::new(decoded)),
                signals,
            }
        }
        Err(error) => {
            let signal = match error {
                KhqrError::ChecksumMismatch { .. } => Signal::ChecksumInvalid,
                KhqrError::DuplicateTag { .. } => Signal::DuplicateTag,
                _ => Signal::Malformed,
            };
            Check {
                subject: Subject::Unreadable,
                signals: vec![signal],
            }
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Cursor;

    use super::*;

    pub const INDIVIDUAL_KHR_500: &str = "00020101021229180014jonhsmith@nbcq52045999530311654035005802KH5910Jonh Smith6010PHNOM PENH99170013173949577872263046894";
    pub const ABA_MERCHANT: &str = "00020101021230510016abaakhppxxx@abaa01151250212145328460208ABA Bank52045987530311654031005802KH5925OLD ME 25 CHAR WINNER IP26010Phnom Penh62570115MC-REF-KH-1500068340010PAYWAY@ABA0208104514230604A2279934001317598053453370113175980552533763049FBD";

    #[test]
    fn valid_payload_has_no_signals() {
        let check = check(INDIVIDUAL_KHR_500);
        assert!(check.signals.is_empty(), "{:?}", check.signals);
        assert!(matches!(check.subject, Subject::Khqr(_)));
    }

    #[test]
    fn expired_dynamic_payload_is_flagged() {
        let check = check(ABA_MERCHANT);
        assert_eq!(check.signals, [Signal::Expired]);
        assert!(matches!(check.subject, Subject::Khqr(_)));
    }

    #[test]
    fn edited_payload_fails_checksum() {
        let tampered = INDIVIDUAL_KHR_500.replace("Jonh Smith", "Jonh Smiti");
        assert_eq!(check(&tampered).signals, [Signal::ChecksumInvalid]);
    }

    #[test]
    fn link_is_not_khqr() {
        assert_eq!(check("https://example.com/pay").signals, [Signal::NotKhqr]);
        assert_eq!(check("tg://resolve?domain=x").signals, [Signal::NotKhqr]);
    }

    #[test]
    fn telegram_login_codes_are_hard_signals() {
        for payload in [
            "tg://login?token=AQIDBAUG",
            "TG://Login?token=x",
            "tg:login?token=x",
        ] {
            assert_eq!(check(payload).signals, [Signal::TelegramLogin], "{payload}");
        }
        assert!(Signal::TelegramLogin.is_hard());
    }

    #[test]
    fn a_telegram_login_code_is_kept_among_many() {
        let found = ["a", "b", "c", "tg://login?token=x"].map(str::to_owned);
        assert_eq!(payloads(found.into()), ["tg://login?token=x", "a", "b"]);
    }

    #[test]
    fn reads_payload_from_png() {
        let png = khqr_core::to_png(ABA_MERCHANT, 400).unwrap();
        assert_eq!(payloads_from_image(&png).unwrap(), [ABA_MERCHANT]);
    }

    /// A QR code in the corner of a picture bigger than is searched whole.
    fn huge(background: image::LumaA<u8>) -> Vec<u8> {
        let qr = khqr_core::to_png(ABA_MERCHANT, 1_200).unwrap();
        let qr = image::load_from_memory(&qr).unwrap().into_luma8();
        let picture =
            image::GrayAlphaImage::from_fn(3_200, 3_100, |x, y| match qr.get_pixel_checked(x, y) {
                Some(pixel) if pixel.0[0] < 128 => image::LumaA([0, 255]),
                _ => background,
            });
        let mut png = Vec::new();
        picture
            .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        png
    }

    #[test]
    fn huge_pictures_are_read_even_when_see_through() {
        for background in [image::LumaA([255, 255]), image::LumaA([0, 0])] {
            assert_eq!(
                payloads_from_image(&huge(background)).unwrap(),
                [ABA_MERCHANT]
            );
        }
    }

    #[test]
    fn a_big_lossless_webp_is_read() {
        let code = khqr_core::to_png(ABA_MERCHANT, 400).unwrap();
        let code = image::load_from_memory(&code).unwrap().into_luma8();
        let mut seed = 7u32;
        let picture = image::RgbImage::from_fn(2_000, 1_500, |x, y| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let shade = code
                .get_pixel_checked(x, y)
                .map_or(200, |pixel| pixel.0[0] / 5 * 4);
            image::Rgb([16, 20, 24].map(|bit| shade + (seed >> bit) as u8 % 16))
        });
        let mut webp = Vec::new();
        let mut out = Cursor::new(&mut webp);
        picture
            .write_to(&mut out, image::ImageFormat::WebP)
            .unwrap();
        assert!(webp.len() > 3_000_000, "{}", webp.len());
        assert_eq!(payloads_from_image(&webp).unwrap(), [ABA_MERCHANT]);
    }

    #[test]
    fn a_picture_waits_until_there_is_room_to_open_it() {
        let png = huge(image::LumaA([255, 255]));
        let room = pictures::room(u64::MAX, &mut Instant::now());
        let reading = std::thread::spawn(move || payloads_from_image(&png));
        std::thread::sleep(std::time::Duration::from_millis(1_500));
        assert!(!reading.is_finished());
        drop(room);
        assert_eq!(reading.join().unwrap().unwrap(), [ABA_MERCHANT]);
    }

    #[test]
    fn small_codes_in_long_and_big_pictures_are_read() {
        for (width, height, side) in [
            (1_290, 12_000, 150),
            (12_000, 1_290, 150),
            (4_000, 3_000, 120),
        ] {
            let code = khqr_core::to_png(ABA_MERCHANT, side).unwrap();
            let code = image::load_from_memory(&code).unwrap().into_luma8();
            let mut picture = GrayImage::from_pixel(width, height, image::Luma([230]));
            let (left, top) = (i64::from(width), i64::from(height));
            image::imageops::replace(&mut picture, &code, left / 3, top / 3);
            let found = payloads_from_framed(framed(picture), Instant::now() + SEARCH_BUDGET);
            assert_eq!(found, [ABA_MERCHANT], "{width}x{height}, {side}");
        }
    }

    #[test]
    fn a_noisy_code_that_only_the_second_reader_sees_is_read() {
        let code = khqr_core::to_png(ABA_MERCHANT, 300).unwrap();
        let mut picture = image::load_from_memory(&code).unwrap().into_luma8();
        let mut seed = 8u32;
        for pixel in picture.pixels_mut() {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let noise = (seed >> 16) as i32 % 181 - 90;
            pixel.0[0] = (i32::from(pixel.0[0]) + noise).clamp(0, 255) as u8;
        }
        let until = Instant::now() + SEARCH_BUDGET;
        assert_eq!(payloads_from_framed(picture, until), [ABA_MERCHANT]);
    }

    #[test]
    fn the_second_reader_stops_in_time() {
        let code = khqr_core::to_png(ABA_MERCHANT, 300).unwrap();
        let picture = image::load_from_memory(&code).unwrap().into_luma8();
        let (width, height) = picture.dimensions();
        let luma = Luma8LuminanceSource::new(picture.into_raw(), width, height).unwrap();
        let binarizer = HybridBinarizer::new(luma);
        let squares = binarizer.get_black_matrix().unwrap();
        let read = |until| std::panic::catch_unwind(|| second_reader(squares, until));
        assert!(read(Instant::now() + SEARCH_BUDGET).is_ok());
        assert!(read(Instant::now()).is_err());
    }

    #[test]
    fn a_picture_full_of_corners_is_not_searched_without_end() {
        let square = [
            0b1111111u32,
            0b1000001,
            0b1011101,
            0b1011101,
            0b1011101,
            0b1000001,
            0b1111111,
        ];
        let picture = GrayImage::from_fn(1_500, 1_500, |x, y| {
            let row = square.get(y as usize % 9).copied().unwrap_or(0);
            image::Luma([if row >> (x % 9) & 1 == 1 { 0 } else { 255 }])
        });
        let started = Instant::now();
        let until = started + Duration::from_millis(200);
        assert!(search(&picture, until).is_empty());
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn blank_image_has_no_payloads() {
        let mut png = Vec::new();
        image::GrayImage::from_pixel(200, 200, image::Luma([255]))
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert!(payloads_from_image(&png).unwrap().is_empty());
    }
}
