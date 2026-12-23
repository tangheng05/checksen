use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use image::GrayImage;
use khqr_core::KhqrError;
use rxing::{BarcodeFormat, DecodeHints, RXingResult};

use super::{Check, Signal, Subject};

pub(super) const MAX_QRS_PER_IMAGE: usize = 3;
/// Bigger pictures are shrunk first; a QR code stays readable and the search stays quick.
const MAX_SIDE: u32 = 3_000;
const MIN_SIDE: u32 = 200;
const EMV_HEADER: &str = "000201";

pub fn looks_like_khqr(text: &str) -> bool {
    text.trim().starts_with(EMV_HEADER)
}

fn hints() -> DecodeHints {
    DecodeHints {
        PossibleFormats: Some(HashSet::from([BarcodeFormat::QR_CODE])),
        ..Default::default()
    }
}

pub fn payloads_from_image(bytes: &[u8]) -> Vec<String> {
    rxing::helpers::detect_multiple_in_buffer_with_hints(bytes, &mut hints())
        .map(payloads)
        .unwrap_or_default()
}

/// Also tries the picture with black and white swapped, as some PDFs store it.
pub(super) fn payloads_from_gray(picture: GrayImage) -> Vec<String> {
    let mut picture = framed(picture);
    let found = search(&picture);
    if !found.is_empty() {
        return found;
    }
    image::imageops::invert(&mut picture);
    search(&picture)
}

/// At a size that's quick to search, with the white edge a QR code needs around it.
fn framed(picture: GrayImage) -> GrayImage {
    let (width, height) = picture.dimensions();
    let longest = width.max(height).max(1);
    if longest > MAX_SIDE {
        let side = |side: u32| (u64::from(side) * u64::from(MAX_SIDE) / u64::from(longest)) as u32;
        return image::imageops::thumbnail(&picture, side(width).max(1), side(height).max(1));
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

fn search(picture: &GrayImage) -> Vec<String> {
    let (width, height) = picture.dimensions();
    let luma = picture.as_raw().clone();
    // One odd picture shouldn't stop the rest of the file from being checked.
    std::panic::catch_unwind(|| {
        rxing::helpers::detect_multiple_in_luma_with_hints(luma, width, height, &mut hints())
    })
    .ok()
    .and_then(Result::ok)
    .map(payloads)
    .unwrap_or_default()
}

fn payloads(results: Vec<RXingResult>) -> Vec<String> {
    let mut payloads: Vec<String> = Vec::new();
    for result in results {
        let text = result.getText().to_owned();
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
        let results = ["a", "b", "c", "tg://login?token=x"]
            .map(|text| RXingResult::new(text, vec![], vec![], BarcodeFormat::QR_CODE));
        assert_eq!(payloads(results.into()), ["tg://login?token=x", "a", "b"]);
    }

    #[test]
    fn reads_payload_from_png() {
        let png = khqr_core::to_png(ABA_MERCHANT, 400).unwrap();
        assert_eq!(payloads_from_image(&png), [ABA_MERCHANT]);
    }

    #[test]
    fn blank_image_has_no_payloads() {
        let mut png = Vec::new();
        image::GrayImage::from_pixel(200, 200, image::Luma([255]))
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert!(payloads_from_image(&png).is_empty());
    }
}
