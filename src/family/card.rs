//! The picture two people get once they are connected: both their Telegram photos, with Sen
//! between them. The photos stay in memory, and only until the picture is made.

use std::io::Cursor;
use std::time::Duration;

use image::codecs::jpeg::JpegEncoder;
use image::imageops::{self, FilterType};
use image::{ImageFormat, ImageReader, Limits, Rgb, RgbImage};
use teloxide::prelude::*;

use checksen::verdict::Lang;

use crate::bot::{self, Services};
use crate::errors;

/// Of both photos together, while someone waits.
const PHOTO_LIMIT: Duration = Duration::from_secs(5);
const MAX_PHOTO_BYTES: u32 = 5 * 1024 * 1024;
const MAX_SIDE: u32 = 4096;
/// The circles of `assets/family-card-*.png`, inside their dark rings.
const RADIUS: u32 = 140;
const HELPER_AT: (u32, u32) = (270, 440);
const PROTECTED_AT: (u32, u32) = (1010, 440);
const QUALITY: u8 = 90;

#[derive(Clone, Default)]
pub struct Photos {
    helper: Option<Vec<u8>>,
    protected: Option<Vec<u8>>,
}

impl Photos {
    /// Without the ones that are missing, hidden or too slow.
    pub async fn of(bot: &Bot, helper: u64, protected: u64, services: &Services) -> Self {
        let photo = async |user| {
            let asked = tokio::time::timeout(PHOTO_LIMIT, photo(bot, user, services)).await;
            let found = asked.map_err(anyhow::Error::from).flatten();
            found.unwrap_or_else(|error| {
                tracing::debug!(error = errors::any(&error), "no photo for a family card");
                None
            })
        };
        let (helper, protected) = tokio::join!(photo(helper), photo(protected));
        Self { helper, protected }
    }

    pub async fn card(&self, lang: Lang) -> Option<Vec<u8>> {
        let Self { helper, protected } = self.clone();
        let drawn = tokio::task::spawn_blocking(move || {
            draw(lang, helper.as_deref(), protected.as_deref())
        });
        let drawn = drawn.await.map_err(anyhow::Error::from).flatten();
        drawn
            .inspect_err(|error| {
                tracing::warn!(error = errors::any(error), "could not draw a family card");
            })
            .ok()
    }
}

async fn photo(bot: &Bot, user: u64, services: &Services) -> anyhow::Result<Option<Vec<u8>>> {
    let photos = bot.get_user_profile_photos(UserId(user)).limit(1).await?;
    let sizes = photos.photos.first().map_or(&[][..], Vec::as_slice);
    let Some(photo) = sizes.get(sizes.len() / 2) else {
        return Ok(None);
    };
    anyhow::ensure!(photo.file.size <= MAX_PHOTO_BYTES, "photo too large");
    bot::fetch_private(bot, &photo.file.id, services)
        .await
        .map(Some)
}

/// A JPEG. A photo that can't be used leaves the person icon that is already there.
pub fn draw(
    lang: Lang,
    helper: Option<&[u8]>,
    protected: Option<&[u8]>,
) -> anyhow::Result<Vec<u8>> {
    let empty: &[u8] = match lang {
        Lang::Km => include_bytes!("../../assets/family-card-km.png"),
        Lang::En => include_bytes!("../../assets/family-card-en.png"),
    };
    let mut card = image::load_from_memory_with_format(empty, ImageFormat::Png)?.into_rgb8();
    for (photo, at) in [(helper, HELPER_AT), (protected, PROTECTED_AT)] {
        if let Some(photo) = photo.and_then(square) {
            put(&mut card, &photo, at);
        }
    }
    let mut jpeg = Vec::new();
    card.write_with_encoder(JpegEncoder::new_with_quality(&mut jpeg, QUALITY))?;
    Ok(jpeg)
}

/// The middle of a photo. Telegram sends every profile photo as a JPEG.
fn square(photo: &[u8]) -> Option<RgbImage> {
    let mut reader = ImageReader::with_format(Cursor::new(photo), ImageFormat::Jpeg);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    reader.limits(limits);
    let photo = reader.decode().ok()?.into_rgb8();
    let (width, height) = photo.dimensions();
    let side = width.min(height);
    // Cut before it's resized, or a long thin photo would first grow enormous.
    let middle = imageops::crop_imm(&photo, (width - side) / 2, (height - side) / 2, side, side);
    let size = 2 * RADIUS;
    Some(imageops::resize(
        &middle.to_image(),
        size,
        size,
        FilterType::CatmullRom,
    ))
}

fn put(card: &mut RgbImage, photo: &RgbImage, (x, y): (u32, u32)) {
    let radius = RADIUS as f32;
    for (left, top, &Rgb(new)) in photo.enumerate_pixels() {
        let from_middle = (left as f32 + 0.5 - radius).hypot(top as f32 + 0.5 - radius);
        let shown = (radius - from_middle + 0.5).clamp(0.0, 1.0);
        let Rgb(old) = card.get_pixel_mut(x - RADIUS + left, y - RADIUS + top);
        for (old, new) in old.iter_mut().zip(new) {
            *old = (f32::from(new) * shown + f32::from(*old) * (1.0 - shown)).round() as u8;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: [u8; 3] = [220, 20, 20];
    const BLUE: [u8; 3] = [20, 20, 220];

    fn jpeg(width: u32, height: u32, color: [u8; 3]) -> Vec<u8> {
        let mut jpeg = Vec::new();
        RgbImage::from_pixel(width, height, Rgb(color))
            .write_with_encoder(JpegEncoder::new(&mut jpeg))
            .unwrap();
        jpeg
    }

    fn drawn(helper: Option<&[u8]>, protected: Option<&[u8]>) -> RgbImage {
        let card = draw(Lang::Km, helper, protected).unwrap();
        assert!(card.len() < 1024 * 1024);
        let card = image::load_from_memory_with_format(&card, ImageFormat::Jpeg).unwrap();
        assert_eq!((card.width(), card.height()), (1280, 720));
        card.into_rgb8()
    }

    fn is(card: &RgbImage, (x, y): (u32, u32), color: [u8; 3]) -> bool {
        let found = card.get_pixel(x, y).0;
        found.iter().zip(color).all(|(a, b)| a.abs_diff(b) < 25)
    }

    #[test]
    fn photos_become_circles() {
        let card = drawn(Some(&jpeg(640, 640, RED)), Some(&jpeg(320, 320, BLUE)));
        for ((x, y), color) in [(HELPER_AT, RED), (PROTECTED_AT, BLUE)] {
            for inside in [
                (x, y),
                (x - 130, y),
                (x + 130, y),
                (x, y - 130),
                (x, y + 130),
            ] {
                assert!(is(&card, inside, color), "{inside:?}");
            }
            for corner in [(x - 125, y - 125), (x + 125, y - 125), (x + 125, y + 125)] {
                assert!(!is(&card, corner, color), "{corner:?}");
            }
        }
    }

    #[test]
    fn a_missing_photo_is_a_person_icon() {
        const WHITE: [u8; 3] = [255; 3];
        let head = |(x, y): (u32, u32)| (x, y - 35);
        let card = drawn(None, Some(&jpeg(320, 320, BLUE)));
        assert!(is(&card, head(HELPER_AT), WHITE));
        assert!(is(&card, head(PROTECTED_AT), BLUE));
        assert!(is(&drawn(None, None), head(PROTECTED_AT), WHITE));
    }

    #[test]
    fn a_broken_huge_or_long_photo_still_gives_a_card() {
        let whole = jpeg(320, 320, RED);
        let empty = drawn(None, None);
        let too_wide = jpeg(MAX_SIDE + 1, 8, RED);
        for unusable in [&b""[..], b"not a photo", &whole[..40], &too_wide] {
            assert!(drawn(Some(unusable), None) == empty);
        }
        for long in [jpeg(MAX_SIDE, 1, RED), jpeg(1, MAX_SIDE, RED)] {
            assert!(is(&drawn(Some(&long), None), HELPER_AT, RED));
        }
    }
}
