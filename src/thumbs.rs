//! Live Thumbnails of images, made on request: decoded with the memory-safe `image` crate under
//! caps on file size, pixel size and memory, shrunk to the requested size and sent as WebP.
//! Design: <https://findex-search.github.io/thumbnails>. Video, PDF and Office thumbnails (OS
//! thumbnailers) come later.

use std::collections::VecDeque;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use findex_proto::v1::{ThumbnailKind, ThumbnailRequest, ThumbnailUpload, agent_message};
use image::ImageDecoder as _;

use crate::serve::{Wanted, open_checked};

/// Largest image File decoded.
const MAX_FILE: u64 = 64 << 20;
/// Largest decoded width or height.
const MAX_PIXELS: u32 = 16_384;
/// Memory the decoder may allocate.
const MAX_ALLOC: u64 = 512 << 20;
/// Largest thumbnail side the Agent makes (Local Policy cap, thumbnails.md).
const MAX_SIDE: u32 = 512;
/// Largest Live Thumbnail sent (sync.proto: 512 KiB).
const MAX_BYTES: usize = 512 * 1024;
/// Requests allowed per minute: enough for a page of tiles (100) several times a minute, few
/// enough that a compromised Server can't harvest legible pages at scale (thumbnails.md).
const PER_MINUTE: usize = 600;

/// Extensions the built-in decoders read.
const IMAGES: &[&str] = &[
    "jpg", "jpeg", "jfif", "png", "gif", "webp", "bmp", "tif", "tiff", "ico",
];

/// Sliding one-minute window of thumbnail requests.
#[derive(Default)]
pub(crate) struct RateLimit(VecDeque<Instant>);

impl RateLimit {
    /// Records a request at `now`; false when the last minute already had [`PER_MINUTE`].
    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        while self
            .0
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.0.pop_front();
        }
        if self.0.len() >= PER_MINUTE {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

/// A made thumbnail: WebP bytes, width and height.
pub(crate) type Made = (Vec<u8>, u32, u32);

/// Makes a Live Thumbnail of the requested image File.
///
/// # Errors
/// Why there is none: not an image, too large, changed, denied, or undecodable.
pub(crate) fn make(r: &ThumbnailRequest, root: &Path, deny: &[PathBuf]) -> Result<Made, String> {
    let ext = Path::new(&r.path_hint)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !IMAGES.contains(&ext.as_str()) {
        return Err("not an image the Agent can read".into());
    }
    let wanted = Wanted {
        path_hint: &r.path_hint,
        local_id: r.local_id,
        expected_size: r.expected_size,
        expected_date_modified_ns: r.expected_date_modified_ns,
    };
    let file = open_checked(&wanted, root, deny).map_err(|(_, why)| why)?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    if len > MAX_FILE {
        return Err("image file too large".into());
    }
    let mut reader = image::ImageReader::new(BufReader::new(file))
        .with_guessed_format()
        .map_err(|e| e.to_string())?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PIXELS);
    limits.max_image_height = Some(MAX_PIXELS);
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(|e| e.to_string())?;
    // EXIF orientation, so portrait photos aren't shown on their side.
    let orientation = decoder.orientation().ok();
    let mut img = image::DynamicImage::from_decoder(decoder).map_err(|e| e.to_string())?;
    if let Some(o) = orientation {
        img.apply_orientation(o);
    }
    let side = r.max_size.clamp(16, MAX_SIDE);
    let small = img.thumbnail(side, side);
    let (w, h) = (small.width(), small.height());
    let mut out = Vec::new();
    let encoder = image::codecs::webp::WebPEncoder::new_lossless(&mut out);
    if small.color().has_alpha() {
        let rgba = small.to_rgba8();
        encoder
            .encode(&rgba, w, h, image::ExtendedColorType::Rgba8)
            .map_err(|e| e.to_string())?;
    } else {
        let rgb = small.to_rgb8();
        encoder
            .encode(&rgb, w, h, image::ExtendedColorType::Rgb8)
            .map_err(|e| e.to_string())?;
    }
    if out.len() > MAX_BYTES {
        return Err("thumbnail too large".into());
    }
    Ok((out, w, h))
}

/// Why there is no thumbnail.
pub(crate) enum NoThumbnail {
    /// This File has none (not an image, too large, denied, changed, undecodable).
    Never(String),
    /// Not now: too many requests.
    Later,
}

impl From<String> for NoThumbnail {
    fn from(why: String) -> Self {
        Self::Never(why)
    }
}

/// The answer to a Live Thumbnail request: the image, or "unavailable" (for now or for good).
pub(crate) fn upload(request_id: u64, made: Result<Made, NoThumbnail>) -> agent_message::Body {
    let mut u = ThumbnailUpload {
        request_id,
        kind: ThumbnailKind::Live.into(),
        ..ThumbnailUpload::default()
    };
    match made {
        Ok((image, width, height)) => {
            u.image = image;
            u.width = width;
            u.height = height;
            u.media_type = "image/webp".into();
        }
        Err(NoThumbnail::Never(why)) => {
            tracing::debug!(request = request_id, reason = why, "no thumbnail");
            u.unavailable = true;
        }
        Err(NoThumbnail::Later) => {
            u.unavailable = true;
            u.retry_later = true;
        }
    }
    agent_message::Body::Thumbnail(u)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_caps_requests_per_minute() {
        let mut r = RateLimit::default();
        let t = Instant::now();
        assert!((0..PER_MINUTE).all(|_| r.allow(t)));
        assert!(!r.allow(t));
        assert!(r.allow(t + Duration::from_secs(61)));
    }

    #[test]
    fn makes_a_small_webp_of_an_image() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!("findex-thumb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let dir = std::fs::canonicalize(&dir).expect("canon");
        let file = dir.join("big.png");
        image::RgbImage::from_fn(800, 400, |x, y| {
            image::Rgb([
                u8::try_from(x % 256).unwrap_or(0),
                u8::try_from(y % 256).unwrap_or(0),
                9,
            ])
        })
        .save(&file)
        .expect("save");
        let request = |path: &Path, max_size| ThumbnailRequest {
            request_id: 1,
            local_id: std::fs::metadata(path).expect("meta").ino(),
            max_size,
            path_hint: path.to_string_lossy().into_owned(),
            ..ThumbnailRequest::default()
        };
        let (bytes, w, h) = make(&request(&file, 200), &dir, &[]).expect("thumbnail");
        assert_eq!((w, h), (200, 100));
        assert_eq!(&bytes[..4], b"RIFF");
        assert_eq!(&bytes[8..12], b"WEBP");
        // Capped at the Local Policy's largest side.
        assert_eq!(
            make(&request(&file, 4096), &dir, &[]).expect("thumbnail").1,
            MAX_SIDE
        );
        let text = dir.join("a.txt");
        std::fs::write(&text, b"x").expect("write");
        assert!(make(&request(&text, 200), &dir, &[]).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
