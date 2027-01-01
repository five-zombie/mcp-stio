//! Media classification, local raster image magic-bytes checks, bounded binary-safe
//! stream reading (anti gzip bomb), and UTF-8-safe text slicing (`limit`/`offset`).

use std::io::Read;

use super::{MAX_WEB_IMAGE_BYTES, WebError};

/// Supported raster image types verified by local magic-bytes checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageKind {
    Png,
    Jpeg,
    Webp,
    Gif,
}

impl ImageKind {
    pub(crate) fn mime_type(self) -> &'static str {
        match self {
            ImageKind::Png => "image/png",
            ImageKind::Jpeg => "image/jpeg",
            ImageKind::Webp => "image/webp",
            ImageKind::Gif => "image/gif",
        }
    }
}

/// High-level response payload classification based on the `Content-Type` header.
/// SVG (`image/svg+xml`) is intentionally classified as `Text` per `F46`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentKind {
    Text,
    RasterImage,
}

/// Strip parameters from `Content-Type` and return its lowercase MIME essence.
pub(crate) fn mime_essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Classify a response's MIME type into text/XML, raster image, or unsupported.
pub(crate) fn classify_content_type(content_type: &str) -> Result<ContentKind, WebError> {
    let mime = mime_essence(content_type);
    if mime.is_empty() || mime == "image/svg+xml" {
        return Ok(ContentKind::Text);
    }
    if matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/jpg" | "image/webp" | "image/gif"
    ) {
        return Ok(ContentKind::RasterImage);
    }
    if mime.starts_with("image/") {
        return Err(WebError::UnsupportedContentType(mime));
    }
    if mime.starts_with("text/")
        || matches!(
            mime.as_str(),
            "application/json"
                | "application/xml"
                | "application/xhtml+xml"
                | "application/javascript"
                | "application/ecmascript"
                | "application/x-yaml"
                | "application/yaml"
                | "application/toml"
        )
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
    {
        return Ok(ContentKind::Text);
    }
    Err(WebError::UnsupportedContentType(mime))
}

/// Verify magic bytes locally for PNG, JPEG, WebP, and GIF.
/// Non-raster formats such as SVG return `None` and must be handled as text/XML.
pub(crate) fn detect_image_magic(sample: &[u8]) -> Option<ImageKind> {
    if sample.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(ImageKind::Png);
    }
    if sample.len() >= 3 && sample[0..3] == [0xFF, 0xD8, 0xFF] {
        return Some(ImageKind::Jpeg);
    }
    if sample.len() >= 12 && &sample[0..4] == b"RIFF" && &sample[8..12] == b"WEBP" {
        return Some(ImageKind::Webp);
    }
    if sample.starts_with(b"GIF87a") || sample.starts_with(b"GIF89a") {
        return Some(ImageKind::Gif);
    }
    None
}

/// Validate that raw image bytes fit within `MAX_WEB_IMAGE_BYTES` (1 MiB) and match
/// one of the 4 supported raster signatures.
pub(crate) fn validate_image_payload(bytes: &[u8]) -> Result<ImageKind, WebError> {
    if bytes.is_empty() {
        return Err(WebError::InvalidImage("empty image payload".to_string()));
    }
    if bytes.len() > MAX_WEB_IMAGE_BYTES {
        return Err(WebError::ResponseTooLarge(MAX_WEB_IMAGE_BYTES));
    }
    detect_image_magic(bytes)
        .ok_or_else(|| WebError::InvalidImage("unrecognized raster image signature".to_string()))
}

/// Read at most `max_bytes` from `reader` using `Read::take(max_bytes + 1)`.
/// Protects against gzip/decompression bombs when reading from `ureq` responses.
pub(crate) fn read_capped_bytes<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, WebError> {
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| WebError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(WebError::ResponseTooLarge(max_bytes));
    }
    Ok(buf)
}

/// Decode response bytes into text while rejecting obvious binary payloads containing NUL bytes.
pub(crate) fn decode_text_bytes(bytes: &[u8], content_type: &str) -> Result<String, WebError> {
    if bytes.contains(&0) {
        return Err(WebError::UnsupportedContentType(format!(
            "binary payload ({})",
            if content_type.is_empty() {
                "unknown"
            } else {
                content_type
            }
        )));
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn slice_utf8_bytes_inner(
    text: &str,
    offset: usize,
    limit: usize,
    allow_forward_progress: bool,
) -> (&str, usize, usize, bool) {
    let total = text.len();
    if offset >= total {
        return ("", total, total, false);
    }
    let mut start = offset;
    while start < total && !text.is_char_boundary(start) {
        start += 1;
    }
    if start >= total || limit == 0 {
        return ("", start, total, start < total);
    }
    let mut end = start.saturating_add(limit).min(total);
    while end > start && !text.is_char_boundary(end) {
        end -= 1;
    }
    // Guarantee forward progress only for single-page pagination when a character exceeds `limit`.
    if allow_forward_progress
        && end == start
        && let Some(ch) = text[start..].chars().next()
    {
        end = start.saturating_add(ch.len_utf8()).min(total);
    }
    let truncated = end < total;
    (&text[start..end], start, total, truncated)
}

/// Slice `text` by byte `offset` and `limit`, snapping both ends to UTF-8 char boundaries
/// so multi-byte characters are never split.
/// Returns `(slice, actual_offset, total_bytes, truncated)`.
pub(crate) fn slice_utf8_bytes(
    text: &str,
    offset: usize,
    limit: usize,
) -> (&str, usize, usize, bool) {
    slice_utf8_bytes_inner(text, offset, limit, true)
}

/// Strictly slice `text` by byte `offset` and `limit` without exceeding `limit` bytes
/// (no forward-progress overshoot). Used by `web.crawl` to enforce shared byte budgets.
pub(crate) fn slice_utf8_bytes_strict(
    text: &str,
    offset: usize,
    limit: usize,
) -> (&str, usize, usize, bool) {
    slice_utf8_bytes_inner(text, offset, limit, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::read::GzDecoder;
    use flate2::write::GzEncoder;
    use std::io::{Cursor, Write};

    #[test]
    fn classify_content_type_routes_svg_to_text_and_rejects_binary() {
        assert_eq!(
            classify_content_type("text/html; charset=utf-8"),
            Ok(ContentKind::Text)
        );
        assert_eq!(
            classify_content_type("application/vnd.api+json"),
            Ok(ContentKind::Text)
        );
        assert_eq!(
            classify_content_type("image/svg+xml; charset=utf-8"),
            Ok(ContentKind::Text)
        );
        assert_eq!(classify_content_type(""), Ok(ContentKind::Text));
        assert_eq!(
            classify_content_type("IMAGE/PNG"),
            Ok(ContentKind::RasterImage)
        );
        assert_eq!(
            classify_content_type("image/webp"),
            Ok(ContentKind::RasterImage)
        );
        assert_eq!(
            classify_content_type("image/x-icon")
                .expect_err("unsupported image subtype must fail")
                .code(),
            "unsupported_content_type"
        );
        assert_eq!(
            classify_content_type("application/pdf")
                .expect_err("pdf must be rejected")
                .code(),
            "unsupported_content_type"
        );
        assert_eq!(
            classify_content_type("application/octet-stream")
                .expect_err("octet-stream must be rejected")
                .code(),
            "unsupported_content_type"
        );
    }

    #[test]
    fn image_magic_bytes_validation_accepts_four_formats_and_rejects_spoofs() {
        let png = b"\x89PNG\r\n\x1a\nrest";
        let jpeg = [0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        let webp = b"RIFF\x00\x00\x00\x00WEBPvp8 ";
        let gif87 = b"GIF87a\x01\x00";
        let gif89 = b"GIF89a\x01\x00";
        let png_kind = validate_image_payload(png).expect("valid png");
        let jpeg_kind = validate_image_payload(&jpeg).expect("valid jpeg");
        let webp_kind = validate_image_payload(webp).expect("valid webp");
        let gif87_kind = validate_image_payload(gif87).expect("valid gif87a");
        let gif89_kind = validate_image_payload(gif89).expect("valid gif89a");
        assert_eq!(png_kind, ImageKind::Png);
        assert_eq!(png_kind.mime_type(), "image/png");
        assert_eq!(jpeg_kind, ImageKind::Jpeg);
        assert_eq!(jpeg_kind.mime_type(), "image/jpeg");
        assert_eq!(webp_kind, ImageKind::Webp);
        assert_eq!(webp_kind.mime_type(), "image/webp");
        assert_eq!(gif87_kind, ImageKind::Gif);
        assert_eq!(gif89_kind, ImageKind::Gif);
        assert_eq!(gif89_kind.mime_type(), "image/gif");

        let near_misses: [&[u8]; 7] = [
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
            b"",
            b"RIFF\x00\x00\x00\x00AVI ",
            b"RIFF\x00\x00\x00\x00WEB",
            b"GIF88a\x01\x00",
            &[0xFFu8, 0xD8],
            b"\x89PNG\r\n\x1a",
        ];
        for sample in near_misses {
            assert!(
                matches!(
                    validate_image_payload(sample),
                    Err(WebError::InvalidImage(_))
                ),
                "unexpected acceptance for sample={sample:?}"
            );
        }
    }

    #[test]
    fn image_payload_accepts_exact_one_mib_and_rejects_over_limit() {
        let mut exact = vec![0u8; MAX_WEB_IMAGE_BYTES];
        exact[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        assert_eq!(validate_image_payload(&exact), Ok(ImageKind::Png));

        let mut oversized = vec![0u8; MAX_WEB_IMAGE_BYTES + 1];
        oversized[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        assert_eq!(
            validate_image_payload(&oversized),
            Err(WebError::ResponseTooLarge(MAX_WEB_IMAGE_BYTES))
        );
    }

    #[test]
    fn read_capped_bytes_enforces_limit_against_large_streams() {
        let ok = read_capped_bytes(Cursor::new(vec![b'a'; 16]), 16).expect("exact limit fits");
        assert_eq!(ok.len(), 16);
        let err =
            read_capped_bytes(Cursor::new(vec![b'b'; 17]), 16).expect_err("must reject > cap");
        assert_eq!(err, WebError::ResponseTooLarge(16));
    }

    #[test]
    fn read_capped_bytes_stops_gzip_decompression_bomb() {
        let raw_ok = vec![b'x'; 64];
        let mut enc_ok = GzEncoder::new(Vec::new(), Compression::best());
        enc_ok.write_all(&raw_ok).expect("write exact gzip fixture");
        let gz_ok = enc_ok.finish().expect("finish exact gzip fixture");
        let decoded = read_capped_bytes(GzDecoder::new(Cursor::new(gz_ok)), 64)
            .expect("exact decompressed limit fits");
        assert_eq!(decoded, raw_ok);

        let raw_bomb = vec![b'A'; 128 * 1024];
        let mut enc_bomb = GzEncoder::new(Vec::new(), Compression::best());
        enc_bomb
            .write_all(&raw_bomb)
            .expect("write gzip bomb fixture");
        let gz_bomb = enc_bomb.finish().expect("finish gzip bomb fixture");
        assert!(
            gz_bomb.len() < 1024,
            "compressed payload should stay well under cap (got {})",
            gz_bomb.len()
        );
        let err = read_capped_bytes(GzDecoder::new(Cursor::new(gz_bomb)), 1024)
            .expect_err("gzip decompression bomb must be rejected at cap");
        assert_eq!(err, WebError::ResponseTooLarge(1024));
    }

    #[test]
    fn decode_and_slice_utf8_respect_char_boundaries_and_reject_nul() {
        let err = decode_text_bytes(b"hello\0world", "text/plain")
            .expect_err("NUL bytes must be rejected");
        assert_eq!(err.code(), "unsupported_content_type");

        let text = "aé🚀b";
        let (s1, off1, total1, trunc1) = slice_utf8_bytes(text, 0, 2);
        assert_eq!((s1, off1, total1, trunc1), ("a", 0, text.len(), true));
        // Offset 2 falls inside 'é' (1..3) so it snaps to 3; forward-progress guard yields full '🚀' (4 bytes > limit 3).
        let (s2, off2, _, trunc2) = slice_utf8_bytes(text, 2, 3);
        assert_eq!((s2, off2, trunc2), ("🚀", 3, true));
        let (s3, off3, _, trunc3) = slice_utf8_bytes(text, 3, 2);
        assert_eq!((s3, off3, trunc3), ("🚀", 3, true));
        let (s4, off4, _, trunc4) = slice_utf8_bytes(text, 99, 10);
        assert_eq!((s4, off4, trunc4), ("", text.len(), false));
    }

    #[test]
    fn t_f46b_4_strict_slice_never_exceeds_limit() {
        let text = "a🚀b";
        let (s1, off1, total1, trunc1) = slice_utf8_bytes_strict(text, 0, 3);
        assert_eq!((s1, off1, total1, trunc1), ("a", 0, text.len(), true));
        let (s2, off2, _, trunc2) = slice_utf8_bytes_strict(text, 1, 2);
        assert_eq!((s2, off2, trunc2), ("", 1, true));
        let (s3, off3, _, trunc3) = slice_utf8_bytes_strict(text, 1, 4);
        assert_eq!((s3, off3, trunc3), ("🚀", 1, true));
        let (s4, off4, _, trunc4) = slice_utf8_bytes_strict(text, 0, 0);
        assert_eq!((s4, off4, trunc4), ("", 0, true));
        let (s5, off5, _, trunc5) = slice_utf8_bytes_strict(text, 0, text.len());
        assert_eq!((s5, off5, trunc5), (text, 0, false));
    }
}
