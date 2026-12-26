use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::specs::SpecKind;
use super::{
    AssetError, ZIP_MAX_COMPRESSION_RATIO, ZIP_MAX_ENTRIES, ZIP_MAX_ENTRY_BYTES,
    ZIP_MAX_TOTAL_BYTES,
};

const MP4_BRANDS: &[&[u8; 4]] = &[
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"avc1", b"mp41", b"mp42", b"mmp4",
    b"M4V ", b"M4A ", b"MSNV", b"dash", b"f4v ", b"3gp4", b"3gp5", b"3gp6", b"3g2a",
];

const MOV_BRANDS: &[&[u8; 4]] = &[b"qt  ", b"isom", b"mp42", b"MSNV"];

fn has_compatible_ftyp_brand(sample: &[u8], allowed: &[&[u8; 4]]) -> bool {
    if sample.len() < 12 || &sample[4..8] != b"ftyp" {
        return false;
    }
    let major = &sample[8..12];
    if allowed.iter().any(|b| b.as_slice() == major) {
        return true;
    }
    // Also inspect compatible brands inside the ftyp box when captured in sample.
    let box_len = u32::from_be_bytes([sample[0], sample[1], sample[2], sample[3]]) as usize;
    let end = box_len.min(sample.len());
    let mut off = 16_usize;
    while off + 4 <= end {
        let brand = &sample[off..off + 4];
        if allowed.iter().any(|b| b.as_slice() == brand) {
            return true;
        }
        off += 4;
    }
    false
}

pub(super) fn verify_magic_bytes(
    kind: SpecKind,
    sample: &[u8],
    validated_utf8: Option<&str>,
) -> Result<(), AssetError> {
    match kind {
        SpecKind::Png => {
            if !sample.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Err(AssetError::InvalidAsset(
                    "invalid PNG signature".to_string(),
                ));
            }
        }
        SpecKind::Jpeg => {
            if sample.len() < 3 || sample[0..3] != [0xFF, 0xD8, 0xFF] {
                return Err(AssetError::InvalidAsset(
                    "invalid JPEG signature".to_string(),
                ));
            }
        }
        SpecKind::Webp => {
            if sample.len() < 12 || &sample[0..4] != b"RIFF" || &sample[8..12] != b"WEBP" {
                return Err(AssetError::InvalidAsset(
                    "invalid WebP signature".to_string(),
                ));
            }
        }
        SpecKind::Gif => {
            if !(sample.starts_with(b"GIF87a") || sample.starts_with(b"GIF89a")) {
                return Err(AssetError::InvalidAsset(
                    "invalid GIF signature".to_string(),
                ));
            }
        }
        SpecKind::Pdf => {
            if !sample.starts_with(b"%PDF-") {
                return Err(AssetError::InvalidAsset("invalid PDF header".to_string()));
            }
        }
        SpecKind::Webm => {
            if sample.len() < 4 || sample[0..4] != [0x1A, 0x45, 0xDF, 0xA3] {
                return Err(AssetError::InvalidAsset(
                    "invalid WebM EBML header".to_string(),
                ));
            }
        }
        SpecKind::Mp4 => {
            if !has_compatible_ftyp_brand(sample, MP4_BRANDS) {
                return Err(AssetError::InvalidAsset(
                    "invalid MP4 ftyp box header or incompatible brand".to_string(),
                ));
            }
        }
        SpecKind::Mov => {
            if !has_compatible_ftyp_brand(sample, MOV_BRANDS) {
                return Err(AssetError::InvalidAsset(
                    "invalid MOV ftyp box header or incompatible brand".to_string(),
                ));
            }
        }
        SpecKind::Rtf => {
            if !sample.starts_with(b"{\\rtf") {
                return Err(AssetError::InvalidAsset("invalid RTF header".to_string()));
            }
        }
        SpecKind::Svg => {
            let text = validated_utf8
                .ok_or_else(|| AssetError::InvalidAsset("SVG must be valid UTF-8".to_string()))?;
            if text.contains('\0') {
                return Err(AssetError::InvalidAsset(
                    "SVG must not contain NUL bytes".to_string(),
                ));
            }
            if !text.to_ascii_lowercase().contains("<svg") {
                return Err(AssetError::InvalidAsset(
                    "SVG must contain an <svg element".to_string(),
                ));
            }
        }
        SpecKind::Html => {
            let text = validated_utf8
                .ok_or_else(|| AssetError::InvalidAsset("HTML must be valid UTF-8".to_string()))?;
            if text.contains('\0') {
                return Err(AssetError::InvalidAsset(
                    "HTML must not contain NUL bytes".to_string(),
                ));
            }
        }
        SpecKind::Utf8Text => {
            let text = validated_utf8.ok_or_else(|| {
                AssetError::InvalidAsset("text asset must be valid UTF-8".to_string())
            })?;
            if text.contains('\0') {
                return Err(AssetError::InvalidAsset(
                    "text asset must not contain NUL bytes".to_string(),
                ));
            }
        }
        SpecKind::Glb => {
            if sample.len() < 12 || &sample[0..4] != b"glTF" {
                return Err(AssetError::InvalidAsset(
                    "invalid GLB magic header".to_string(),
                ));
            }
            let version = u32::from_le_bytes([sample[4], sample[5], sample[6], sample[7]]);
            if version != 2 {
                return Err(AssetError::InvalidAsset(format!(
                    "unsupported GLB version {version} (expected version 2)"
                )));
            }
            let total_len = u32::from_le_bytes([sample[8], sample[9], sample[10], sample[11]]);
            if total_len < 12 {
                return Err(AssetError::InvalidAsset(
                    "invalid GLB declared length".to_string(),
                ));
            }
        }
        SpecKind::Custom => {}
        SpecKind::OoxmlDocx
        | SpecKind::OoxmlPptx
        | SpecKind::OoxmlXlsx
        | SpecKind::OdfOdt
        | SpecKind::OdfOdp
        | SpecKind::OdfOds => {
            if sample.len() < 4 || &sample[0..4] != b"PK\x03\x04" {
                return Err(AssetError::InvalidAsset(
                    "invalid OOXML/ODF ZIP archive signature".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn read_stored_zip_entry(
    f: &mut File,
    file_len: u64,
    local_offset: u64,
    expected_name: &str,
) -> Result<Vec<u8>, AssetError> {
    if local_offset.saturating_add(30) > file_len {
        return Err(AssetError::InvalidAsset(
            "ZIP local header out of bounds".to_string(),
        ));
    }
    f.seek(SeekFrom::Start(local_offset))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut lh = [0_u8; 30];
    f.read_exact(&mut lh)
        .map_err(|e| AssetError::Io(format!("read local header failed: {e}")))?;
    if lh[0..4] != [0x50, 0x4B, 0x03, 0x04] {
        return Err(AssetError::InvalidAsset(
            "invalid ZIP local file header".to_string(),
        ));
    }
    let method = u16::from_le_bytes([lh[8], lh[9]]);
    if method != 0 {
        return Err(AssetError::InvalidAsset(format!(
            "ODF '{expected_name}' entry must be stored uncompressed"
        )));
    }
    let comp_size = u32::from_le_bytes([lh[18], lh[19], lh[20], lh[21]]) as u64;
    let name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
    let extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
    if comp_size > 256 {
        return Err(AssetError::InvalidAsset(format!(
            "ODF '{expected_name}' entry exceeds maximum allowed size"
        )));
    }
    let data_off = local_offset
        .saturating_add(30)
        .saturating_add(name_len)
        .saturating_add(extra_len);
    if data_off.saturating_add(comp_size) > file_len {
        return Err(AssetError::InvalidAsset(
            "ODF mimetype entry truncated".to_string(),
        ));
    }
    f.seek(SeekFrom::Start(data_off))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut out = vec![0_u8; comp_size as usize];
    f.read_exact(&mut out)
        .map_err(|e| AssetError::Io(format!("read mimetype failed: {e}")))?;
    Ok(out)
}

pub(super) fn verify_zip_archive_guards(
    path: &Path,
    kind: SpecKind,
    file_len: u64,
) -> Result<(), AssetError> {
    if file_len < 22 {
        return Err(AssetError::InvalidAsset(
            "ZIP archive is truncated".to_string(),
        ));
    }
    let mut f = File::open(path).map_err(|e| AssetError::Io(format!("open failed: {e}")))?;

    // Seek only the tail window (<= 65,557 bytes) to locate EOCD PK\x05\x06 without loading whole ZIP.
    let tail_len = file_len.min(65_557);
    let tail_start = file_len.saturating_sub(tail_len);
    f.seek(SeekFrom::Start(tail_start))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut tail = vec![0_u8; tail_len as usize];
    f.read_exact(&mut tail)
        .map_err(|e| AssetError::Io(format!("read failed: {e}")))?;

    let mut eocd_rel = None;
    let mut i = tail.len().saturating_sub(22);
    loop {
        if tail[i..i + 4] == [0x50, 0x4B, 0x05, 0x06] {
            eocd_rel = Some(i);
            break;
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    let eocd_rel =
        eocd_rel.ok_or_else(|| AssetError::InvalidAsset("missing ZIP EOCD".to_string()))?;
    let eocd_abs = tail_start.saturating_add(eocd_rel as u64);
    let total_entries = u16::from_le_bytes([tail[eocd_rel + 10], tail[eocd_rel + 11]]) as usize;
    if total_entries > ZIP_MAX_ENTRIES {
        return Err(AssetError::InvalidAsset(
            "ZIP archive exceeds maximum entry count (zip bomb guard)".to_string(),
        ));
    }
    let cd_size = u32::from_le_bytes([
        tail[eocd_rel + 12],
        tail[eocd_rel + 13],
        tail[eocd_rel + 14],
        tail[eocd_rel + 15],
    ]) as u64;
    let cd_offset = u32::from_le_bytes([
        tail[eocd_rel + 16],
        tail[eocd_rel + 17],
        tail[eocd_rel + 18],
        tail[eocd_rel + 19],
    ]) as u64;
    if cd_offset.saturating_add(cd_size) > eocd_abs || cd_size > 4 * 1024 * 1024 {
        return Err(AssetError::InvalidAsset(
            "corrupt ZIP central directory".to_string(),
        ));
    }

    f.seek(SeekFrom::Start(cd_offset))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut cd = vec![0_u8; cd_size as usize];
    f.read_exact(&mut cd)
        .map_err(|e| AssetError::Io(format!("read central directory failed: {e}")))?;

    let mut cursor = 0_usize;
    let mut entries_seen = 0_usize;
    let mut sum_uncompressed: u64 = 0;
    let mut sum_compressed: u64 = 0;
    let mut names: Vec<String> = Vec::new();
    let mut odf_mimetype_local_off: Option<u64> = None;

    while cursor + 46 <= cd.len() {
        if cd[cursor..cursor + 4] != [0x50, 0x4B, 0x01, 0x02] {
            return Err(AssetError::InvalidAsset(
                "invalid ZIP central directory entry".to_string(),
            ));
        }
        let comp_size = u32::from_le_bytes([
            cd[cursor + 20],
            cd[cursor + 21],
            cd[cursor + 22],
            cd[cursor + 23],
        ]) as u64;
        let uncomp_size = u32::from_le_bytes([
            cd[cursor + 24],
            cd[cursor + 25],
            cd[cursor + 26],
            cd[cursor + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([cd[cursor + 28], cd[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[cursor + 30], cd[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[cursor + 32], cd[cursor + 33]]) as usize;
        let local_offset = u32::from_le_bytes([
            cd[cursor + 42],
            cd[cursor + 43],
            cd[cursor + 44],
            cd[cursor + 45],
        ]) as u64;
        let name_start = cursor + 46;
        let name_end = name_start.saturating_add(name_len);
        if name_end > cd.len() {
            return Err(AssetError::InvalidAsset(
                "truncated ZIP entry name".to_string(),
            ));
        }
        let entry_name = std::str::from_utf8(&cd[name_start..name_end])
            .map_err(|_| AssetError::InvalidAsset("ZIP entry name is not UTF-8".to_string()))?;
        if entry_name.starts_with('/')
            || entry_name.contains('\\')
            || entry_name.contains('\0')
            || entry_name.split('/').any(|seg| seg == "..")
        {
            return Err(AssetError::InvalidAsset(
                "ZIP entry contains unsafe path".to_string(),
            ));
        }
        let lower_name = entry_name.to_ascii_lowercase();
        if lower_name.ends_with("vbaproject.bin") || lower_name.contains("macros/") {
            return Err(AssetError::InvalidAsset(
                "macro-enabled Office entries are forbidden".to_string(),
            ));
        }

        if uncomp_size > ZIP_MAX_ENTRY_BYTES {
            return Err(AssetError::InvalidAsset(
                "ZIP entry exceeds maximum uncompressed size (zip bomb guard)".to_string(),
            ));
        }
        sum_uncompressed = sum_uncompressed.saturating_add(uncomp_size);
        sum_compressed = sum_compressed.saturating_add(comp_size);
        if sum_uncompressed > ZIP_MAX_TOTAL_BYTES {
            return Err(AssetError::InvalidAsset(
                "ZIP total uncompressed size exceeds limit (zip bomb guard)".to_string(),
            ));
        }
        let ratio_base = sum_compressed.max(1);
        if sum_uncompressed / ratio_base > ZIP_MAX_COMPRESSION_RATIO {
            return Err(AssetError::InvalidAsset(
                "ZIP compression ratio exceeds limit (zip bomb guard)".to_string(),
            ));
        }

        if lower_name == "mimetype" {
            odf_mimetype_local_off = Some(local_offset);
        }
        names.push(lower_name);
        entries_seen = entries_seen.saturating_add(1);
        if entries_seen > ZIP_MAX_ENTRIES {
            return Err(AssetError::InvalidAsset(
                "ZIP archive exceeds maximum entry count (zip bomb guard)".to_string(),
            ));
        }
        cursor = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }

    if entries_seen != total_entries {
        return Err(AssetError::InvalidAsset(
            "ZIP central directory entry count mismatch".to_string(),
        ));
    }

    match kind {
        SpecKind::OoxmlDocx => {
            if !names.iter().any(|n| n == "[content_types].xml")
                || !names.iter().any(|n| n.starts_with("word/"))
            {
                return Err(AssetError::InvalidAsset(
                    "invalid DOCX structure".to_string(),
                ));
            }
        }
        SpecKind::OoxmlPptx => {
            if !names.iter().any(|n| n == "[content_types].xml")
                || !names.iter().any(|n| n.starts_with("ppt/"))
            {
                return Err(AssetError::InvalidAsset(
                    "invalid PPTX structure".to_string(),
                ));
            }
        }
        SpecKind::OoxmlXlsx => {
            if !names.iter().any(|n| n == "[content_types].xml")
                || !names.iter().any(|n| n.starts_with("xl/"))
            {
                return Err(AssetError::InvalidAsset(
                    "invalid XLSX structure".to_string(),
                ));
            }
        }
        SpecKind::OdfOdt | SpecKind::OdfOdp | SpecKind::OdfOds => {
            let expected_mime = match kind {
                SpecKind::OdfOdt => "application/vnd.oasis.opendocument.text",
                SpecKind::OdfOdp => "application/vnd.oasis.opendocument.presentation",
                SpecKind::OdfOds => "application/vnd.oasis.opendocument.spreadsheet",
                _ => "",
            };
            let local_off = odf_mimetype_local_off.ok_or_else(|| {
                AssetError::InvalidAsset("invalid ODF structure: missing mimetype".to_string())
            })?;
            let mime_bytes = read_stored_zip_entry(&mut f, file_len, local_off, "mimetype")?;
            let mime_str = std::str::from_utf8(&mime_bytes)
                .map_err(|_| {
                    AssetError::InvalidAsset("ODF mimetype entry is not UTF-8".to_string())
                })?
                .trim();
            if mime_str != expected_mime {
                return Err(AssetError::InvalidAsset(format!(
                    "ODF mimetype mismatch: expected '{expected_mime}'"
                )));
            }
        }
        _ => {}
    }

    Ok(())
}
