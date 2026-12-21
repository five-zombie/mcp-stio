//! Bounded streaming ZIP central-directory reader and linear-time XML text tokenizer.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::DeflateDecoder;

use crate::raw_assets::{
    AssetError, ExtractorStatus, ZIP_MAX_COMPRESSION_RATIO, ZIP_MAX_ENTRIES, ZIP_MAX_ENTRY_BYTES,
    ZIP_MAX_TOTAL_BYTES,
};

use super::{
    DocExtractRequest, ExtractOutcome, MAX_CENTRAL_DIR_BYTES, ZIP_METHOD_DEFLATE,
    ZIP_METHOD_STORED, ZIP_RATIO_GUARD_MIN_BYTES, slice_utf8_bytes,
};

#[derive(Debug, Clone)]
pub(super) struct ZipEntryMeta {
    pub(super) lower_name: String,
    method: u16,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
}

pub(super) struct ZipIndex {
    file: File,
    file_len: u64,
    pub(super) entries: Vec<ZipEntryMeta>,
    decompressed_budget: u64,
}

impl ZipIndex {
    pub(super) fn open(path: &Path) -> Result<Self, AssetError> {
        let mut file =
            File::open(path).map_err(|e| AssetError::Io(format!("failed to open archive: {e}")))?;
        let file_len = file
            .metadata()
            .map_err(|e| AssetError::Io(format!("failed to stat archive: {e}")))?
            .len();
        if file_len < 22 {
            return Err(AssetError::InvalidAsset(
                "ZIP archive is truncated".to_string(),
            ));
        }

        let tail_len = file_len.min(65_557);
        let tail_start = file_len.saturating_sub(tail_len);
        file.seek(SeekFrom::Start(tail_start))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
        let mut tail = vec![0_u8; tail_len as usize];
        file.read_exact(&mut tail)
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
        if total_entries == u16::MAX as usize {
            return Err(AssetError::InvalidAsset(
                "ZIP64 archives are not supported".to_string(),
            ));
        }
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
        if cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64 {
            return Err(AssetError::InvalidAsset(
                "ZIP64 archives are not supported".to_string(),
            ));
        }
        if cd_offset.saturating_add(cd_size) > eocd_abs || cd_size > MAX_CENTRAL_DIR_BYTES {
            return Err(AssetError::InvalidAsset(
                "corrupt ZIP central directory".to_string(),
            ));
        }

        file.seek(SeekFrom::Start(cd_offset))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
        let mut cd = vec![0_u8; cd_size as usize];
        file.read_exact(&mut cd)
            .map_err(|e| AssetError::Io(format!("read central directory failed: {e}")))?;

        let mut cursor = 0_usize;
        let mut sum_uncompressed: u64 = 0;
        let mut sum_compressed: u64 = 0;
        let mut entries = Vec::with_capacity(total_entries);

        while cursor + 46 <= cd.len() {
            if cd[cursor..cursor + 4] != [0x50, 0x4B, 0x01, 0x02] {
                return Err(AssetError::InvalidAsset(
                    "invalid ZIP central directory entry".to_string(),
                ));
            }
            let method = u16::from_le_bytes([cd[cursor + 10], cd[cursor + 11]]);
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
            if comp_size == u32::MAX as u64 || uncomp_size == u32::MAX as u64 {
                return Err(AssetError::InvalidAsset(
                    "ZIP64 entry sizes are not supported".to_string(),
                ));
            }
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
                    "ZIP entry contains forbidden path".to_string(),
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
            if sum_uncompressed > ZIP_RATIO_GUARD_MIN_BYTES
                && sum_uncompressed / ratio_base > ZIP_MAX_COMPRESSION_RATIO
            {
                return Err(AssetError::InvalidAsset(
                    "ZIP compression ratio exceeds limit (zip bomb guard)".to_string(),
                ));
            }
            entries.push(ZipEntryMeta {
                lower_name,
                method,
                comp_size,
                uncomp_size,
                local_offset,
            });
            if entries.len() > ZIP_MAX_ENTRIES {
                return Err(AssetError::InvalidAsset(
                    "ZIP archive exceeds maximum entry count (zip bomb guard)".to_string(),
                ));
            }
            cursor = name_end
                .saturating_add(extra_len)
                .saturating_add(comment_len);
        }

        if entries.len() != total_entries {
            return Err(AssetError::InvalidAsset(
                "ZIP central directory entry count mismatch".to_string(),
            ));
        }

        Ok(Self {
            file,
            file_len,
            entries,
            decompressed_budget: ZIP_MAX_TOTAL_BYTES,
        })
    }

    pub(super) fn find_case_insensitive(&self, target: &str) -> Option<ZipEntryMeta> {
        let lower = target.to_ascii_lowercase();
        self.entries.iter().find(|e| e.lower_name == lower).cloned()
    }

    pub(super) fn read_entry_text(&mut self, meta: &ZipEntryMeta) -> Result<String, AssetError> {
        let bytes = self.read_entry_bytes(meta, ZIP_MAX_ENTRY_BYTES)?;
        String::from_utf8(bytes).map_err(|_| {
            AssetError::InvalidAsset("archive XML entry is not valid UTF-8".to_string())
        })
    }

    fn read_entry_bytes(
        &mut self,
        meta: &ZipEntryMeta,
        max_bytes: u64,
    ) -> Result<Vec<u8>, AssetError> {
        let effective_limit = max_bytes.min(self.decompressed_budget);
        if meta.local_offset.saturating_add(30) > self.file_len {
            return Err(AssetError::InvalidAsset(
                "ZIP local header out of bounds".to_string(),
            ));
        }
        self.file
            .seek(SeekFrom::Start(meta.local_offset))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
        let mut lh = [0_u8; 30];
        self.file
            .read_exact(&mut lh)
            .map_err(|e| AssetError::Io(format!("read local header failed: {e}")))?;
        if lh[0..4] != [0x50, 0x4B, 0x03, 0x04] {
            return Err(AssetError::InvalidAsset(
                "invalid ZIP local file header".to_string(),
            ));
        }
        let local_method = u16::from_le_bytes([lh[8], lh[9]]);
        if local_method != meta.method {
            return Err(AssetError::InvalidAsset(
                "ZIP compression method mismatch".to_string(),
            ));
        }
        let name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
        let extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
        let data_off = meta
            .local_offset
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);
        if data_off.saturating_add(meta.comp_size) > self.file_len {
            return Err(AssetError::InvalidAsset(
                "ZIP entry payload out of bounds".to_string(),
            ));
        }
        self.file
            .seek(SeekFrom::Start(data_off))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;

        let cap = effective_limit.saturating_add(1);
        let mut out = Vec::new();
        match meta.method {
            ZIP_METHOD_STORED => {
                if meta.comp_size > effective_limit {
                    return Err(AssetError::InvalidAsset(
                        "ZIP entry exceeds maximum decompressed size (zip bomb guard)".to_string(),
                    ));
                }
                self.file
                    .by_ref()
                    .take(meta.comp_size)
                    .read_to_end(&mut out)
                    .map_err(|e| AssetError::Io(format!("read stored entry failed: {e}")))?;
            }
            ZIP_METHOD_DEFLATE => {
                let limited = self.file.by_ref().take(meta.comp_size);
                let mut decoder = DeflateDecoder::new(limited).take(cap);
                decoder.read_to_end(&mut out).map_err(|e| {
                    AssetError::InvalidAsset(format!("failed to inflate ZIP entry: {e}"))
                })?;
                if (out.len() as u64) > effective_limit {
                    return Err(AssetError::InvalidAsset(
                        "ZIP entry exceeds maximum decompressed size (zip bomb guard)".to_string(),
                    ));
                }
                let actual_len = out.len() as u64;
                if actual_len > ZIP_RATIO_GUARD_MIN_BYTES
                    && actual_len / meta.comp_size.max(1) > ZIP_MAX_COMPRESSION_RATIO
                {
                    return Err(AssetError::InvalidAsset(
                        "ZIP actual compression ratio exceeds limit (zip bomb guard)".to_string(),
                    ));
                }
            }
            other => {
                return Err(AssetError::InvalidAsset(format!(
                    "unsupported ZIP compression method ({other})"
                )));
            }
        }

        if meta.uncomp_size > ZIP_MAX_ENTRY_BYTES {
            return Err(AssetError::InvalidAsset(
                "ZIP entry exceeds maximum uncompressed size (zip bomb guard)".to_string(),
            ));
        }
        self.decompressed_budget = self.decompressed_budget.saturating_sub(out.len() as u64);
        Ok(out)
    }
}

// ---------------------------------------------------------------- Linear-Time XML Helpers

pub(super) fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        if entity.len() > 16 {
            out.push('&');
            rest = after;
            continue;
        }
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&num[2..], 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            num if num.starts_with('#') => {
                if let Ok(code) = num[1..].parse::<u32>()
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

pub(super) fn parse_tag_name(raw_tag: &str) -> (&str, bool, bool) {
    let trimmed = raw_tag.trim();
    if let Some(rest) = trimmed.strip_prefix('/') {
        let name = rest
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        return (name, true, false);
    }
    let self_closing = trimmed.ends_with('/');
    let body = trimmed.trim_end_matches('/');
    let name = body
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or("");
    (name, false, self_closing)
}

pub(super) fn extract_xml_attr(raw_tag: &str, attr_name: &str) -> Option<String> {
    let bytes = raw_tag.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && bytes[i] != b'='
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = &raw_tag[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let val = &raw_tag[val_start..i];
        if key == attr_name {
            return Some(decode_xml_entities(val));
        }
        i += 1;
    }
    None
}

pub(super) enum XmlToken<'a> {
    Text(&'a str),
    Tag(&'a str),
}

pub(super) fn iter_xml_tokens(xml: &str) -> Vec<XmlToken<'_>> {
    let mut tokens = Vec::new();
    let mut pos = 0_usize;
    while pos < xml.len() {
        let rest = &xml[pos..];
        let Some(lt_rel) = rest.find('<') else {
            if !rest.is_empty() {
                tokens.push(XmlToken::Text(rest));
            }
            break;
        };
        if lt_rel > 0 {
            tokens.push(XmlToken::Text(&rest[..lt_rel]));
        }
        let tag_start = pos + lt_rel;
        let after = &xml[tag_start..];
        if after.starts_with("<!--") {
            if let Some(end) = after.find("-->") {
                pos = tag_start + end + 3;
            } else {
                break;
            }
            continue;
        }
        if after.starts_with("<![CDATA[") {
            if let Some(end) = after.find("]]>") {
                let inner = &after[9..end];
                if !inner.is_empty() {
                    tokens.push(XmlToken::Text(inner));
                }
                pos = tag_start + end + 3;
            } else {
                break;
            }
            continue;
        }
        if after.starts_with("<?") {
            if let Some(end) = after.find("?>") {
                pos = tag_start + end + 2;
            } else {
                break;
            }
            continue;
        }
        let Some(gt_rel) = find_tag_end(after) else {
            break;
        };
        tokens.push(XmlToken::Tag(&after[1..gt_rel]));
        pos = tag_start + gt_rel + 1;
    }
    tokens
}

pub(super) fn find_tag_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

pub(super) fn extract_flow_xml_text(xml: &str, only_text_tags: &[&str]) -> String {
    let mut out = String::new();
    let mut in_text_depth = 0_usize;

    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                if only_text_tags.contains(&name) {
                    if is_closing {
                        in_text_depth = in_text_depth.saturating_sub(1);
                    } else if !self_closing {
                        in_text_depth = in_text_depth.saturating_add(1);
                    }
                }
                if is_closing {
                    if matches!(
                        name,
                        "w:p" | "a:p" | "text:p" | "text:h" | "table:table-row"
                    ) {
                        push_newline_collapsed(&mut out);
                    }
                } else if !only_text_tags.contains(&name) {
                    if matches!(name, "w:br" | "w:cr" | "a:br" | "text:line-break") {
                        out.push('\n');
                    } else if matches!(name, "w:tab" | "text:tab") {
                        out.push('\t');
                    } else if name == "text:s" {
                        out.push(' ');
                    }
                }
            }
            XmlToken::Text(t) => {
                if only_text_tags.is_empty() || in_text_depth > 0 {
                    let decoded = decode_xml_entities(t);
                    out.push_str(&decoded);
                }
            }
        }
    }
    out.trim_end().to_string()
}

pub(super) fn push_newline_collapsed(out: &mut String) {
    if out.is_empty() {
        return;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
}

pub(super) struct TextOutcomeMeta {
    pub(super) total_pages: Option<u32>,
    pub(super) sheet: Option<String>,
    pub(super) sheets: Option<Vec<String>>,
    pub(super) hint: Option<String>,
}

pub(super) fn build_text_outcome(
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
    full_text: &str,
    meta: TextOutcomeMeta,
) -> ExtractOutcome {
    let total_bytes = full_text.len() as u64;
    let (sliced, actual_offset, truncated) = slice_utf8_bytes(full_text, req.offset, req.limit);
    ExtractOutcome {
        extractor_available: true,
        needs_ocr: false,
        page: req.page,
        total_pages: meta.total_pages,
        sheet: meta.sheet,
        sheets: meta.sheets,
        offset: actual_offset,
        limit: req.limit,
        total_bytes,
        truncated,
        text: Some(sliced),
        video: None,
        hint: meta.hint,
        extractors,
    }
}

// ---------------------------------------------------------------- OOXML Extractors
