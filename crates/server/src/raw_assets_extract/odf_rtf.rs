//! ODF (`.odt`, `.odp`, `.ods`) and RTF (`.rtf`) document extractors.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::raw_assets::{AssetError, ExtractorStatus, MAX_RAW_TEXT_BYTES};

use super::ooxml::select_named_item;
use super::zip_xml::{
    TextOutcomeMeta, XmlToken, ZipIndex, build_text_outcome, decode_xml_entities,
    extract_flow_xml_text, extract_xml_attr, find_tag_end, iter_xml_tokens, parse_tag_name,
    push_newline_collapsed,
};
use super::{DocExtractRequest, ExtractOutcome, MAX_ODS_COL_REPEAT};

fn split_xml_sections(xml: &str, tag_name: &str) -> Vec<(String, String)> {
    let mut sections = Vec::new();
    let mut pos = 0_usize;
    let open_prefix = format!("<{tag_name}");
    let close_tag = format!("</{tag_name}>");

    while let Some(rel) = xml[pos..].find(&open_prefix) {
        let start = pos + rel;
        let after_name = start + open_prefix.len();
        let Some(next_ch) = xml[after_name..].chars().next() else {
            break;
        };
        if !matches!(next_ch, ' ' | '\t' | '\n' | '\r' | '>' | '/') {
            pos = after_name;
            continue;
        }
        let Some(gt_rel) = find_tag_end(&xml[start..]) else {
            break;
        };
        let open_tag_inner = &xml[start + 1..start + gt_rel];
        let body_start = start + gt_rel + 1;
        if open_tag_inner.trim_end().ends_with('/') {
            sections.push((open_tag_inner.to_string(), String::new()));
            pos = body_start;
            continue;
        }
        let Some(close_rel) = xml[body_start..].find(&close_tag) else {
            break;
        };
        let body_end = body_start + close_rel;
        sections.push((
            open_tag_inner.to_string(),
            xml[body_start..body_end].to_string(),
        ));
        pos = body_end + close_tag.len();
    }
    sections
}

pub(super) fn extract_odt(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let meta = zip
        .find_case_insensitive("content.xml")
        .ok_or_else(|| AssetError::InvalidAsset("ODT missing content.xml".to_string()))?;
    let xml = zip.read_entry_text(&meta)?;
    let text = extract_flow_xml_text(&xml, &["text:p", "text:h", "text:span", "text:a"]);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(1),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}

pub(super) fn extract_odp(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let meta = zip
        .find_case_insensitive("content.xml")
        .ok_or_else(|| AssetError::InvalidAsset("ODP missing content.xml".to_string()))?;
    let xml = zip.read_entry_text(&meta)?;
    let pages = split_xml_sections(&xml, "draw:page");
    let total_pages = pages.len() as u32;
    if pages.is_empty() {
        let fallback = extract_flow_xml_text(&xml, &["text:p", "text:h", "text:span", "text:a"]);
        return Ok(build_text_outcome(
            req,
            extractors,
            &fallback,
            TextOutcomeMeta {
                total_pages: Some(1),
                sheet: None,
                sheets: None,
                hint: None,
            },
        ));
    }
    let idx = req.page.saturating_sub(1) as usize;
    let Some((_, body)) = pages.get(idx) else {
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(total_pages),
                sheet: None,
                sheets: None,
                hint: Some("Requested page exceeds ODP slide count".to_string()),
            },
        ));
    };
    let text = extract_flow_xml_text(body, &["text:p", "text:h", "text:span", "text:a"]);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(total_pages),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}

fn parse_ods_table_tsv(table_xml: &str) -> String {
    let mut out = String::new();
    let mut row_cells: Vec<String> = Vec::new();
    let mut in_row = false;
    let mut in_cell = false;
    let mut in_text = false;
    let mut cell_repeat: usize = 1;
    let mut cell_val = String::new();

    for tok in iter_xml_tokens(table_xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                match name {
                    "table:table-row" => {
                        if is_closing {
                            if in_row {
                                while row_cells.last().is_some_and(|c| c.is_empty()) {
                                    row_cells.pop();
                                }
                                if !row_cells.is_empty() {
                                    push_newline_collapsed(&mut out);
                                    out.push_str(&row_cells.join("\t"));
                                }
                                row_cells.clear();
                                in_row = false;
                            }
                        } else if !self_closing {
                            row_cells.clear();
                            in_row = true;
                        }
                    }
                    "table:table-cell" if in_row => {
                        if is_closing {
                            let val = cell_val.trim().to_string();
                            let reps = cell_repeat.clamp(1, MAX_ODS_COL_REPEAT);
                            for _ in 0..reps {
                                row_cells.push(val.clone());
                            }
                            in_cell = false;
                            cell_val.clear();
                            cell_repeat = 1;
                        } else if self_closing {
                            let reps = extract_xml_attr(raw, "table:number-columns-repeated")
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1)
                                .clamp(1, MAX_ODS_COL_REPEAT);
                            for _ in 0..reps {
                                row_cells.push(String::new());
                            }
                        } else {
                            in_cell = true;
                            cell_val.clear();
                            cell_repeat = extract_xml_attr(raw, "table:number-columns-repeated")
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1);
                        }
                    }
                    "text:p" | "text:h" if in_cell => {
                        if is_closing {
                            in_text = false;
                            if !cell_val.is_empty() && !cell_val.ends_with(' ') {
                                cell_val.push(' ');
                            }
                        } else if !self_closing {
                            in_text = true;
                        }
                    }
                    _ => {}
                }
            }
            XmlToken::Text(t) => {
                if in_cell && in_text {
                    cell_val.push_str(&decode_xml_entities(t));
                }
            }
        }
    }
    out
}

pub(super) fn extract_ods(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let meta = zip
        .find_case_insensitive("content.xml")
        .ok_or_else(|| AssetError::InvalidAsset("ODS missing content.xml".to_string()))?;
    let xml = zip.read_entry_text(&meta)?;
    let tables = split_xml_sections(&xml, "table:table");
    let sheet_names: Vec<String> = tables
        .iter()
        .enumerate()
        .map(|(i, (open_tag, _))| {
            extract_xml_attr(open_tag, "table:name").unwrap_or_else(|| format!("Sheet{}", i + 1))
        })
        .collect();
    let total_pages = sheet_names.len() as u32;
    let selected = select_named_item(&sheet_names, req.sheet.as_deref(), req.page, "sheet")?;
    let Some((idx, selected_name)) = selected else {
        let hint = if sheet_names.is_empty() {
            None
        } else {
            Some("Requested page exceeds ODS sheet count".to_string())
        };
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(total_pages),
                sheet: None,
                sheets: Some(sheet_names),
                hint,
            },
        ));
    };
    let text = parse_ods_table_tsv(&tables[idx].1);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(total_pages),
            sheet: Some(selected_name.to_string()),
            sheets: Some(sheet_names),
            hint: None,
        },
    ))
}

// ---------------------------------------------------------------- Lightweight RTF Stripper

fn is_skipped_rtf_destination(word: &str) -> bool {
    matches!(
        word,
        "fonttbl"
            | "colortbl"
            | "stylesheet"
            | "info"
            | "pict"
            | "object"
            | "header"
            | "headerl"
            | "headerr"
            | "headerf"
            | "footer"
            | "footerl"
            | "footerr"
            | "footerf"
            | "xmlnstbl"
            | "themedata"
            | "colorschememapping"
            | "datastore"
            | "latentstyles"
            | "listtable"
            | "listoverridetable"
            | "rsidtbl"
            | "generator"
            | "panose"
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn strip_rtf_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    // Stack tracks (skip_destination, uc_fallback_skip_count) per brace level.
    let mut stack: Vec<(bool, usize)> = vec![(false, 1)];
    let mut i = 0_usize;
    let mut pending_skip_chars = 0_usize;

    while i < bytes.len() {
        let b = bytes[i];
        let skipping = stack.last().is_some_and(|s| s.0);
        match b {
            b'{' => {
                let top = stack.last().copied().unwrap_or((false, 1));
                stack.push(top);
                i += 1;
            }
            b'}' => {
                if stack.len() > 1 {
                    stack.pop();
                }
                pending_skip_chars = 0;
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                let next = bytes[i];
                match next {
                    b'\\' | b'{' | b'}' => {
                        if !skipping {
                            if pending_skip_chars > 0 {
                                pending_skip_chars -= 1;
                            } else {
                                out.push(next as char);
                            }
                        }
                        i += 1;
                    }
                    b'*' => {
                        if let Some(top) = stack.last_mut() {
                            top.0 = true;
                        }
                        i += 1;
                    }
                    b'\'' => {
                        if i + 2 < bytes.len()
                            && let (Some(hi), Some(lo)) =
                                (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
                        {
                            let val = (hi << 4) | lo;
                            if !skipping {
                                if pending_skip_chars > 0 {
                                    pending_skip_chars -= 1;
                                } else {
                                    out.push(val as char);
                                }
                            }
                            i += 3;
                        } else {
                            i += 1;
                        }
                    }
                    b'~' => {
                        if !skipping {
                            out.push(' ');
                        }
                        i += 1;
                    }
                    b'\n' | b'\r' => {
                        if !skipping {
                            push_newline_collapsed(&mut out);
                        }
                        i += 1;
                    }
                    b'a'..=b'z' | b'A'..=b'Z' => {
                        let w_start = i;
                        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        let word = std::str::from_utf8(&bytes[w_start..i]).unwrap_or("");
                        let p_start = i;
                        if i < bytes.len() && bytes[i] == b'-' {
                            i += 1;
                        }
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        let param_str = std::str::from_utf8(&bytes[p_start..i]).unwrap_or("");
                        let param: Option<i32> = if param_str.is_empty() {
                            None
                        } else {
                            param_str.parse::<i32>().ok()
                        };
                        if i < bytes.len() && bytes[i] == b' ' {
                            i += 1;
                        }
                        if is_skipped_rtf_destination(word) {
                            if let Some(top) = stack.last_mut() {
                                top.0 = true;
                            }
                            continue;
                        }
                        match word {
                            "uc" => {
                                if let Some(n) = param
                                    && let Some(top) = stack.last_mut()
                                {
                                    top.1 = n.max(0) as usize;
                                }
                            }
                            "u" if !skipping => {
                                if let Some(raw_code) = param {
                                    let code_u16 = if raw_code < 0 {
                                        (raw_code + 65_536) as u32
                                    } else {
                                        raw_code as u32
                                    };
                                    if let Some(ch) = char::from_u32(code_u16) {
                                        out.push(ch);
                                    }
                                    pending_skip_chars = stack.last().map(|s| s.1).unwrap_or(1);
                                }
                            }
                            "par" | "line" | "row" if !skipping => {
                                push_newline_collapsed(&mut out);
                            }
                            "tab" | "cell" if !skipping => {
                                out.push('\t');
                            }
                            "emdash" if !skipping => out.push('—'),
                            "endash" if !skipping => out.push('–'),
                            _ => {}
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            b'\n' | b'\r' => {
                i += 1;
            }
            other => {
                if !skipping {
                    if pending_skip_chars > 0 {
                        pending_skip_chars -= 1;
                    } else if other.is_ascii() {
                        out.push(other as char);
                    }
                }
                i += 1;
            }
        }
    }
    out.trim().to_string()
}

pub(super) fn extract_rtf(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut file =
        File::open(canon_file).map_err(|e| AssetError::Io(format!("failed to open RTF: {e}")))?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_RAW_TEXT_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| AssetError::Io(format!("failed to read RTF: {e}")))?;
    if buf.len() as u64 > MAX_RAW_TEXT_BYTES {
        return Err(AssetError::PayloadTooLarge(
            "RTF asset exceeds maximum readable size".to_string(),
        ));
    }
    let text = strip_rtf_text(&buf);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(1),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}
