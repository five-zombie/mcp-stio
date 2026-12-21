//! OOXML document extractors (`.docx`, `.pptx`, `.xlsx`).

use std::collections::HashMap;
use std::path::Path;

use crate::raw_assets::{AssetError, ExtractorStatus};

use super::zip_xml::{
    TextOutcomeMeta, XmlToken, ZipEntryMeta, ZipIndex, build_text_outcome, decode_xml_entities,
    extract_flow_xml_text, extract_xml_attr, iter_xml_tokens, parse_tag_name,
    push_newline_collapsed,
};
use super::{DocExtractRequest, ExtractOutcome};

pub(super) fn extract_docx(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let doc_meta = zip
        .find_case_insensitive("word/document.xml")
        .ok_or_else(|| AssetError::InvalidAsset("DOCX missing word/document.xml".to_string()))?;
    let xml = zip.read_entry_text(&doc_meta)?;
    let text = extract_flow_xml_text(&xml, &["w:t"]);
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

fn parse_slide_number(lower_name: &str) -> Option<u32> {
    let rest = lower_name.strip_prefix("ppt/slides/slide")?;
    let num = rest.strip_suffix(".xml")?;
    num.parse::<u32>().ok()
}

pub(super) fn extract_pptx(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let mut slides: Vec<(u32, ZipEntryMeta)> = Vec::new();
    for e in &zip.entries {
        if let Some(n) = parse_slide_number(&e.lower_name) {
            slides.push((n, e.clone()));
        }
    }
    slides.sort_by_key(|(n, _)| *n);
    let total_pages = slides.len() as u32;
    if slides.is_empty() {
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(0),
                sheet: None,
                sheets: None,
                hint: None,
            },
        ));
    }
    let idx = req.page.saturating_sub(1) as usize;
    let Some((_, slide_meta)) = slides.get(idx) else {
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(total_pages),
                sheet: None,
                sheets: None,
                hint: Some("Requested slide exceeds PPTX slide count".to_string()),
            },
        ));
    };
    let xml = zip.read_entry_text(slide_meta)?;
    let text = extract_flow_xml_text(&xml, &["a:t"]);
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

fn parse_xlsx_shared_strings(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut current = String::new();

    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                match name {
                    "si" => {
                        if is_closing {
                            if in_si {
                                out.push(std::mem::take(&mut current));
                                in_si = false;
                            }
                        } else if self_closing {
                            out.push(String::new());
                        } else {
                            in_si = true;
                            current.clear();
                        }
                    }
                    "rPh" => {
                        if is_closing {
                            in_rph = false;
                        } else if !self_closing {
                            in_rph = true;
                        }
                    }
                    "t" => {
                        if is_closing {
                            in_t = false;
                        } else if !self_closing {
                            in_t = true;
                        }
                    }
                    _ => {}
                }
            }
            XmlToken::Text(t) => {
                if in_si && in_t && !in_rph {
                    current.push_str(&decode_xml_entities(t));
                }
            }
        }
    }
    out
}

fn normalize_xlsx_target(target: &str) -> Option<String> {
    let cleaned = target.replace('\\', "/");
    let stripped = cleaned.trim_start_matches('/');
    if stripped.is_empty() || stripped.split('/').any(|s| s == "..") {
        return None;
    }
    if stripped.to_ascii_lowercase().starts_with("xl/") {
        Some(stripped.to_string())
    } else {
        Some(format!("xl/{stripped}"))
    }
}

fn parse_xlsx_rels(xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for tok in iter_xml_tokens(xml) {
        if let XmlToken::Tag(raw) = tok {
            let (name, is_closing, _) = parse_tag_name(raw);
            if !is_closing
                && name == "Relationship"
                && let (Some(id), Some(target)) =
                    (extract_xml_attr(raw, "Id"), extract_xml_attr(raw, "Target"))
                && let Some(norm) = normalize_xlsx_target(&target)
            {
                map.insert(id, norm);
            }
        }
    }
    map
}

fn parse_xlsx_sheets(
    workbook_xml: &str,
    rels: &HashMap<String, String>,
) -> Vec<(String, Option<String>)> {
    let mut sheets = Vec::new();
    for tok in iter_xml_tokens(workbook_xml) {
        if let XmlToken::Tag(raw) = tok {
            let (name, is_closing, _) = parse_tag_name(raw);
            if !is_closing && name == "sheet" {
                let sheet_name = extract_xml_attr(raw, "name")
                    .unwrap_or_else(|| format!("Sheet{}", sheets.len() + 1));
                let target = extract_xml_attr(raw, "r:id").and_then(|rid| rels.get(&rid).cloned());
                sheets.push((sheet_name, target));
            }
        }
    }
    sheets
}

fn parse_xlsx_worksheet(xml: &str, shared_strings: &[String]) -> String {
    let mut out = String::new();
    let mut row_cells: Vec<String> = Vec::new();
    let mut in_row = false;
    let mut in_cell = false;
    let mut cell_type = String::new();
    let mut cell_val = String::new();
    let mut in_v = false;
    let mut in_is = false;
    let mut in_t = false;

    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                match name {
                    "row" => {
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
                    "c" if in_row => {
                        if is_closing {
                            let resolved = if cell_type == "s" {
                                match cell_val.trim().parse::<usize>() {
                                    Ok(idx) => shared_strings.get(idx).cloned().unwrap_or_default(),
                                    Err(_) => String::new(),
                                }
                            } else if cell_type == "b" {
                                if cell_val.trim() == "1" {
                                    "TRUE".to_string()
                                } else {
                                    "FALSE".to_string()
                                }
                            } else {
                                cell_val.clone()
                            };
                            row_cells.push(resolved);
                            in_cell = false;
                            cell_type.clear();
                            cell_val.clear();
                        } else if self_closing {
                            row_cells.push(String::new());
                        } else {
                            in_cell = true;
                            cell_type = extract_xml_attr(raw, "t").unwrap_or_default();
                            cell_val.clear();
                        }
                    }
                    "v" if in_cell => {
                        in_v = !is_closing && !self_closing;
                    }
                    "is" if in_cell => {
                        in_is = !is_closing && !self_closing;
                    }
                    "t" if in_cell && in_is => {
                        in_t = !is_closing && !self_closing;
                    }
                    _ => {}
                }
            }
            XmlToken::Text(t) => {
                if in_cell && (in_v || (in_is && in_t)) {
                    cell_val.push_str(&decode_xml_entities(t));
                }
            }
        }
    }
    out
}

pub(super) fn select_named_item<'a>(
    names: &'a [String],
    requested_name: Option<&str>,
    page: u32,
    kind_label: &str,
) -> Result<Option<(usize, &'a str)>, AssetError> {
    if names.is_empty() {
        return Ok(None);
    }
    if let Some(target) = requested_name {
        if let Some((idx, name)) = names.iter().enumerate().find(|(_, n)| n.as_str() == target) {
            return Ok(Some((idx, name.as_str())));
        }
        if let Some((idx, name)) = names
            .iter()
            .enumerate()
            .find(|(_, n)| n.eq_ignore_ascii_case(target))
        {
            return Ok(Some((idx, name.as_str())));
        }
        return Err(AssetError::InvalidParams(format!(
            "{kind_label} '{target}' not found"
        )));
    }
    let idx = page.saturating_sub(1) as usize;
    Ok(names.get(idx).map(|n| (idx, n.as_str())))
}

pub(super) fn extract_xlsx(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let wb_meta = zip
        .find_case_insensitive("xl/workbook.xml")
        .ok_or_else(|| AssetError::InvalidAsset("XLSX missing xl/workbook.xml".to_string()))?;
    let wb_xml = zip.read_entry_text(&wb_meta)?;
    let rels = match zip.find_case_insensitive("xl/_rels/workbook.xml.rels") {
        Some(m) => {
            let xml = zip.read_entry_text(&m)?;
            parse_xlsx_rels(&xml)
        }
        None => HashMap::new(),
    };
    let shared_strings = match zip.find_case_insensitive("xl/sharedstrings.xml") {
        Some(m) => {
            let xml = zip.read_entry_text(&m)?;
            parse_xlsx_shared_strings(&xml)
        }
        None => Vec::new(),
    };

    let sheet_defs = parse_xlsx_sheets(&wb_xml, &rels);
    let sheet_names: Vec<String> = sheet_defs.iter().map(|(n, _)| n.clone()).collect();
    let total_pages = sheet_names.len() as u32;
    let selected = select_named_item(&sheet_names, req.sheet.as_deref(), req.page, "sheet")?;
    let Some((idx, selected_name)) = selected else {
        let hint = if sheet_names.is_empty() {
            None
        } else {
            Some("Requested page exceeds XLSX sheet count".to_string())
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

    let fallback_path = format!("xl/worksheets/sheet{}.xml", idx + 1);
    let target_path = sheet_defs[idx].1.as_deref().unwrap_or(&fallback_path);
    let text = match zip.find_case_insensitive(target_path) {
        Some(ws_meta) => {
            let ws_xml = zip.read_entry_text(&ws_meta)?;
            parse_xlsx_worksheet(&ws_xml, &shared_strings)
        }
        None => String::new(),
    };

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

// ---------------------------------------------------------------- ODF Extractors
