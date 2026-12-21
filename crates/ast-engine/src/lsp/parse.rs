//! LSP response parsers, UTF-16/UTF-8 span conversion, `WorkspaceEdit` validation, and in-memory text edits.

use std::path::Path;

use serde_json::Value;

use crate::symbol::{
    AstError, AstLanguage, CrossFileReference, FileLocation, Position, Range, Reference, Symbol,
    SymbolKind, TextSpan, WorkspaceSymbolHit,
};

use super::uri::{CrossFileSourceCache, file_uri_to_rel_path, file_uris_equal};
use super::{
    LspDiagnostic, LspDocumentEdit, LspHoverInfo, LspPrepareRename, LspServerCapabilities,
    LspTextDocumentSync, LspTextEdit, LspWorkspaceEdit,
};

// ------------------------------------------------------------ response parsing

fn capability_enabled(caps: &Value, key: &str) -> bool {
    match caps.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Object(_)) => true,
        _ => false,
    }
}

fn parse_text_document_sync(val: Option<&Value>) -> (LspTextDocumentSync, bool) {
    match val {
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) => (LspTextDocumentSync::None, false),
            Some(1) => (LspTextDocumentSync::Full, true),
            Some(2) => (LspTextDocumentSync::Incremental, true),
            _ => (LspTextDocumentSync::Full, true),
        },
        Some(Value::Object(obj)) => {
            let sync = match obj.get("change").and_then(|v| v.as_u64()) {
                Some(0) => LspTextDocumentSync::None,
                Some(1) => LspTextDocumentSync::Full,
                Some(2) => LspTextDocumentSync::Incremental,
                _ => LspTextDocumentSync::Full,
            };
            let open_close = obj
                .get("openClose")
                .and_then(|v| v.as_bool())
                .unwrap_or(sync != LspTextDocumentSync::None);
            (sync, open_close)
        }
        _ => (LspTextDocumentSync::Full, true),
    }
}

fn parse_prepare_rename_capability(caps: &Value) -> bool {
    caps.get("renameProvider")
        .and_then(|v| v.as_object())
        .and_then(|obj| obj.get("prepareProvider"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub(super) fn parse_server_capabilities(init_result: &Value) -> LspServerCapabilities {
    let caps = init_result.get("capabilities").unwrap_or(&Value::Null);
    let (text_document_sync, open_close) = parse_text_document_sync(caps.get("textDocumentSync"));
    LspServerCapabilities {
        text_document_sync,
        open_close,
        document_symbol_provider: capability_enabled(caps, "documentSymbolProvider"),
        definition_provider: capability_enabled(caps, "definitionProvider"),
        references_provider: capability_enabled(caps, "referencesProvider"),
        hover_provider: capability_enabled(caps, "hoverProvider"),
        rename_provider: capability_enabled(caps, "renameProvider"),
        prepare_rename_provider: parse_prepare_rename_capability(caps),
        workspace_symbol_provider: capability_enabled(caps, "workspaceSymbolProvider"),
        document_formatting_provider: capability_enabled(caps, "documentFormattingProvider"),
        document_range_formatting_provider: capability_enabled(
            caps,
            "documentRangeFormattingProvider",
        ),
        diagnostic_provider: capability_enabled(caps, "diagnosticProvider"),
    }
}

pub(super) fn byte_offset_to_line_col_utf16(source: &str, byte_offset: usize) -> Position {
    let clamped = byte_offset.min(source.len());
    let mut row = 0usize;
    let mut col_utf16 = 0usize;
    for (idx, ch) in source.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            row += 1;
            col_utf16 = 0;
        } else {
            col_utf16 += ch.len_utf16();
        }
    }
    Position {
        row,
        column: col_utf16,
    }
}

pub(super) fn line_col_to_byte_offset(
    source: &str,
    target_line: usize,
    target_col_utf16: usize,
) -> usize {
    let mut cur_line = 0usize;
    let mut line_start = 0usize;
    for (idx, ch) in source.char_indices() {
        if cur_line == target_line {
            break;
        }
        if ch == '\n' {
            cur_line += 1;
            line_start = idx + 1;
        }
    }
    if cur_line < target_line {
        return source.len();
    }
    let rest = &source[line_start..];
    let mut utf16_units = 0usize;
    for (rel_idx, ch) in rest.char_indices() {
        if ch == '\n' || utf16_units >= target_col_utf16 {
            return line_start + rel_idx;
        }
        utf16_units += ch.len_utf16();
    }
    line_start + rest.find('\n').unwrap_or(rest.len())
}

fn parse_lsp_positions(val: &Value) -> Option<(Position, Position)> {
    let start = val.get("start")?;
    let end = val.get("end")?;
    let s_line = start.get("line")?.as_u64()? as usize;
    let s_col = start.get("character")?.as_u64()? as usize;
    let e_line = end.get("line")?.as_u64()? as usize;
    let e_col = end.get("character")?.as_u64()? as usize;
    Some((
        Position {
            row: s_line,
            column: s_col,
        },
        Position {
            row: e_line,
            column: e_col,
        },
    ))
}

fn parse_text_span(val: &Value, source: Option<&str>) -> Option<TextSpan> {
    let (start, end) = parse_lsp_positions(val)?;
    let byte_range = source.map(|src| {
        let start_byte = line_col_to_byte_offset(src, start.row, start.column);
        let end_byte = line_col_to_byte_offset(src, end.row, end.column).max(start_byte);
        (start_byte, end_byte)
    });
    Some(TextSpan {
        start,
        end,
        byte_range,
    })
}

fn parse_lsp_range(val: &Value, source: &str) -> Option<Range> {
    parse_text_span(val, Some(source))?.to_range()
}

/// Map LSP `SymbolKind` numbers to `mcp-studio`'s 5-kind contract aligned with
/// `ticket_contracts.kind` (`function`, `struct`, `enum`, `trait`, `module`).
/// Kinds outside that contract (`Constant` 14, `Variable` 13, `Field` 8, `Property` 7,
/// `TypeParameter` 26) are intentionally unmapped.
pub(super) fn map_lsp_symbol_kind(kind_num: u64) -> Option<SymbolKind> {
    match kind_num {
        12 | 6 | 9 => Some(SymbolKind::Function), // Function, Method, Constructor
        5 | 23 => Some(SymbolKind::Struct),       // Class, Struct
        10 => Some(SymbolKind::Enum),             // Enum
        11 => Some(SymbolKind::Trait),            // Interface
        2..=4 => Some(SymbolKind::Module),        // Module, Namespace, Package
        _ => None,
    }
}

fn infer_public_from_name(name: &str) -> bool {
    let leaf = name.rsplit("::").next().unwrap_or(name);
    !leaf.starts_with('_') && !leaf.starts_with('#')
}

pub(super) fn infer_symbol_visibility(full_name: &str, snippet: &str, lang: AstLanguage) -> bool {
    let leaf = full_name.rsplit("::").next().unwrap_or(full_name);
    let trimmed = snippet.trim_start();
    match lang {
        // In Go, visibility is determined solely by whether the identifier starts with an uppercase rune.
        AstLanguage::Go => leaf.chars().next().is_some_and(char::is_uppercase),
        AstLanguage::Rust => {
            if trimmed.starts_with("pub ") || trimmed.starts_with("pub(") {
                true
            } else if trimmed.is_empty() {
                infer_public_from_name(full_name)
            } else {
                false
            }
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            if trimmed.starts_with("export ") {
                true
            } else if trimmed.starts_with("private ") || trimmed.starts_with("protected ") {
                false
            } else {
                infer_public_from_name(full_name)
            }
        }
        AstLanguage::Python | AstLanguage::GdScript => infer_public_from_name(full_name),
    }
}

pub(super) fn parse_definition_range(
    result: &Value,
    source: &str,
    expected_uri: &str,
) -> Option<Range> {
    let first = match result {
        Value::Object(_) => result,
        Value::Array(arr) => arr.first()?,
        _ => return None,
    };
    let uri = first
        .get("uri")
        .or_else(|| first.get("targetUri"))
        .and_then(|v| v.as_str())
        .unwrap_or(expected_uri);
    if !file_uris_equal(uri, expected_uri) {
        return None;
    }
    let range_val = first
        .get("targetSelectionRange")
        .or_else(|| first.get("selectionRange"))
        .or_else(|| first.get("targetRange"))
        .or_else(|| first.get("range"))?;
    parse_lsp_range(range_val, source)
}

fn collect_doc_symbols(
    items: &[Value],
    source: &str,
    lang: AstLanguage,
    qualifier: Option<&str>,
    out: &mut Vec<Symbol>,
) {
    for item in items {
        let Some(raw_name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let kind_num = item.get("kind").and_then(|v| v.as_u64()).unwrap_or(0);
        let full_name = match qualifier {
            Some(q) => format!("{q}::{raw_name}"),
            None => raw_name.to_string(),
        };

        if let Some(kind) = map_lsp_symbol_kind(kind_num) {
            let range_val = item
                .get("range")
                .or_else(|| item.get("location").and_then(|l| l.get("range")))
                .or_else(|| item.get("selectionRange"));
            if let Some(rv) = range_val
                && let Some(range) = parse_lsp_range(rv, source)
            {
                let snippet = source.get(range.start_byte..range.end_byte).unwrap_or("");
                let is_public = infer_symbol_visibility(&full_name, snippet, lang);
                out.push(Symbol {
                    name: full_name.clone(),
                    kind,
                    is_public,
                    range,
                });
            }
        }

        if let Some(children) = item.get("children").and_then(|c| c.as_array()) {
            collect_doc_symbols(children, source, lang, Some(&full_name), out);
        }
    }
}

pub(super) fn parse_document_symbols_for(
    result: &Value,
    source: &str,
    lang: AstLanguage,
) -> Vec<Symbol> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_doc_symbols(arr, source, lang, None, &mut out);
    out
}

pub(super) fn parse_references(
    result: &Value,
    source: &str,
    expected_uri: &str,
    leaf_name: &str,
) -> Vec<Reference> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let uri = item
            .get("uri")
            .or_else(|| item.get("targetUri"))
            .and_then(|v| v.as_str())
            .unwrap_or(expected_uri);
        if !file_uris_equal(uri, expected_uri) {
            continue;
        }
        let range_val = item
            .get("range")
            .or_else(|| item.get("targetSelectionRange"))
            .or_else(|| item.get("targetRange"));
        if let Some(rv) = range_val
            && let Some(range) = parse_lsp_range(rv, source)
        {
            out.push(Reference {
                name: leaf_name.to_string(),
                range,
            });
        }
    }
    out
}

pub(super) fn parse_cross_file_references(
    result: &Value,
    project_dir: &Path,
    active_doc: Option<(&str, &str)>,
    leaf_name: &str,
) -> Vec<CrossFileReference> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut cache = CrossFileSourceCache::new(project_dir, active_doc);
    let mut out = Vec::new();
    for item in arr {
        let Some(uri) = item
            .get("uri")
            .or_else(|| item.get("targetUri"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            continue;
        };
        let Some(range_val) = item
            .get("range")
            .or_else(|| item.get("targetSelectionRange"))
            .or_else(|| item.get("targetRange"))
        else {
            continue;
        };
        let src = cache.get(&path);
        let Some(span) = parse_text_span(range_val, src) else {
            continue;
        };
        out.push(CrossFileReference {
            name: leaf_name.to_string(),
            path,
            span,
        });
    }
    out
}

pub(super) fn parse_workspace_symbols(
    result: &Value,
    project_dir: &Path,
) -> Vec<WorkspaceSymbolHit> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut cache = CrossFileSourceCache::new(project_dir, None);
    let mut out = Vec::new();
    for item in arr {
        let Some(name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(kind) = item
            .get("kind")
            .and_then(Value::as_u64)
            .and_then(map_lsp_symbol_kind)
        else {
            continue;
        };
        let Some(loc) = item.get("location") else {
            continue;
        };
        let Some(uri) = loc.get("uri").and_then(Value::as_str) else {
            continue;
        };
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            continue;
        };
        let span = match loc.get("range") {
            None | Some(Value::Null) => None,
            Some(range_val) => {
                let src = cache.get(&path);
                let Some(parsed) = parse_text_span(range_val, src) else {
                    continue;
                };
                Some(parsed)
            }
        };
        let container_name = item
            .get("containerName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        out.push(WorkspaceSymbolHit {
            name: name.to_string(),
            container_name,
            kind,
            location: FileLocation { path, span },
        });
    }
    out
}

fn format_marked_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Object(obj) => {
            let text = obj.get("value").and_then(|v| v.as_str())?.trim();
            if text.is_empty() {
                return None;
            }
            let lang = obj
                .get("language")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if lang.is_empty() {
                Some(text.to_string())
            } else {
                Some(format!("```{lang}\n{text}\n```"))
            }
        }
        _ => None,
    }
}

pub(super) fn validate_rename_new_name(new_name: &str) -> Result<(), AstError> {
    if new_name.trim().is_empty() || new_name.contains(['\0', '\r', '\n']) {
        return Err(AstError::ExternalUnavailable(
            "invalid rename new_name: must be non-empty single-line text without NUL".to_string(),
        ));
    }
    Ok(())
}

fn is_valid_span_order(span: TextSpan) -> bool {
    (span.end.row, span.end.column) >= (span.start.row, span.start.column)
}

pub(super) fn parse_prepare_rename_response(
    result: &Value,
    source: &str,
) -> Result<Option<LspPrepareRename>, AstError> {
    if result.is_null() {
        return Ok(None);
    }
    let Some(obj) = result.as_object() else {
        return Err(AstError::ExternalUnavailable(
            "invalid LSP prepareRename response: expected object or null".to_string(),
        ));
    };
    if let Some(flag_val) = obj.get("defaultBehavior") {
        let Some(flag) = flag_val.as_bool() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename defaultBehavior: expected boolean".to_string(),
            ));
        };
        return if flag {
            Ok(Some(LspPrepareRename::DefaultBehavior))
        } else {
            Ok(None)
        };
    }
    if let Some(range_val) = obj.get("range") {
        let Some(span) = parse_text_span(range_val, Some(source)) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename range".to_string(),
            ));
        };
        if !is_valid_span_order(span) {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename range: end precedes start".to_string(),
            ));
        }
        let placeholder = match obj.get("placeholder") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(AstError::ExternalUnavailable(
                    "invalid LSP prepareRename placeholder: expected string".to_string(),
                ));
            }
        };
        return Ok(Some(LspPrepareRename::Range { span, placeholder }));
    }
    if obj.contains_key("start") && obj.contains_key("end") {
        let Some(span) = parse_text_span(result, Some(source)) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename bare range".to_string(),
            ));
        };
        if !is_valid_span_order(span) {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename range: end precedes start".to_string(),
            ));
        }
        return Ok(Some(LspPrepareRename::Range {
            span,
            placeholder: None,
        }));
    }
    Err(AstError::ExternalUnavailable(
        "invalid LSP prepareRename response: unrecognized object shape".to_string(),
    ))
}

fn parse_text_edit(val: &Value, source: Option<&str>, path: &str) -> Result<LspTextEdit, AstError> {
    let Some(obj) = val.as_object() else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit for '{path}': expected object"
        )));
    };
    let Some(range_val) = obj.get("range") else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit for '{path}': missing range"
        )));
    };
    let Some(span) = parse_text_span(range_val, source) else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit range for '{path}'"
        )));
    };
    if !is_valid_span_order(span) {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit range for '{path}': end precedes start"
        )));
    }
    let Some(new_text) = obj.get("newText").and_then(Value::as_str) else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit for '{path}': missing string newText"
        )));
    };
    Ok(LspTextEdit {
        span,
        new_text: new_text.to_string(),
    })
}

fn parse_workspace_edit_array(
    arr: &[Value],
    project_dir: &Path,
    cache: &mut CrossFileSourceCache<'_>,
) -> Result<Vec<LspDocumentEdit>, AstError> {
    let mut documents = Vec::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP WorkspaceEdit documentChanges entry: expected object".to_string(),
            ));
        };
        if let Some(kind_val) = obj.get("kind") {
            let kind = kind_val.as_str().unwrap_or("<non-string>");
            return Err(AstError::ExternalUnavailable(format!(
                "unsupported LSP WorkspaceEdit resource operation '{kind}'"
            )));
        }
        let Some(td) = obj.get("textDocument").and_then(Value::as_object) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP TextDocumentEdit: missing textDocument object".to_string(),
            ));
        };
        let Some(uri) = td.get("uri").and_then(Value::as_str) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP TextDocumentEdit: missing string uri".to_string(),
            ));
        };
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            return Err(AstError::ExternalUnavailable(format!(
                "LSP WorkspaceEdit rejected URI outside workspace or invalid: {uri}"
            )));
        };
        let version = match td.get("version") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_i64().ok_or_else(|| {
                AstError::ExternalUnavailable(format!(
                    "invalid LSP TextDocumentEdit version for '{path}': expected integer or null"
                ))
            })?),
        };
        let Some(edits_arr) = obj.get("edits").and_then(Value::as_array) else {
            return Err(AstError::ExternalUnavailable(format!(
                "invalid LSP TextDocumentEdit for '{path}': missing edits array"
            )));
        };
        let src = cache.get(&path);
        let mut edits = Vec::with_capacity(edits_arr.len());
        for edit_val in edits_arr {
            edits.push(parse_text_edit(edit_val, src, &path)?);
        }
        if !edits.is_empty() {
            documents.push(LspDocumentEdit {
                path,
                version,
                edits,
            });
        }
    }
    Ok(documents)
}

fn parse_workspace_edit_map(
    map: &serde_json::Map<String, Value>,
    project_dir: &Path,
    cache: &mut CrossFileSourceCache<'_>,
) -> Result<Vec<LspDocumentEdit>, AstError> {
    let mut documents = Vec::new();
    for (uri, edits_val) in map {
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            return Err(AstError::ExternalUnavailable(format!(
                "LSP WorkspaceEdit rejected URI outside workspace or invalid: {uri}"
            )));
        };
        let Some(edits_arr) = edits_val.as_array() else {
            return Err(AstError::ExternalUnavailable(format!(
                "invalid LSP WorkspaceEdit changes entry for '{path}': expected edits array"
            )));
        };
        let src = cache.get(&path);
        let mut edits = Vec::with_capacity(edits_arr.len());
        for edit_val in edits_arr {
            edits.push(parse_text_edit(edit_val, src, &path)?);
        }
        if !edits.is_empty() {
            documents.push(LspDocumentEdit {
                path,
                version: None,
                edits,
            });
        }
    }
    Ok(documents)
}

/// Parse an LSP `WorkspaceEdit` preferring `documentChanges` over `changes` per LSP 3.17.
///
/// Fails closed if any URI fails `file_uri_to_rel_path`, if any `documentChanges` entry is a
/// resource operation (`create`/`rename`/`delete`), or if any edit entry is malformed.
pub(super) fn parse_workspace_edit(
    result: &Value,
    project_dir: &Path,
    active_doc: Option<(&str, &str)>,
) -> Result<LspWorkspaceEdit, AstError> {
    if result.is_null() {
        return Ok(LspWorkspaceEdit::default());
    }
    let Some(obj) = result.as_object() else {
        return Err(AstError::ExternalUnavailable(
            "invalid LSP WorkspaceEdit: expected object or null".to_string(),
        ));
    };
    let mut cache = CrossFileSourceCache::new(project_dir, active_doc);
    if let Some(doc_changes) = obj.get("documentChanges").filter(|v| !v.is_null()) {
        let Some(arr) = doc_changes.as_array() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP WorkspaceEdit documentChanges: expected array".to_string(),
            ));
        };
        let documents = parse_workspace_edit_array(arr, project_dir, &mut cache)?;
        return Ok(LspWorkspaceEdit {
            documents,
            from_document_changes: true,
        });
    }
    if let Some(changes) = obj.get("changes").filter(|v| !v.is_null()) {
        let Some(map) = changes.as_object() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP WorkspaceEdit changes: expected object map".to_string(),
            ));
        };
        let documents = parse_workspace_edit_map(map, project_dir, &mut cache)?;
        return Ok(LspWorkspaceEdit {
            documents,
            from_document_changes: false,
        });
    }
    Ok(LspWorkspaceEdit::default())
}

pub(super) fn parse_formatting_edits(
    result: &Value,
    source: &str,
    path: &str,
) -> Result<Vec<LspTextEdit>, AstError> {
    if result.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = result.as_array() else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP formatting response for '{path}': expected array or null"
        )));
    };
    let mut edits = Vec::with_capacity(arr.len());
    for edit_val in arr {
        edits.push(parse_text_edit(edit_val, Some(source), path)?);
    }
    Ok(edits)
}

/// Apply LSP `TextEdit` replacements to `source` in a single linear pass.
///
/// Preserves the original order of zero-length insertions at the same offset and fails closed
/// on invalid span ordering, out-of-bounds/non-UTF-8 offsets, or overlapping edit ranges.
pub fn apply_text_edits(source: &str, edits: &[LspTextEdit]) -> Result<String, AstError> {
    if edits.is_empty() {
        return Ok(source.to_string());
    }
    let mut resolved: Vec<(usize, usize, usize, &str)> = Vec::with_capacity(edits.len());
    for (idx, edit) in edits.iter().enumerate() {
        if !is_valid_span_order(edit.span) {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP TextEdit range: end precedes start".to_string(),
            ));
        }
        let (start_byte, end_byte) = match edit.span.byte_range {
            Some((s, e)) => (s, e),
            None => {
                let s =
                    line_col_to_byte_offset(source, edit.span.start.row, edit.span.start.column);
                let e =
                    line_col_to_byte_offset(source, edit.span.end.row, edit.span.end.column).max(s);
                (s, e)
            }
        };
        if start_byte > end_byte
            || end_byte > source.len()
            || !source.is_char_boundary(start_byte)
            || !source.is_char_boundary(end_byte)
        {
            return Err(AstError::ExternalUnavailable(format!(
                "invalid LSP TextEdit byte range [{start_byte}..{end_byte}] for source length {}",
                source.len()
            )));
        }
        resolved.push((start_byte, end_byte, idx, edit.new_text.as_str()));
    }
    resolved.sort_by_key(|&(start, end, idx, _)| (start, end, idx));

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for (start, end, _, new_text) in resolved {
        if start < cursor {
            return Err(AstError::ExternalUnavailable(format!(
                "overlapping LSP TextEdit ranges at byte offset {start} (previous end {cursor})"
            )));
        }
        out.push_str(&source[cursor..start]);
        out.push_str(new_text);
        cursor = end;
    }
    out.push_str(&source[cursor..]);
    Ok(out)
}

pub(super) fn parse_hover_response(result: &Value, source: &str) -> Option<LspHoverInfo> {
    let obj = result.as_object()?;
    let contents_val = obj.get("contents")?;
    let (contents, is_markdown) = match contents_val {
        Value::Object(c_obj) if c_obj.get("kind").is_some() => {
            let is_md = c_obj.get("kind").and_then(|v| v.as_str()) == Some("markdown");
            let text = c_obj.get("value").and_then(|v| v.as_str())?.trim();
            (text.to_string(), is_md)
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().filter_map(format_marked_string).collect();
            (parts.join("\n\n"), true)
        }
        other => (format_marked_string(other)?, true),
    };
    if contents.is_empty() {
        return None;
    }
    let range = obj.get("range").and_then(|r| parse_lsp_range(r, source));
    Some(LspHoverInfo {
        contents,
        is_markdown,
        range,
    })
}

pub(super) fn parse_diagnostic_report(result: &Value) -> Option<Vec<LspDiagnostic>> {
    match result.get("kind").and_then(|v| v.as_str()) {
        Some("unchanged") => None,
        Some("full") | None => result
            .get("items")
            .and_then(|v| v.as_array())
            .map(|arr| parse_diagnostic_items(arr)),
        _ => None,
    }
}

pub(super) fn parse_published_diagnostics(params: &Value) -> Vec<LspDiagnostic> {
    let Some(arr) = params.get("diagnostics").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    parse_diagnostic_items(arr)
}

fn parse_diagnostic_items(arr: &[Value]) -> Vec<LspDiagnostic> {
    let mut out = Vec::new();
    for d in arr {
        let severity = match d.get("severity").and_then(|v| v.as_u64()).unwrap_or(1) {
            1 => "error",
            2 => "warning",
            3 => "info",
            _ => "hint",
        };
        let code = d.get("code").and_then(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        });
        let message = d
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let start = d
            .get("range")
            .and_then(|r| r.get("start"))
            .cloned()
            .unwrap_or(Value::Null);
        let line = start.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize + 1;
        let column = start.get("character").and_then(|v| v.as_u64()).unwrap_or(0) as usize + 1;
        out.push(LspDiagnostic {
            severity,
            code,
            message,
            line,
            column,
        });
    }
    out
}
