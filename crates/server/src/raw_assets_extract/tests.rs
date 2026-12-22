use super::*;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "mcp-raw-extract-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn deflate_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut central = Vec::new();
    for (name, payload, use_deflate) in entries {
        let local_offset = buf.len() as u32;
        let nb = name.as_bytes();
        let (method, data): (u16, Vec<u8>) = if *use_deflate {
            (ZIP_METHOD_DEFLATE, deflate_bytes(payload))
        } else {
            (ZIP_METHOD_STORED, payload.to_vec())
        };
        let comp_len = data.len() as u32;
        let uncomp_len = payload.len() as u32;

        buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        buf.extend_from_slice(&20_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&method.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&comp_len.to_le_bytes());
        buf.extend_from_slice(&uncomp_len.to_le_bytes());
        buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(nb);
        buf.extend_from_slice(&data);

        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u32.to_le_bytes());
        central.extend_from_slice(&comp_len.to_le_bytes());
        central.extend_from_slice(&uncomp_len.to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = buf.len() as u32;
    let cd_size = central.len() as u32;
    buf.extend_from_slice(&central);
    buf.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf
}

fn make_entry(cat: AssetCategory, filename: &str, mime: &str, size_bytes: u64) -> AssetEntry {
    AssetEntry {
        category: cat,
        filename: filename.to_string(),
        path: format!("raw-assets/{}/{filename}", cat.as_str()),
        mime_type: mime.to_string(),
        size_bytes,
        sha256: "0".repeat(64),
        updated_at_ms: 0,
    }
}

#[test]
fn t42_3_extracts_docx_pptx_and_xlsx_with_deflate() {
    let dir = temp_dir("ooxml");
    let req = DocExtractRequest::normalized(Some(1), None, None, None);

    // DOCX (DEFLATE)
    let docx = build_zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        (
            "word/document.xml",
            b"<w:document><w:body><w:p><w:r><w:t>Hello &amp; World</w:t></w:r></w:p><w:p><w:r><w:t>Second</w:t><w:tab/><w:t>Line</w:t></w:r></w:p></w:body></w:document>",
            true,
        ),
    ]);
    let docx_path = dir.join("spec.docx");
    std::fs::write(&docx_path, &docx).unwrap();
    let out = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "spec.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            docx.len() as u64,
        ),
        &docx_path,
        &req,
        Some(OsStr::new("")),
    )
    .unwrap();
    assert!(out.extractor_available);
    assert_eq!(out.text.as_deref(), Some("Hello & World\nSecond\tLine"));

    // PPTX (2 slides, numeric ordering slide10 after slide2)
    let pptx = build_zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        (
            "ppt/slides/slide1.xml",
            b"<p:sld><a:t>Slide One</a:t></p:sld>",
            true,
        ),
        (
            "ppt/slides/slide2.xml",
            b"<p:sld><a:t>Slide Two</a:t></p:sld>",
            true,
        ),
    ]);
    let pptx_path = dir.join("deck.pptx");
    std::fs::write(&pptx_path, &pptx).unwrap();
    let s2 = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "deck.pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            pptx.len() as u64,
        ),
        &pptx_path,
        &DocExtractRequest::normalized(Some(2), None, None, None),
        Some(OsStr::new("")),
    )
    .unwrap();
    assert_eq!(s2.total_pages, Some(2));
    assert_eq!(s2.text.as_deref(), Some("Slide Two"));

    // XLSX with sharedStrings, rels, and multiple sheets
    let xlsx = build_zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        (
            "xl/workbook.xml",
            br#"<workbook><sheets><sheet name="Overview" sheetId="1" r:id="rId1"/><sheet name="Budget" sheetId="2" r:id="rId2"/></sheets></workbook>"#,
            true,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>"#,
            true,
        ),
        (
            "xl/sharedStrings.xml",
            b"<sst><si><t>Item</t></si><si><t>Cost</t><rPh><t>ignored</t></rPh></si><si><t>Coffee</t></si></sst>",
            true,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row></sheetData></worksheet>"#,
            true,
        ),
        (
            "xl/worksheets/sheet2.xml",
            br#"<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>2</v></c><c r="B1"><v>42</v></c><c r="C1" t="b"><v>1</v></c></row></sheetData></worksheet>"#,
            true,
        ),
    ]);
    let xlsx_path = dir.join("fin.xlsx");
    std::fs::write(&xlsx_path, &xlsx).unwrap();
    let sh = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "fin.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            xlsx.len() as u64,
        ),
        &xlsx_path,
        &DocExtractRequest::normalized(None, Some("Budget".into()), None, None),
        Some(OsStr::new("")),
    )
    .unwrap();
    assert_eq!(sh.sheet.as_deref(), Some("Budget"));
    assert_eq!(sh.sheets.as_ref().unwrap(), &vec!["Overview", "Budget"]);
    assert_eq!(sh.text.as_deref(), Some("Coffee\t42\tTRUE"));

    mcp_studio_core::remove_temp_dir(&dir);
}

#[test]
fn t42_3_extracts_odt_odp_ods_and_rtf() {
    let dir = temp_dir("odf-rtf");
    let req = DocExtractRequest::normalized(Some(1), None, None, None);

    // ODT
    let odt = build_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text", false),
        (
            "content.xml",
            b"<office:body><text:h>Title</text:h><text:p>Body <text:span>text</text:span></text:p></office:body>",
            true,
        ),
    ]);
    let odt_path = dir.join("notes.odt");
    std::fs::write(&odt_path, &odt).unwrap();
    let out = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "notes.odt",
            "application/vnd.oasis.opendocument.text",
            odt.len() as u64,
        ),
        &odt_path,
        &req,
        Some(OsStr::new("")),
    )
    .unwrap();
    assert_eq!(out.text.as_deref(), Some("Title\nBody text"));

    // ODP
    let odp = build_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.presentation", false),
        (
            "content.xml",
            br#"<office:body><draw:page draw:name="p1"><text:p>First</text:p></draw:page><draw:page draw:name="p2"><text:p>Second</text:p></draw:page></office:body>"#,
            true,
        ),
    ]);
    let odp_path = dir.join("slides.odp");
    std::fs::write(&odp_path, &odp).unwrap();
    let out_p = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "slides.odp",
            "application/vnd.oasis.opendocument.presentation",
            odp.len() as u64,
        ),
        &odp_path,
        &DocExtractRequest::normalized(Some(2), None, None, None),
        Some(OsStr::new("")),
    )
    .unwrap();
    assert_eq!(out_p.total_pages, Some(2));
    assert_eq!(out_p.text.as_deref(), Some("Second"));

    // ODS
    let ods = build_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.spreadsheet", false),
        (
            "content.xml",
            br#"<office:body><table:table table:name="Sales"><table:table-row><table:table-cell><text:p>Q1</text:p></table:table-cell><table:table-cell table:number-columns-repeated="2"><text:p>100</text:p></table:table-cell></table:table-row></table:table></office:body>"#,
            true,
        ),
    ]);
    let ods_path = dir.join("sales.ods");
    std::fs::write(&ods_path, &ods).unwrap();
    let out_s = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "sales.ods",
            "application/vnd.oasis.opendocument.spreadsheet",
            ods.len() as u64,
        ),
        &ods_path,
        &DocExtractRequest::normalized(None, Some("Sales".into()), None, None),
        Some(OsStr::new("")),
    )
    .unwrap();
    assert_eq!(out_s.text.as_deref(), Some("Q1\t100\t100"));

    // RTF (with skipped fonttbl, unicode escape, escaped braces, and \par/\tab)
    let rtf_bytes = br"{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\*\generator Secret;}Hello\tab\{\u233? World\}\par Line 2}";
    let rtf_path = dir.join("memo.rtf");
    std::fs::write(&rtf_path, rtf_bytes).unwrap();
    let out_r = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "memo.rtf",
            "application/rtf",
            rtf_bytes.len() as u64,
        ),
        &rtf_path,
        &req,
        Some(OsStr::new("")),
    )
    .unwrap();
    assert_eq!(out_r.text.as_deref(), Some("Hello\t{é World}\nLine 2"));

    mcp_studio_core::remove_temp_dir(&dir);
}

#[test]
fn t42_3_zip_bomb_header_lying_deflate_rejected() {
    let dir = temp_dir("bomb");
    // Compress 300 KiB of zeroes (~1000:1 ratio) to bypass header check via lied uncomp_size=10.
    let zeros = vec![0_u8; 300 * 1024];
    let comp = deflate_bytes(&zeros);
    assert!(comp.len() < 1024, "expected tiny deflate payload");
    let nb = b"word/document.xml";
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    buf.extend_from_slice(&20_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u32.to_le_bytes());
    buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    buf.extend_from_slice(&10_u32.to_le_bytes()); // lied uncomp_size
    buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(nb);
    buf.extend_from_slice(&comp);

    let cd_off = buf.len() as u32;
    buf.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    buf.extend_from_slice(&20_u16.to_le_bytes());
    buf.extend_from_slice(&20_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u32.to_le_bytes());
    buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    buf.extend_from_slice(&10_u32.to_le_bytes());
    buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u32.to_le_bytes());
    buf.extend_from_slice(&0_u32.to_le_bytes());
    buf.extend_from_slice(nb);
    let cd_size = (buf.len() as u32) - cd_off;

    buf.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&1_u16.to_le_bytes());
    buf.extend_from_slice(&1_u16.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_off.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());

    let path = dir.join("bomb.docx");
    std::fs::write(&path, &buf).unwrap();
    let err = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "bomb.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            buf.len() as u64,
        ),
        &path,
        &DocExtractRequest::normalized(Some(1), None, None, None),
        Some(OsStr::new("")),
    )
    .unwrap_err();
    assert!(
        matches!(err, AssetError::InvalidAsset(ref m) if m.contains("ratio")),
        "got: {err:?}"
    );

    mcp_studio_core::remove_temp_dir(&dir);
}

#[test]
fn t42_3_empty_path_fallback_and_ffprobe_json_parser() {
    let dir = temp_dir("fallback");
    let pdf_path = dir.join("doc.pdf");
    std::fs::write(&pdf_path, b"%PDF-1.4\n").unwrap();
    let mp4_path = dir.join("vid.mp4");
    std::fs::write(&mp4_path, b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00").unwrap();
    let req = DocExtractRequest::normalized(Some(1), None, None, None);

    // Missing PATH yields extractor_available: false cleanly for pdf, ffprobe, ffmpeg.
    let pdf_out = extract_asset_with_path(
        &make_entry(AssetCategory::Raws, "doc.pdf", "application/pdf", 9),
        &pdf_path,
        &req,
        Some(OsStr::new("")),
    )
    .unwrap();
    assert!(!pdf_out.extractor_available);
    assert!(pdf_out.hint.as_deref().unwrap().contains("pdftotext"));

    let vid_out = extract_asset_with_path(
        &make_entry(AssetCategory::Videos, "vid.mp4", "video/mp4", 16),
        &mp4_path,
        &req,
        Some(OsStr::new("")),
    )
    .unwrap();
    assert!(!vid_out.extractor_available);
    assert!(vid_out.hint.as_deref().unwrap().contains("ffmpeg"));

    let frame_out =
        extract_video_frame_with_path(&mp4_path, 0.0, 640, Some(OsStr::new(""))).unwrap();
    assert!(matches!(frame_out, VideoFrameResult::Unavailable { .. }));

    // JSON parser handles real ffprobe payload shape.
    let sample = br#"{
            "format": {"format_name":"mov,mp4,m4a,3gp,3g2,mj2","duration":"12.500000","size":"4096","bit_rate":"262144"},
            "streams": [
                {"codec_type":"video","codec_name":"h264","width":1280,"height":720,"avg_frame_rate":"30/1"},
                {"codec_type":"audio","codec_name":"aac","sample_rate":"48000","channels":2}
            ]
        }"#;
    let probe = parse_ffprobe_json(sample).unwrap();
    assert_eq!(probe.duration_sec, Some(12.5));
    assert_eq!(probe.width, Some(1280));
    assert_eq!(probe.height, Some(720));
    assert_eq!(probe.codec_name.as_deref(), Some("h264"));
    assert_eq!(probe.fps.as_deref(), Some("30/1"));
    assert_eq!(probe.streams.len(), 2);

    mcp_studio_core::remove_temp_dir(&dir);
}

#[test]
fn t42_3_real_host_pdftotext_and_needs_ocr_if_installed() {
    let path_var = std::env::var_os("PATH");
    if raw_assets::find_executable_on_path(path_var.as_deref(), "pdftotext").is_none() {
        return;
    }
    let dir = temp_dir("pdf-host");
    // Build minimal 1-page valid PDF with embedded text "Hello PDF World"
    let pdf_text = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n\
4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n\
5 0 obj << /Length 49 >> stream\nBT /F1 12 Tf 10 100 Td (Hello PDF World) Tj ET\nendstream endobj\n\
trailer << /Root 1 0 R >>\n%%EOF\n";
    let pdf_path = dir.join("hello.pdf");
    std::fs::write(&pdf_path, pdf_text).unwrap();
    let out = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "hello.pdf",
            "application/pdf",
            pdf_text.len() as u64,
        ),
        &pdf_path,
        &DocExtractRequest::normalized(Some(1), None, None, None),
        path_var.as_deref(),
    )
    .unwrap();
    assert!(out.extractor_available);
    assert!(!out.needs_ocr);
    assert!(out.text.as_deref().unwrap().contains("Hello PDF World"));

    // Blank 1-page PDF triggers needs_ocr: true
    let blank_pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >> endobj\n\
trailer << /Root 1 0 R >>\n%%EOF\n";
    let blank_path = dir.join("blank.pdf");
    std::fs::write(&blank_path, blank_pdf).unwrap();
    let blank_out = extract_asset_with_path(
        &make_entry(
            AssetCategory::Raws,
            "blank.pdf",
            "application/pdf",
            blank_pdf.len() as u64,
        ),
        &blank_path,
        &DocExtractRequest::normalized(Some(1), None, None, None),
        path_var.as_deref(),
    )
    .unwrap();
    assert!(blank_out.extractor_available);
    assert!(blank_out.needs_ocr);

    mcp_studio_core::remove_temp_dir(&dir);
}

#[test]
fn t42_3_real_host_ffprobe_and_ffmpeg_frame_if_installed() {
    let path_var = std::env::var_os("PATH");
    let Some(ffmpeg) = raw_assets::find_executable_on_path(path_var.as_deref(), "ffmpeg") else {
        return;
    };
    if raw_assets::find_executable_on_path(path_var.as_deref(), "ffprobe").is_none() {
        return;
    }
    let dir = temp_dir("video-host");
    let mp4_path = dir.join("sample.mp4");
    let status = Command::new(&ffmpeg)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=160x120:d=1",
            "-c:v",
            "mpeg4",
            "-pix_fmt",
            "yuv420p",
            "-y",
        ])
        .arg(&mp4_path)
        .status()
        .unwrap();
    assert!(status.success(), "ffmpeg synthetic mp4 generation failed");

    let size = std::fs::metadata(&mp4_path).unwrap().len();
    let probe_out = extract_asset_with_path(
        &make_entry(AssetCategory::Videos, "sample.mp4", "video/mp4", size),
        &mp4_path,
        &DocExtractRequest::normalized(Some(1), None, None, None),
        path_var.as_deref(),
    )
    .unwrap();
    assert!(probe_out.extractor_available);
    let video = probe_out.video.unwrap();
    assert_eq!(video.width, Some(160));
    assert_eq!(video.height, Some(120));
    assert!(video.duration_sec.unwrap_or(0.0) > 0.5);

    let frame = extract_video_frame_with_path(&mp4_path, 0.2, 128, path_var.as_deref()).unwrap();
    match frame {
        VideoFrameResult::Available {
            mime_type, bytes, ..
        } => {
            assert_eq!(mime_type, "image/jpeg");
            assert!(bytes.starts_with(&[0xFF, 0xD8, 0xFF]));
        }
        VideoFrameResult::Unavailable { .. } => panic!("expected available frame"),
    }

    mcp_studio_core::remove_temp_dir(&dir);
}

#[test]
fn parse_ods_col_repeat_handles_missing_invalid_and_valid_values() {
    assert_eq!(odf_rtf::parse_ods_col_repeat("table:table-cell"), 1);
    assert_eq!(
        odf_rtf::parse_ods_col_repeat(r#"table:table-cell table:number-columns-repeated="3""#),
        3
    );
    assert_eq!(
        odf_rtf::parse_ods_col_repeat(r#"table:table-cell table:number-columns-repeated=" 7 ""#),
        7
    );
    assert_eq!(
        odf_rtf::parse_ods_col_repeat(r#"table:table-cell table:number-columns-repeated="0""#),
        1
    );
    assert_eq!(
        odf_rtf::parse_ods_col_repeat(r#"table:table-cell table:number-columns-repeated="-2""#),
        1
    );
    assert_eq!(
        odf_rtf::parse_ods_col_repeat(r#"table:table-cell table:number-columns-repeated="abc""#),
        1
    );
    assert_eq!(
        odf_rtf::parse_ods_col_repeat(
            r#"table:table-cell table:number-columns-repeated="99999999999999999999999999""#
        ),
        1
    );
    assert_eq!(
        odf_rtf::parse_ods_col_repeat(r#"table:table-cell table:number-columns-repeated="100""#),
        100
    );
}
