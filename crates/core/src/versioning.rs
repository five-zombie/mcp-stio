//! Pure SemVer parsing, 3-tier breaking-change classification, release-note
//! section extraction, multi-hop range analysis, checksum verification parsing,
//! and platform asset mapping for `mcp-studio update` and the Update Center.
//!
//! Zero I/O and zero `unwrap()`/`expect()` in production code.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Default public GitHub repository (`owner/repo`) hosting releases.
pub const DEFAULT_RELEASE_REPO: &str = "five-zombie/mcp-stio";

/// Default page size for `--list` and the Dashboard releases table.
pub const DEFAULT_LIST_LIMIT: u8 = 10;

/// Maximum page size allowed by the GitHub Releases API (`per_page`).
pub const MAX_LIST_LIMIT: u8 = 100;

/// Standard CLI exit code when a breaking-change gate halts an update.
pub const BREAKING_GATE_EXIT_CODE: i32 = 10;

/// Filename of the release checksum manifest uploaded by CD workflows.
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS.txt";

/// Unix binary filename inside `.tar.gz` release archives.
pub const UNIX_BINARY_NAME: &str = "mcp-studio";

/// Windows standalone binary filename.
pub const WINDOWS_BINARY_NAME: &str = "mcp-studio.exe";

const MARKER_OPEN: &str = "<!--";
const MARKER_CLOSE: &str = "-->";
const MARKER_KEY: &str = "mcp-studio-update:";

/// Typed errors returned by pure versioning and release metadata helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionError {
    InvalidSemVer(String),
    InvalidPagination(String),
    UnsupportedPlatform { os: String, arch: String },
    InvalidAssetName(String),
    InvalidChecksumFile(String),
    ChecksumMissing(String),
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VersionError::InvalidSemVer(raw) => write!(f, "invalid SemVer version: {raw:?}"),
            VersionError::InvalidPagination(msg) => write!(f, "invalid pagination: {msg}"),
            VersionError::UnsupportedPlatform { os, arch } => {
                write!(f, "unsupported platform target: {os}/{arch}")
            }
            VersionError::InvalidAssetName(name) => write!(f, "invalid asset name: {name:?}"),
            VersionError::InvalidChecksumFile(msg) => write!(f, "invalid SHA256SUMS.txt: {msg}"),
            VersionError::ChecksumMissing(asset) => {
                write!(f, "checksum entry missing for asset {asset:?}")
            }
        }
    }
}

impl std::error::Error for VersionError {}

/// Single dot-separated identifier inside a SemVer prerelease suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrereleaseIdent {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PrereleaseIdent::Numeric(a), PrereleaseIdent::Numeric(b)) => a.cmp(b),
            // Per SemVer 2.0.0 section 11.4.3, numeric identifiers always have lower precedence.
            (PrereleaseIdent::Numeric(_), PrereleaseIdent::AlphaNum(_)) => Ordering::Less,
            (PrereleaseIdent::AlphaNum(_), PrereleaseIdent::Numeric(_)) => Ordering::Greater,
            (PrereleaseIdent::AlphaNum(a), PrereleaseIdent::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PrereleaseIdent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrereleaseIdent::Numeric(n) => write!(f, "{n}"),
            PrereleaseIdent::AlphaNum(s) => f.write_str(s),
        }
    }
}

/// Parsed SemVer 2.0.0 version (accepting an optional single leading `v`/`V`).
///
/// Equality and ordering ignore `build_metadata` per SemVer 2.0.0 sections 10-11.
#[derive(Debug, Clone)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseIdent>,
    pub build_metadata: Option<String>,
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.major == other.major
            && self.minor == other.minor
            && self.patch == other.patch
            && self.prerelease == other.prerelease
    }
}

impl Eq for SemVer {}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    // Stable versions always sort above prereleases of the same core triple.
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            f.write_str("-")?;
            for (idx, ident) in self.prerelease.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                write!(f, "{ident}")?;
            }
        }
        if let Some(meta) = &self.build_metadata {
            write!(f, "+{meta}")?;
        }
        Ok(())
    }
}

impl SemVer {
    /// Parse a SemVer string with an optional single leading `v` or `V`.
    pub fn parse(raw: &str) -> Result<Self, VersionError> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        if without_v.is_empty() {
            return Err(VersionError::InvalidSemVer(raw.to_string()));
        }

        let (before_build, build_metadata) = match without_v.split_once('+') {
            Some((head, meta)) => {
                validate_metadata_idents(meta, raw)?;
                (head, Some(meta.to_string()))
            }
            None => (without_v, None),
        };

        let (core, prerelease) = match before_build.split_once('-') {
            Some((head, pre)) => (head, parse_prerelease_idents(pre, raw)?),
            None => (before_build, Vec::new()),
        };

        let mut parts = core.split('.');
        let major_str = parts
            .next()
            .ok_or_else(|| VersionError::InvalidSemVer(raw.to_string()))?;
        let minor_str = parts
            .next()
            .ok_or_else(|| VersionError::InvalidSemVer(raw.to_string()))?;
        let patch_str = parts
            .next()
            .ok_or_else(|| VersionError::InvalidSemVer(raw.to_string()))?;
        if parts.next().is_some() {
            return Err(VersionError::InvalidSemVer(raw.to_string()));
        }

        let major = parse_numeric_no_leading_zero(major_str, raw)?;
        let minor = parse_numeric_no_leading_zero(minor_str, raw)?;
        let patch = parse_numeric_no_leading_zero(patch_str, raw)?;

        Ok(SemVer {
            major,
            minor,
            patch,
            prerelease,
            build_metadata,
        })
    }

    /// Returns `true` when the version carries a prerelease suffix.
    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    /// Format this version as a canonical Git release tag (`vMAJOR.MINOR.PATCH[-pre]`).
    pub fn to_tag(&self) -> String {
        let mut out = format!("v{}.{}.{}", self.major, self.minor, self.patch);
        if !self.prerelease.is_empty() {
            out.push('-');
            for (idx, ident) in self.prerelease.iter().enumerate() {
                if idx > 0 {
                    out.push('.');
                }
                out.push_str(&ident.to_string());
            }
        }
        out
    }
}

fn parse_numeric_no_leading_zero(part: &str, raw: &str) -> Result<u64, VersionError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VersionError::InvalidSemVer(raw.to_string()));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(VersionError::InvalidSemVer(raw.to_string()));
    }
    part.parse::<u64>()
        .map_err(|_| VersionError::InvalidSemVer(raw.to_string()))
}

fn is_valid_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn validate_metadata_idents(meta: &str, raw: &str) -> Result<(), VersionError> {
    if meta.is_empty() {
        return Err(VersionError::InvalidSemVer(raw.to_string()));
    }
    for ident in meta.split('.') {
        if ident.is_empty() || !ident.bytes().all(is_valid_ident_byte) {
            return Err(VersionError::InvalidSemVer(raw.to_string()));
        }
    }
    Ok(())
}

fn parse_prerelease_idents(pre: &str, raw: &str) -> Result<Vec<PrereleaseIdent>, VersionError> {
    if pre.is_empty() {
        return Err(VersionError::InvalidSemVer(raw.to_string()));
    }
    let mut out = Vec::new();
    for ident in pre.split('.') {
        if ident.is_empty() || !ident.bytes().all(is_valid_ident_byte) {
            return Err(VersionError::InvalidSemVer(raw.to_string()));
        }
        if ident.bytes().all(|b| b.is_ascii_digit()) {
            let num = parse_numeric_no_leading_zero(ident, raw)?;
            out.push(PrereleaseIdent::Numeric(num));
        } else {
            out.push(PrereleaseIdent::AlphaNum(ident.to_string()));
        }
    }
    Ok(out)
}

/// Normalize a user-provided version string into a canonical `vMAJOR.MINOR.PATCH[-pre]` tag.
pub fn normalize_tag(raw: &str) -> Result<String, VersionError> {
    Ok(SemVer::parse(raw)?.to_tag())
}

/// 3-tier update impact classification ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateTier {
    Safe,
    MinorBreaking,
    MajorBreaking,
}

impl UpdateTier {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateTier::Safe => "safe",
            UpdateTier::MinorBreaking => "minor-breaking",
            UpdateTier::MajorBreaking => "major-breaking",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "safe" => Some(UpdateTier::Safe),
            "minor-breaking" => Some(UpdateTier::MinorBreaking),
            "major-breaking" => Some(UpdateTier::MajorBreaking),
            _ => None,
        }
    }

    /// Return the stricter of two tiers (`safe < minor-breaking < major-breaking`).
    pub fn strictest(self, other: Self) -> Self {
        self.max(other)
    }

    /// CLI flag required to bypass the breaking-change gate for this tier, if any.
    pub fn required_override_flag(self) -> Option<&'static str> {
        match self {
            UpdateTier::Safe => None,
            UpdateTier::MinorBreaking => Some("--allow-minor-breaking"),
            UpdateTier::MajorBreaking => Some("--allow-major-breaking"),
        }
    }
}

impl fmt::Display for UpdateTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Indicates how the effective [`UpdateTier`] was derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierSource {
    Marker,
    Semver,
    ConflictStrictest,
}

impl TierSource {
    pub fn as_str(self) -> &'static str {
        match self {
            TierSource::Marker => "marker",
            TierSource::Semver => "semver",
            TierSource::ConflictStrictest => "conflict_strictest",
        }
    }
}

/// Effective tier along with provenance describing how it was selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTier {
    pub tier: UpdateTier,
    pub source: TierSource,
}

/// Result of scanning a release body for `<!-- mcp-studio-update: ... -->` markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkerScan {
    pub tier: Option<UpdateTier>,
    pub marker_count: usize,
    pub has_conflict: bool,
}

/// Infer the default breaking-change tier strictly from SemVer delta rules.
pub fn infer_tier_from_semver(from: &SemVer, to: &SemVer) -> UpdateTier {
    if to <= from {
        return UpdateTier::Safe;
    }
    if to.major > from.major {
        return UpdateTier::MajorBreaking;
    }
    if from.major == 0 && to.major == 0 && to.minor > from.minor {
        return UpdateTier::MinorBreaking;
    }
    UpdateTier::Safe
}

/// Scan all `<!-- mcp-studio-update: <tier> -->` HTML comment markers in `body`.
///
/// When multiple markers appear, the strictest tier wins and `has_conflict` is set
/// if they disagree.
pub fn scan_tier_markers(body: &str) -> MarkerScan {
    let mut strictest: Option<UpdateTier> = None;
    let mut count = 0usize;
    let mut conflict = false;
    let mut rest = body;

    while let Some(open_idx) = rest.find(MARKER_OPEN) {
        let after_open = &rest[open_idx + MARKER_OPEN.len()..];
        let Some(close_idx) = after_open.find(MARKER_CLOSE) else {
            break;
        };
        let inner = after_open[..close_idx].trim();
        if inner.len() >= MARKER_KEY.len()
            && inner[..MARKER_KEY.len()].eq_ignore_ascii_case(MARKER_KEY)
        {
            let value = inner[MARKER_KEY.len()..].trim();
            if let Some(parsed) = UpdateTier::parse(value) {
                count += 1;
                strictest = match strictest {
                    None => Some(parsed),
                    Some(prev) => {
                        if prev != parsed {
                            conflict = true;
                        }
                        Some(prev.strictest(parsed))
                    }
                };
            }
        }
        rest = &after_open[close_idx + MARKER_CLOSE.len()..];
    }

    MarkerScan {
        tier: strictest,
        marker_count: count,
        has_conflict: conflict,
    }
}

/// Parse the strictest `<!-- mcp-studio-update: <tier> -->` marker from `body`.
pub fn parse_tier_marker(body: &str) -> Option<UpdateTier> {
    scan_tier_markers(body).tier
}

/// Resolve the effective tier by combining SemVer rules with release-body markers.
///
/// Fail-closed: if the marker and SemVer disagree, the stricter tier wins.
pub fn resolve_release_tier(from: &SemVer, to: &SemVer, body: &str) -> ResolvedTier {
    let semver_tier = infer_tier_from_semver(from, to);
    match parse_tier_marker(body) {
        None => ResolvedTier {
            tier: semver_tier,
            source: TierSource::Semver,
        },
        Some(marker_tier) if marker_tier == semver_tier => ResolvedTier {
            tier: marker_tier,
            source: TierSource::Marker,
        },
        Some(marker_tier) => ResolvedTier {
            tier: marker_tier.strictest(semver_tier),
            source: TierSource::ConflictStrictest,
        },
    }
}

/// Structured sections extracted from a GitHub Release Markdown body.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReleaseNotesSections {
    pub tier_marker: Option<UpdateTier>,
    pub marker_conflict: bool,
    pub summary: Option<String>,
    pub migration_notes: Option<String>,
    pub schema_impact: Option<String>,
}

/// Extract marker metadata plus `## Summary`, `## Migration Notes`, and `## Schema Impact`.
pub fn parse_release_notes(body: &str) -> ReleaseNotesSections {
    let scan = scan_tier_markers(body);
    let mut summary: Option<Vec<&str>> = None;
    let mut migration_notes: Option<Vec<&str>> = None;
    let mut schema_impact: Option<Vec<&str>> = None;

    enum ActiveSection {
        None,
        Summary,
        MigrationNotes,
        SchemaImpact,
    }

    let mut active = ActiveSection::None;
    let mut in_fence: Option<char> = None;

    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(fence_ch) = in_fence {
            if is_fence_toggle(trimmed, fence_ch) {
                in_fence = None;
            }
        } else if trimmed.starts_with("```") {
            in_fence = Some('`');
        } else if trimmed.starts_with("~~~") {
            in_fence = Some('~');
        } else if let Some(heading) = parse_h2_heading(trimmed) {
            let norm = heading.to_ascii_lowercase();
            active = match norm.as_str() {
                "summary" => {
                    summary.get_or_insert_with(Vec::new);
                    ActiveSection::Summary
                }
                "migration notes" => {
                    migration_notes.get_or_insert_with(Vec::new);
                    ActiveSection::MigrationNotes
                }
                "schema impact" => {
                    schema_impact.get_or_insert_with(Vec::new);
                    ActiveSection::SchemaImpact
                }
                _ => ActiveSection::None,
            };
            continue;
        }

        let target = match active {
            ActiveSection::None => None,
            ActiveSection::Summary => summary.as_mut(),
            ActiveSection::MigrationNotes => migration_notes.as_mut(),
            ActiveSection::SchemaImpact => schema_impact.as_mut(),
        };
        if let Some(buf) = target {
            buf.push(line);
        }
    }

    ReleaseNotesSections {
        tier_marker: scan.tier,
        marker_conflict: scan.has_conflict,
        summary: finalize_section(summary),
        migration_notes: finalize_section(migration_notes),
        schema_impact: finalize_section(schema_impact),
    }
}

fn is_fence_toggle(trimmed: &str, ch: char) -> bool {
    let mut count = 0usize;
    for c in trimmed.chars() {
        if c == ch {
            count += 1;
        } else {
            break;
        }
    }
    count >= 3
}

fn parse_h2_heading(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("##")?;
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    Some(rest.trim())
}

fn finalize_section(lines: Option<Vec<&str>>) -> Option<String> {
    let raw_lines = lines?;
    let mut joined = raw_lines.join("\n");
    joined = strip_marker_comments(&joined);
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn strip_marker_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open_idx) = rest.find(MARKER_OPEN) {
        out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + MARKER_OPEN.len()..];
        let Some(close_idx) = after_open.find(MARKER_CLOSE) else {
            out.push_str(&rest[open_idx..]);
            return out;
        };
        let inner = after_open[..close_idx].trim();
        let is_update_marker = inner.len() >= MARKER_KEY.len()
            && inner[..MARKER_KEY.len()].eq_ignore_ascii_case(MARKER_KEY);
        if !is_update_marker {
            out.push_str(
                &rest[open_idx..open_idx + MARKER_OPEN.len() + close_idx + MARKER_CLOSE.len()],
            );
        }
        rest = &after_open[close_idx + MARKER_CLOSE.len()..];
    }
    out.push_str(rest);
    out
}

/// Minimal release metadata needed for multi-hop range analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseMetadata {
    pub tag_name: String,
    pub body: String,
    pub prerelease: bool,
    pub draft: bool,
    pub published_at: String,
}

/// Comparison direction between installed and target versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffDirection {
    Upgrade,
    Downgrade,
    Same,
}

/// Enriched metadata for a single release crossed during a multi-hop update or diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRangeEntry {
    pub tag_name: String,
    pub version: String,
    pub prerelease: bool,
    pub published_at: String,
    pub tier: UpdateTier,
    pub tier_source: TierSource,
    pub summary: Option<String>,
    pub migration_notes: Option<String>,
    pub schema_impact: Option<String>,
}

/// Aggregated multi-hop breaking-change and migration analysis between `from` and `to`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeAnalysis {
    pub direction: DiffDirection,
    pub from: String,
    pub to: String,
    pub effective_tier: UpdateTier,
    pub tier_source: TierSource,
    pub releases_in_range: Vec<ReleaseRangeEntry>,
    pub merged_migration_notes: Option<String>,
    pub schema_impacts: Vec<(String, String)>,
    pub schema_downgrade_risk: bool,
}

/// Analyze all non-draft releases crossed between `from` and `to`, accumulating the
/// strictest tier and merging `## Migration Notes` chronologically.
pub fn analyze_release_range(
    from: &SemVer,
    to: &SemVer,
    releases: &[ReleaseMetadata],
    include_prerelease: bool,
) -> RangeAnalysis {
    let direction = match to.cmp(from) {
        Ordering::Greater => DiffDirection::Upgrade,
        Ordering::Less => DiffDirection::Downgrade,
        Ordering::Equal => DiffDirection::Same,
    };

    if direction == DiffDirection::Same {
        return RangeAnalysis {
            direction,
            from: from.to_tag(),
            to: to.to_tag(),
            effective_tier: UpdateTier::Safe,
            tier_source: TierSource::Semver,
            releases_in_range: Vec::new(),
            merged_migration_notes: None,
            schema_impacts: Vec::new(),
            schema_downgrade_risk: false,
        };
    }

    let (low, high) = if direction == DiffDirection::Upgrade {
        (from, to)
    } else {
        (to, from)
    };

    let mut matched: Vec<(SemVer, &ReleaseMetadata)> = releases
        .iter()
        .filter(|r| !r.draft)
        .filter_map(|r| {
            let ver = match SemVer::parse(&r.tag_name) {
                Ok(v) => v,
                Err(_) => return None,
            };
            if r.prerelease && !include_prerelease && ver != *to {
                return None;
            }
            if ver > *low && ver <= *high {
                Some((ver, r))
            } else {
                None
            }
        })
        .collect();
    matched.sort_by(|a, b| a.0.cmp(&b.0));

    let overall_semver = infer_tier_from_semver(low, high);
    let mut effective_tier = overall_semver;
    let mut tier_source = TierSource::Semver;
    let mut saw_marker_match = false;
    let mut step_prev = low.clone();

    let mut entries = Vec::with_capacity(matched.len());
    let mut merged_notes_parts = Vec::new();
    let mut schema_impacts = Vec::new();

    for (ver, rel) in matched {
        let resolved = resolve_release_tier(&step_prev, &ver, &rel.body);
        let sections = parse_release_notes(&rel.body);

        if resolved.tier > effective_tier {
            effective_tier = resolved.tier;
            tier_source = resolved.source;
        } else if resolved.tier == effective_tier
            && matches!(
                resolved.source,
                TierSource::Marker | TierSource::ConflictStrictest
            )
            && !saw_marker_match
        {
            if resolved.source == TierSource::ConflictStrictest {
                tier_source = TierSource::ConflictStrictest;
            } else if tier_source == TierSource::Semver {
                tier_source = TierSource::Marker;
            }
            saw_marker_match = true;
        }

        if let Some(notes) = &sections.migration_notes {
            merged_notes_parts.push(format!("### {}\n{}", rel.tag_name, notes));
        }
        if let Some(impact) = &sections.schema_impact {
            schema_impacts.push((rel.tag_name.clone(), impact.clone()));
        }

        entries.push(ReleaseRangeEntry {
            tag_name: rel.tag_name.clone(),
            version: ver.to_tag(),
            prerelease: rel.prerelease,
            published_at: rel.published_at.clone(),
            tier: resolved.tier,
            tier_source: resolved.source,
            summary: sections.summary,
            migration_notes: sections.migration_notes,
            schema_impact: sections.schema_impact,
        });
        step_prev = ver;
    }

    let merged_migration_notes = if merged_notes_parts.is_empty() {
        None
    } else {
        Some(merged_notes_parts.join("\n\n"))
    };

    RangeAnalysis {
        direction,
        from: from.to_tag(),
        to: to.to_tag(),
        effective_tier,
        tier_source,
        releases_in_range: entries,
        merged_migration_notes,
        schema_impacts,
        schema_downgrade_risk: direction == DiffDirection::Downgrade,
    }
}

/// Parse a `SHA256SUMS.txt` file and return the lowercase SHA-256 hex digest for `asset_name`.
///
/// Fails closed when `asset_name` is missing, malformed, or appears with conflicting hashes.
pub fn parse_sha256sums_for_asset(
    contents: &str,
    asset_name: &str,
) -> Result<String, VersionError> {
    if asset_name.is_empty()
        || asset_name.contains('/')
        || asset_name.contains('\\')
        || asset_name.contains("..")
    {
        return Err(VersionError::InvalidAssetName(asset_name.to_string()));
    }

    let mut found: Option<String> = None;
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_hash, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let rest_trimmed = rest.trim_start();
        let raw_file = rest_trimmed.strip_prefix('*').unwrap_or(rest_trimmed);
        let candidate = raw_file.strip_prefix("./").unwrap_or(raw_file);
        if candidate != asset_name {
            continue;
        }

        if raw_hash.len() != 64 || !raw_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VersionError::InvalidChecksumFile(format!(
                "invalid SHA-256 digest on line {} for {asset_name}",
                idx + 1
            )));
        }
        let normalized = raw_hash.to_ascii_lowercase();
        match &found {
            Some(existing) if existing != &normalized => {
                return Err(VersionError::InvalidChecksumFile(format!(
                    "conflicting checksum entries for {asset_name}"
                )));
            }
            Some(_) => {}
            None => found = Some(normalized),
        }
    }

    found.ok_or_else(|| VersionError::ChecksumMissing(asset_name.to_string()))
}

/// Packaging format used for a platform's CLI release artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKind {
    TarGz,
    RawExe,
}

/// Release asset descriptor for a supported OS/architecture target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAsset {
    pub asset_name: &'static str,
    pub binary_name: &'static str,
    pub archive_kind: ArchiveKind,
}

/// Map `(std::env::consts::OS, std::env::consts::ARCH)` to its CD release asset.
pub fn platform_asset_for(os: &str, arch: &str) -> Result<PlatformAsset, VersionError> {
    match (os, arch) {
        ("linux", "x86_64") => Ok(PlatformAsset {
            asset_name: "mcp-studio-linux-amd64.tar.gz",
            binary_name: UNIX_BINARY_NAME,
            archive_kind: ArchiveKind::TarGz,
        }),
        ("linux", "aarch64") => Ok(PlatformAsset {
            asset_name: "mcp-studio-linux-arm64.tar.gz",
            binary_name: UNIX_BINARY_NAME,
            archive_kind: ArchiveKind::TarGz,
        }),
        ("macos", "aarch64") => Ok(PlatformAsset {
            asset_name: "mcp-studio-macos-arm64.tar.gz",
            binary_name: UNIX_BINARY_NAME,
            archive_kind: ArchiveKind::TarGz,
        }),
        ("macos", "x86_64") => Ok(PlatformAsset {
            asset_name: "mcp-studio-macos-amd64.tar.gz",
            binary_name: UNIX_BINARY_NAME,
            archive_kind: ArchiveKind::TarGz,
        }),
        ("windows", "x86_64") => Ok(PlatformAsset {
            asset_name: "mcp-studio-windows-amd64.exe",
            binary_name: WINDOWS_BINARY_NAME,
            archive_kind: ArchiveKind::RawExe,
        }),
        _ => Err(VersionError::UnsupportedPlatform {
            os: os.to_string(),
            arch: arch.to_string(),
        }),
    }
}

/// Resolve the CD release asset matching the current compiled target platform.
pub fn current_platform_asset() -> Result<PlatformAsset, VersionError> {
    platform_asset_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// Validate `--limit` (`1..=100`) and `--page` (`>= 1`) before calling the GitHub API.
pub fn validate_list_pagination(limit: u32, page: u32) -> Result<(u8, u32), VersionError> {
    if limit == 0 || limit > u32::from(MAX_LIST_LIMIT) {
        return Err(VersionError::InvalidPagination(format!(
            "limit must be between 1 and {MAX_LIST_LIMIT}, got {limit}"
        )));
    }
    if page == 0 {
        return Err(VersionError::InvalidPagination(
            "page must be >= 1".to_string(),
        ));
    }
    Ok((limit as u8, page))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(tag: &str, body: &str, prerelease: bool, draft: bool) -> ReleaseMetadata {
        ReleaseMetadata {
            tag_name: tag.to_string(),
            body: body.to_string(),
            prerelease,
            draft,
            published_at: "2026-12-20T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn semver_parse_and_ordering_cover_prerelease_and_build_meta() {
        let v_pre = SemVer::parse("v0.3.1-pre").unwrap();
        let v_pre_1 = SemVer::parse("0.3.1-pre.1").unwrap();
        let v_alpha = SemVer::parse("v0.3.1-alpha.10").unwrap();
        let v_alpha_2 = SemVer::parse("v0.3.1-alpha.2").unwrap();
        let v_stable = SemVer::parse("v0.3.1").unwrap();
        let v_stable_meta = SemVer::parse("0.3.1+build.42").unwrap();

        assert!(v_alpha_2 < v_alpha);
        assert!(v_alpha < v_pre);
        assert!(v_pre < v_pre_1);
        assert!(v_pre_1 < v_stable);
        assert_eq!(v_stable, v_stable_meta);
        assert_eq!(v_stable.to_tag(), "v0.3.1");
        assert_eq!(normalize_tag("0.3.1-pre").unwrap(), "v0.3.1-pre");

        for bad in [
            "", "v", "vv1.0.0", "1.2", "1.2.3.4", "01.2.3", "1.2.3-", "1.2.3+",
        ] {
            assert!(SemVer::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn semver_and_marker_tier_resolution_is_fail_closed() {
        let v025 = SemVer::parse("v0.2.5").unwrap();
        let v026 = SemVer::parse("v0.2.6").unwrap();
        let v030 = SemVer::parse("v0.3.0").unwrap();
        let v100 = SemVer::parse("v1.0.0").unwrap();
        let v120 = SemVer::parse("v1.2.0").unwrap();
        let v200 = SemVer::parse("v2.0.0").unwrap();

        // Pure SemVer defaults.
        assert_eq!(infer_tier_from_semver(&v025, &v026), UpdateTier::Safe);
        assert_eq!(
            infer_tier_from_semver(&v025, &v030),
            UpdateTier::MinorBreaking
        );
        assert_eq!(
            infer_tier_from_semver(&v030, &v100),
            UpdateTier::MajorBreaking
        );
        assert_eq!(infer_tier_from_semver(&v100, &v120), UpdateTier::Safe);
        assert_eq!(
            infer_tier_from_semver(&v120, &v200),
            UpdateTier::MajorBreaking
        );

        // Matching marker preserves Marker source.
        assert_eq!(
            resolve_release_tier(&v025, &v026, "<!-- mcp-studio-update: safe -->"),
            ResolvedTier {
                tier: UpdateTier::Safe,
                source: TierSource::Marker,
            }
        );
        // Marker escalates a patch bump.
        assert_eq!(
            resolve_release_tier(&v025, &v026, "<!-- mcp-studio-update: major-breaking -->"),
            ResolvedTier {
                tier: UpdateTier::MajorBreaking,
                source: TierSource::ConflictStrictest,
            }
        );
        // Careless `safe` marker cannot downgrade a 0.x minor bump.
        assert_eq!(
            resolve_release_tier(&v025, &v030, "<!-- mcp-studio-update: safe -->"),
            ResolvedTier {
                tier: UpdateTier::MinorBreaking,
                source: TierSource::ConflictStrictest,
            }
        );

        // Conflicting duplicate markers pick strictest.
        let scan = scan_tier_markers(
            "<!-- mcp-studio-update: safe -->\n<!-- mcp-studio-update: minor-breaking -->",
        );
        assert_eq!(scan.tier, Some(UpdateTier::MinorBreaking));
        assert_eq!(scan.marker_count, 2);
        assert!(scan.has_conflict);
    }

    #[test]
    fn release_notes_parser_ignores_fenced_headings_and_strips_markers() {
        let body = r#"<!-- mcp-studio-update: minor-breaking -->
## Summary
- Split session roles table.

```markdown
## Migration Notes
- Fake heading inside code block.
```

## Migration Notes
- Backup SQLite before upgrading.
- Run with `--allow-minor-breaking`.

## Schema Impact
- `v1-clean-8` -> `v1-clean-9`
"#;
        let parsed = parse_release_notes(body);
        assert_eq!(parsed.tier_marker, Some(UpdateTier::MinorBreaking));
        assert!(!parsed.marker_conflict);
        assert_eq!(
            parsed.summary.as_deref(),
            Some(
                "- Split session roles table.\n\n```markdown\n## Migration Notes\n- Fake heading inside code block.\n```"
            )
        );
        assert_eq!(
            parsed.migration_notes.as_deref(),
            Some("- Backup SQLite before upgrading.\n- Run with `--allow-minor-breaking`.")
        );
        assert_eq!(
            parsed.schema_impact.as_deref(),
            Some("- `v1-clean-8` -> `v1-clean-9`")
        );
    }

    #[test]
    fn multi_hop_range_analysis_accumulates_strictest_tier_and_notes() {
        let from = SemVer::parse("v0.2.5").unwrap();
        let to = SemVer::parse("v0.2.9").unwrap();
        let releases = vec![
            rel(
                "v0.2.4",
                "<!-- mcp-studio-update: major-breaking -->",
                false,
                false,
            ),
            rel(
                "v0.2.6",
                "<!-- mcp-studio-update: safe -->\n## Summary\n- Patch 6.",
                false,
                false,
            ),
            rel(
                "v0.2.7-pre",
                "<!-- mcp-studio-update: major-breaking -->",
                true,
                false,
            ),
            rel(
                "v0.2.8",
                "<!-- mcp-studio-update: minor-breaking -->\n## Migration Notes\n- Migrate sessions.\n## Schema Impact\n- `v1-clean-8` -> `v1-clean-9`",
                false,
                false,
            ),
            rel(
                "v0.2.9",
                "<!-- mcp-studio-update: safe -->\n## Summary\n- Final patch.",
                false,
                false,
            ),
            rel(
                "v0.2.9-draft",
                "<!-- mcp-studio-update: major-breaking -->",
                false,
                true,
            ),
        ];

        // Stable-only path ignores prerelease and draft releases.
        let stable = analyze_release_range(&from, &to, &releases, false);
        assert_eq!(stable.direction, DiffDirection::Upgrade);
        assert_eq!(stable.effective_tier, UpdateTier::MinorBreaking);
        assert_eq!(stable.tier_source, TierSource::ConflictStrictest);
        assert_eq!(stable.releases_in_range.len(), 3);
        assert!(!stable.schema_downgrade_risk);
        assert!(
            stable
                .merged_migration_notes
                .as_deref()
                .unwrap()
                .contains("### v0.2.8\n- Migrate sessions.")
        );
        assert_eq!(
            stable.schema_impacts,
            vec![(
                "v0.2.8".to_string(),
                "- `v1-clean-8` -> `v1-clean-9`".to_string()
            )]
        );

        // Including prerelease picks up v0.2.7-pre major-breaking marker.
        let with_pre = analyze_release_range(&from, &to, &releases, true);
        assert_eq!(with_pre.effective_tier, UpdateTier::MajorBreaking);

        // Downgrade sets schema_downgrade_risk.
        let down = analyze_release_range(&to, &from, &releases, false);
        assert_eq!(down.direction, DiffDirection::Downgrade);
        assert!(down.schema_downgrade_risk);
        assert_eq!(down.effective_tier, UpdateTier::MinorBreaking);
    }

    #[test]
    fn sha256sums_parser_validates_format_missing_and_conflicts() {
        let h1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let h2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let sums = format!(
            "# release checksums\n{h1}  mcp-studio-linux-amd64.tar.gz\n{} *./mcp-studio-windows-amd64.exe\n",
            h1.to_ascii_uppercase()
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "mcp-studio-linux-amd64.tar.gz").unwrap(),
            h1
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "mcp-studio-windows-amd64.exe").unwrap(),
            h1
        );
        assert!(matches!(
            parse_sha256sums_for_asset(&sums, "mcp-studio-macos-arm64.tar.gz"),
            Err(VersionError::ChecksumMissing(_))
        ));
        assert!(matches!(
            parse_sha256sums_for_asset(&sums, "../mcp-studio-linux-amd64.tar.gz"),
            Err(VersionError::InvalidAssetName(_))
        ));

        let conflict =
            format!("{h1}  mcp-studio-linux-amd64.tar.gz\n{h2}  mcp-studio-linux-amd64.tar.gz\n");
        assert!(matches!(
            parse_sha256sums_for_asset(&conflict, "mcp-studio-linux-amd64.tar.gz"),
            Err(VersionError::InvalidChecksumFile(_))
        ));

        let bad_hex = "not-a-hash  mcp-studio-linux-amd64.tar.gz\n";
        assert!(matches!(
            parse_sha256sums_for_asset(bad_hex, "mcp-studio-linux-amd64.tar.gz"),
            Err(VersionError::InvalidChecksumFile(_))
        ));
    }

    #[test]
    fn platform_asset_mapper_and_pagination_validator() {
        assert_eq!(
            platform_asset_for("linux", "x86_64").unwrap().asset_name,
            "mcp-studio-linux-amd64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("linux", "aarch64").unwrap().asset_name,
            "mcp-studio-linux-arm64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("macos", "aarch64").unwrap().asset_name,
            "mcp-studio-macos-arm64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("macos", "x86_64").unwrap().asset_name,
            "mcp-studio-macos-amd64.tar.gz"
        );
        let win = platform_asset_for("windows", "x86_64").unwrap();
        assert_eq!(win.asset_name, "mcp-studio-windows-amd64.exe");
        assert_eq!(win.archive_kind, ArchiveKind::RawExe);
        assert!(platform_asset_for("freebsd", "x86_64").is_err());

        assert_eq!(validate_list_pagination(10, 1).unwrap(), (10, 1));
        assert_eq!(validate_list_pagination(100, 3).unwrap(), (100, 3));
        assert!(validate_list_pagination(0, 1).is_err());
        assert!(validate_list_pagination(101, 1).is_err());
        assert!(validate_list_pagination(10, 0).is_err());
    }
}
