//! CLI orchestrator for `mcp-studio update` (`F45` / `T-45.5`).
//!
//! Runs before the Tokio runtime and SQLite database open so binary inspection,
//! diffing, backups, smoke testing, atomic replacement, and rollback never
//! contend with an active server instance.

use std::fs::OpenOptions;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mcp_studio_core::remove_temp_file;
use mcp_studio_core::versioning::{
    BREAKING_GATE_EXIT_CODE, DEFAULT_LIST_LIMIT, DiffDirection, PlatformAsset, RangeAnalysis,
    ReleaseMetadata, ResolvedTier, SemVer, TierSource, UpdateTier, analyze_release_range,
    current_platform_asset, normalize_tag, parse_release_notes, parse_sha256sums_for_asset,
    parse_tier_marker, resolve_release_tier, validate_list_pagination,
};

use super::client::UpdaterClient;
use super::install::{
    InstallRequest, check_target_dir_writable, detect_install_mode, install_verified_archive,
    is_container_environment, resolve_canonical_exe, rollback_binary,
};
use super::{GitHubCompareResponse, GitHubRelease, RateLimitInfo, UpdaterError};
use crate::VERSION;
use crate::config::EnvLookup;

const MAX_DISPLAY_COMMITS: usize = 30;
const MAX_DISPLAY_FILES: usize = 100;
const DEFAULT_RELEASE_SCAN_LIMIT: u8 = 100;

static DOWNLOAD_SEQ: AtomicU64 = AtomicU64::new(0);

/// Help text printed for `mcp-studio update --help`.
pub const UPDATE_USAGE: &str = "\
mcp-studio update — inspect releases, diff changes, self-update, or roll back

Usage: mcp-studio update [options]

Options:
  --check                  check for a newer release without downloading
  --list                   list available non-draft releases from GitHub
  --limit <n>              releases per page for --list/--select (1..=100, default 10)
  --page <n>               page number for --list/--select (>= 1, default 1)
  --pre                    include prerelease (-pre) tags
  --select                 interactively choose a release from a TTY list
  --diff                   show commit/tier diff from installed version to latest
  --diff-to <tag>          show commit/tier diff from installed version to <tag>
  --files                  include changed files list in --diff / --diff-to output
  --version <tag>          update or downgrade to an explicit release tag
  --allow-minor-breaking   confirm minor-breaking tier (pre-update SQLite snapshot)
  --allow-major-breaking   override hard block for major-breaking tier (archives data_dir)
  --force                  allow downgrading or reinstalling the same version
  -y, --yes                skip interactive confirmation for safe updates
  --no-backup              skip writing mcp-studio.prev before replacing binary
  --rollback               restore mcp-studio.prev after a --help smoke test
  --repo <owner/repo>      override GitHub release repository
  --base-url <url>         override release API/download base URL (mirror/offline)
  --data-dir <path>        override data directory for pre-update DB backups
  -h, --help               show this help
";

/// Parsed CLI flags for `mcp-studio update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCliOptions {
    pub check_only: bool,
    pub list: bool,
    pub limit: u32,
    pub page: u32,
    pub include_prerelease: bool,
    pub select: bool,
    pub diff: bool,
    pub diff_to: Option<String>,
    pub include_files: bool,
    pub target_version: Option<String>,
    pub allow_minor_breaking: bool,
    pub allow_major_breaking: bool,
    pub force: bool,
    pub yes: bool,
    pub no_backup: bool,
    pub rollback: bool,
    pub repo: Option<String>,
    pub base_url: Option<String>,
    pub data_dir_override: Option<PathBuf>,
}

impl Default for UpdateCliOptions {
    fn default() -> Self {
        Self {
            check_only: false,
            list: false,
            limit: u32::from(DEFAULT_LIST_LIMIT),
            page: 1,
            include_prerelease: false,
            select: false,
            diff: false,
            diff_to: None,
            include_files: false,
            target_version: None,
            allow_minor_breaking: false,
            allow_major_breaking: false,
            force: false,
            yes: false,
            no_backup: false,
            rollback: false,
            repo: None,
            base_url: None,
            data_dir_override: None,
        }
    }
}

/// Runtime I/O streams passed to the updater command for deterministic unit testing.
pub struct CliIo<'a> {
    pub stdin: &'a mut dyn BufRead,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
    pub is_tty: bool,
}

/// Execution context injected into `execute_update`.
pub struct CliEnv<'a> {
    pub current_version: &'a str,
    pub exe_path: &'a Path,
    pub data_dir: Option<&'a Path>,
    pub asset: Option<PlatformAsset>,
    pub client: &'a UpdaterClient,
    pub temp_dir: &'a Path,
}

struct TempDownloadGuard(Option<PathBuf>);

impl Drop for TempDownloadGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            remove_temp_file(&path);
        }
    }
}

/// Parse arguments appearing after the `update` subcommand keyword.
pub fn parse_update_args(args: &[String]) -> Result<UpdateCliOptions, String> {
    let mut opts = UpdateCliOptions::default();
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        let take_value = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            let raw = args
                .get(*idx)
                .ok_or_else(|| format!("CLI update {flag}: value required"))?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("CLI update {flag}: value must not be empty"));
            }
            Ok(trimmed.to_string())
        };

        match arg {
            "--check" => opts.check_only = true,
            "--list" => opts.list = true,
            "--limit" => {
                let raw = take_value(&mut i, "--limit")?;
                opts.limit = raw
                    .parse::<u32>()
                    .map_err(|_| format!("CLI update --limit: not a positive integer '{raw}'"))?;
            }
            "--page" => {
                let raw = take_value(&mut i, "--page")?;
                opts.page = raw
                    .parse::<u32>()
                    .map_err(|_| format!("CLI update --page: not a positive integer '{raw}'"))?;
            }
            "--pre" => opts.include_prerelease = true,
            "--select" => opts.select = true,
            "--diff" => opts.diff = true,
            "--diff-to" => opts.diff_to = Some(take_value(&mut i, "--diff-to")?),
            "--files" => opts.include_files = true,
            "--version" => opts.target_version = Some(take_value(&mut i, "--version")?),
            "--allow-minor-breaking" => opts.allow_minor_breaking = true,
            "--allow-major-breaking" => opts.allow_major_breaking = true,
            "--force" => opts.force = true,
            "--yes" | "-y" => opts.yes = true,
            "--no-backup" => opts.no_backup = true,
            "--rollback" => opts.rollback = true,
            "--repo" => opts.repo = Some(take_value(&mut i, "--repo")?),
            "--base-url" => opts.base_url = Some(take_value(&mut i, "--base-url")?),
            "--data-dir" => {
                opts.data_dir_override = Some(PathBuf::from(take_value(&mut i, "--data-dir")?));
            }
            other => {
                return Err(format!("CLI update: unknown option '{other}'"));
            }
        }
        i += 1;
    }

    validate_update_options(&opts)?;
    Ok(opts)
}

/// Enforce fail-closed flag combinations and pagination ranges before any network call.
pub fn validate_update_options(opts: &UpdateCliOptions) -> Result<(), String> {
    validate_list_pagination(opts.limit, opts.page).map_err(|e| format!("CLI update: {e}"))?;

    let has_diff = opts.diff || opts.diff_to.is_some();
    if opts.diff && opts.diff_to.is_some() {
        return Err("CLI update: --diff and --diff-to cannot be used together".to_string());
    }

    let mode_count = usize::from(opts.rollback)
        + usize::from(opts.list)
        + usize::from(opts.select)
        + usize::from(has_diff)
        + usize::from(opts.check_only);
    if mode_count > 1 {
        return Err(
            "CLI update: --rollback, --list, --select, --diff/--diff-to, and --check are mutually exclusive"
                .to_string(),
        );
    }
    if opts.target_version.is_some() && (opts.rollback || opts.list || opts.select || has_diff) {
        return Err(
            "CLI update: --version cannot be combined with --rollback, --list, --select, or --diff/--diff-to"
                .to_string(),
        );
    }
    Ok(())
}

/// Production entrypoint invoked from `main.rs` before Tokio/SQLite initialization.
pub fn run_update_cli(
    opts: &UpdateCliOptions,
    configured_data_dir: Option<&Path>,
    env: &EnvLookup,
) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let is_tty = stdin.is_terminal() && stdout.is_terminal();

    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    let mut stderr_lock = stderr.lock();
    let mut cli_io = CliIo {
        stdin: &mut stdin_lock,
        stdout: &mut stdout_lock,
        stderr: &mut stderr_lock,
        is_tty,
    };

    if let Err(msg) = validate_update_options(opts) {
        write_line(cli_io.stderr, &format!("mcp-studio update: {msg}"));
        return 2;
    }

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            write_line(
                cli_io.stderr,
                &format!("mcp-studio update: failed to determine current executable path: {e}"),
            );
            return 1;
        }
    };

    let client = match UpdaterClient::from_defaults(opts.repo.as_deref(), opts.base_url.as_deref())
    {
        Ok(c) => c,
        Err(e) => {
            write_line(cli_io.stderr, &format!("mcp-studio update: {e}"));
            return 1;
        }
    };

    let resolved_data_dir = resolve_data_dir(opts, configured_data_dir, env);
    let asset = match current_platform_asset() {
        Ok(a) => Some(a),
        Err(e) => {
            if !opts.list && !opts.diff && opts.diff_to.is_none() && !opts.rollback {
                write_line(cli_io.stderr, &format!("mcp-studio update: {e}"));
                return 1;
            }
            None
        }
    };
    let temp_dir = std::env::temp_dir();

    let cli_env = CliEnv {
        current_version: VERSION,
        exe_path: &exe_path,
        data_dir: resolved_data_dir.as_deref(),
        asset,
        client: &client,
        temp_dir: &temp_dir,
    };

    execute_update(opts, &cli_env, &mut cli_io)
}

fn resolve_data_dir(
    opts: &UpdateCliOptions,
    configured: Option<&Path>,
    env: &EnvLookup,
) -> Option<PathBuf> {
    if let Some(p) = &opts.data_dir_override {
        return Some(p.clone());
    }
    if let Some(p) = configured {
        return Some(p.to_path_buf());
    }
    if let Some(raw) = env.get("MCP_STUDIO_DATA_DIR")
        && !raw.trim().is_empty()
    {
        return Some(PathBuf::from(raw.trim()));
    }
    let home = env.get("HOME").or_else(|| env.get("USERPROFILE"))?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(trimmed)
            .join(".local")
            .join("share")
            .join("mcp-studio"),
    )
}

/// Core command dispatcher returning standardized exit codes (`0`, `10`, or error).
pub fn execute_update(opts: &UpdateCliOptions, env: &CliEnv<'_>, io: &mut CliIo<'_>) -> i32 {
    if let Err(msg) = validate_update_options(opts) {
        write_line(io.stderr, &format!("mcp-studio update: {msg}"));
        return 2;
    }

    if opts.rollback {
        return run_rollback(env, io);
    }
    if opts.list || opts.select {
        return run_list_or_select(opts, env, io);
    }
    if opts.diff || opts.diff_to.is_some() {
        return run_diff(opts, env, io);
    }
    run_install_or_check(opts, env, io, opts.target_version.as_deref())
}

fn run_rollback(env: &CliEnv<'_>, io: &mut CliIo<'_>) -> i32 {
    match rollback_binary(env.exe_path) {
        Ok(outcome) => {
            write_line(
                io.stdout,
                &format!(
                    "Rolled back {} from {}.",
                    outcome.restored_path.display(),
                    outcome.from_backup_path.display()
                ),
            );
            write_line(
                io.stdout,
                "Note: If the database schema was migrated by a newer release, the older binary will refuse startup; restore data_dir/backups/pre-update-*.db if needed.",
            );
            write_line(
                io.stdout,
                "If running as a service, restart it now (e.g. `systemctl --user restart mcp-studio`).",
            );
            0
        }
        Err(e) => {
            write_line(io.stderr, &format!("Rollback failed: {e}"));
            1
        }
    }
}

fn run_list_or_select(opts: &UpdateCliOptions, env: &CliEnv<'_>, io: &mut CliIo<'_>) -> i32 {
    if opts.select && !io.is_tty {
        write_line(
            io.stderr,
            "mcp-studio update: --select requires an interactive TTY; use --version <tag> instead.",
        );
        return 1;
    }

    let (per_page, page) = match validate_list_pagination(opts.limit, opts.page) {
        Ok(pair) => pair,
        Err(e) => {
            write_line(io.stderr, &format!("mcp-studio update: {e}"));
            return 2;
        }
    };

    let raw_releases = match env.client.fetch_releases(per_page, page) {
        Ok(list) => list,
        Err(err) => {
            print_fetch_error(io.stderr, env.client, &err, None);
            return 1;
        }
    };

    let filtered: Vec<GitHubRelease> = raw_releases
        .into_iter()
        .filter(|r| !r.draft && (opts.include_prerelease || !r.prerelease))
        .collect();

    if filtered.is_empty() {
        write_line(io.stdout, "No matching releases found.");
        return 0;
    }

    let current_ver = parse_semver_opt(env.current_version);
    write_line(
        io.stdout,
        &format!(
            "Releases (installed: {}, page: {page}, limit: {per_page}):",
            display_version(env.current_version)
        ),
    );
    write_line(
        io.stdout,
        &format!(
            "  {:<3} {:<16} {:<10} {:<10} {:<14} {}",
            "#", "Tag", "Channel", "Date", "Tier", "Status"
        ),
    );

    for (idx, rel) in filtered.iter().enumerate() {
        let channel = if rel.prerelease {
            "prerelease"
        } else {
            "stable"
        };
        let date = format_short_date(&rel.published_at);
        let rel_ver = parse_semver_opt(&rel.tag_name);
        let (tier_label, status_label) = match (current_ver.as_ref(), rel_ver.as_ref()) {
            (Some(cur), Some(target)) if target > cur => {
                let resolved = resolve_release_tier(cur, target, &rel.body);
                (resolved.tier.as_str(), "available")
            }
            (Some(cur), Some(target)) if target == cur => {
                let tier = parse_tier_marker(&rel.body).unwrap_or(UpdateTier::Safe);
                (tier.as_str(), "installed")
            }
            (Some(cur), Some(target)) if target < cur => {
                let tier = parse_tier_marker(&rel.body).unwrap_or(UpdateTier::Safe);
                (tier.as_str(), "older")
            }
            _ => {
                let tier = parse_tier_marker(&rel.body).unwrap_or(UpdateTier::Safe);
                (tier.as_str(), "available")
            }
        };
        write_line(
            io.stdout,
            &format!(
                "  {:<3} {:<16} {:<10} {:<10} {:<14} {}",
                idx + 1,
                rel.tag_name,
                channel,
                date,
                tier_label,
                status_label
            ),
        );
    }

    if !opts.select {
        return 0;
    }

    write_inline(
        io.stdout,
        &format!("Select release [1..={}, q to cancel]: ", filtered.len()),
    );
    flush_out(io.stdout);

    let mut line = String::new();
    match io.stdin.read_line(&mut line) {
        Ok(0) => {
            write_line(io.stdout, "Cancelled.");
            return 0;
        }
        Ok(_) => {}
        Err(e) => {
            write_line(
                io.stderr,
                &format!("mcp-studio update: failed reading selection: {e}"),
            );
            return 1;
        }
    }

    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("q") {
        write_line(io.stdout, "Cancelled.");
        return 0;
    }
    let choice: usize = match trimmed.parse() {
        Ok(n) if n >= 1 && n <= filtered.len() => n,
        _ => {
            write_line(
                io.stderr,
                &format!(
                    "Invalid selection '{trimmed}': expected 1..={} or 'q'.",
                    filtered.len()
                ),
            );
            return 1;
        }
    };
    let selected_tag = filtered[choice - 1].tag_name.clone();
    run_install_or_check(opts, env, io, Some(&selected_tag))
}

fn run_diff(opts: &UpdateCliOptions, env: &CliEnv<'_>, io: &mut CliIo<'_>) -> i32 {
    let target_tag = match &opts.diff_to {
        Some(raw) => canonical_or_trimmed_tag(raw),
        None => match env.client.fetch_latest_release(opts.include_prerelease) {
            Ok(rel) => rel.tag_name,
            Err(err) => {
                print_fetch_error(io.stderr, env.client, &err, None);
                return 1;
            }
        },
    };

    let from_tag = canonical_or_trimmed_tag(env.current_version);
    let compare_url = env.client.compare_url(&from_tag, &target_tag);

    let current_ver = match SemVer::parse(env.current_version) {
        Ok(v) => v,
        Err(e) => {
            write_line(
                io.stderr,
                &format!("mcp-studio update: invalid installed version: {e}"),
            );
            return 1;
        }
    };
    let target_ver = match SemVer::parse(&target_tag) {
        Ok(v) => v,
        Err(e) => {
            write_line(io.stderr, &format!("mcp-studio update: {e}"));
            return 1;
        }
    };

    let mut releases_meta: Vec<ReleaseMetadata> = Vec::new();
    let mut rate_limited_note: Option<RateLimitInfo> = None;

    match env.client.fetch_releases(DEFAULT_RELEASE_SCAN_LIMIT, 1) {
        Ok(list) => {
            let has_target = list.iter().any(|r| r.tag_name == target_tag);
            releases_meta = list.iter().map(GitHubRelease::to_metadata).collect();
            if !has_target {
                match env.client.fetch_release_by_tag(&target_tag) {
                    Ok(target_rel) => releases_meta.push(target_rel.to_metadata()),
                    Err(UpdaterError::NotFound(_)) => {
                        write_line(
                            io.stderr,
                            &format!(
                                "Release tag '{target_tag}' not found. Run `mcp-studio update --list` to see available tags."
                            ),
                        );
                        return 1;
                    }
                    Err(UpdaterError::RateLimited(info)) => {
                        rate_limited_note = Some(info);
                    }
                    Err(err) => {
                        write_line(
                            io.stderr,
                            &format!("Warning: failed fetching metadata for {target_tag}: {err}"),
                        );
                    }
                }
            }
        }
        Err(UpdaterError::RateLimited(info)) => {
            rate_limited_note = Some(info);
        }
        Err(UpdaterError::NotFound(_)) => {
            write_line(
                io.stderr,
                &format!(
                    "Releases unavailable. Run `mcp-studio update --list` or open {compare_url}."
                ),
            );
            return 1;
        }
        Err(err) => {
            print_fetch_error(io.stderr, env.client, &err, Some(&compare_url));
            return 1;
        }
    }

    let analysis = analyze_release_range(
        &current_ver,
        &target_ver,
        &releases_meta,
        opts.include_prerelease,
    );

    if let Some(info) = &rate_limited_note {
        print_rate_limit_warning(io.stdout, info, Some(&compare_url));
        print_range_summary(io.stdout, &analysis, None, &compare_url, opts.include_files);
        return 0;
    }

    let (cmp_from, cmp_to) = if analysis.direction == DiffDirection::Downgrade {
        (target_tag.as_str(), from_tag.as_str())
    } else {
        (from_tag.as_str(), target_tag.as_str())
    };

    let compare_data = if analysis.direction == DiffDirection::Same {
        None
    } else {
        match env
            .client
            .compare_refs(cmp_from, cmp_to, opts.include_files)
        {
            Ok(data) => Some(data),
            Err(UpdaterError::NotFound(_)) => {
                write_line(
                    io.stdout,
                    &format!(
                        "Note: local tag '{from_tag}' was not found on GitHub (dev build?); skipping Compare API."
                    ),
                );
                None
            }
            Err(UpdaterError::RateLimited(info)) => {
                print_rate_limit_warning(io.stdout, &info, Some(&compare_url));
                None
            }
            Err(err) => {
                write_line(
                    io.stdout,
                    &format!("Warning: Compare API request failed: {err}"),
                );
                None
            }
        }
    };

    print_range_summary(
        io.stdout,
        &analysis,
        compare_data.as_ref(),
        &compare_url,
        opts.include_files,
    );
    0
}

fn run_install_or_check(
    opts: &UpdateCliOptions,
    env: &CliEnv<'_>,
    io: &mut CliIo<'_>,
    explicit_tag: Option<&str>,
) -> i32 {
    let current_ver = match SemVer::parse(env.current_version) {
        Ok(v) => v,
        Err(e) => {
            write_line(
                io.stderr,
                &format!("mcp-studio update: invalid installed version: {e}"),
            );
            return 1;
        }
    };

    let mut metadata_unavailable = false;
    let (target_tag, target_body, release_url) = match explicit_tag {
        Some(raw) => {
            let norm = canonical_or_trimmed_tag(raw);
            match env.client.fetch_release_by_tag(&norm) {
                Ok(rel) => (rel.tag_name, rel.body, rel.html_url),
                Err(UpdaterError::RateLimited(info)) => {
                    metadata_unavailable = true;
                    let url = env.client.release_tag_url(&norm);
                    print_rate_limit_warning(io.stderr, &info, Some(&url));
                    write_line(
                        io.stderr,
                        "Falling back to SemVer-only tier check because release notes could not be read.",
                    );
                    (norm, String::new(), url)
                }
                Err(UpdaterError::NotFound(_)) => {
                    write_line(
                        io.stderr,
                        &format!(
                            "Release tag '{norm}' not found. Run `mcp-studio update --list` to inspect available releases."
                        ),
                    );
                    return 1;
                }
                Err(err) => {
                    print_fetch_error(io.stderr, env.client, &err, None);
                    return 1;
                }
            }
        }
        None => match env.client.fetch_latest_release(opts.include_prerelease) {
            Ok(rel) => (rel.tag_name, rel.body, rel.html_url),
            Err(UpdaterError::RateLimited(info)) => {
                let page = env.client.releases_page_url();
                print_rate_limit_warning(io.stderr, &info, Some(&page));
                write_line(
                    io.stderr,
                    "Tip: direct downloads via `mcp-studio update --version <tag>` bypass the GitHub API quota.",
                );
                return 1;
            }
            Err(err) => {
                print_fetch_error(io.stderr, env.client, &err, None);
                return 1;
            }
        },
    };

    let target_ver = match SemVer::parse(&target_tag) {
        Ok(v) => v,
        Err(e) => {
            write_line(
                io.stderr,
                &format!("mcp-studio update: target tag '{target_tag}' is not valid SemVer: {e}"),
            );
            return 1;
        }
    };

    let direction = if target_ver > current_ver {
        DiffDirection::Upgrade
    } else if target_ver < current_ver {
        DiffDirection::Downgrade
    } else {
        DiffDirection::Same
    };

    if direction == DiffDirection::Same && !opts.force {
        write_line(
            io.stdout,
            &format!(
                "Already up to date ({}).",
                display_version(env.current_version)
            ),
        );
        return 0;
    }

    if direction == DiffDirection::Downgrade {
        write_line(
            io.stdout,
            &format!(
                "Warning: target {target_tag} is older than installed {}. An older binary will refuse startup if mcp-studio.db already has a newer schema_version (restore from data_dir/backups/pre-update-*.db if needed).",
                display_version(env.current_version)
            ),
        );
        if !opts.check_only && !opts.force {
            write_line(
                io.stderr,
                "Refusing downgrade without --force (breaking-change gates still apply).",
            );
            return 1;
        }
    }

    let (resolved_tier, migration_notes, schema_impact) = resolve_effective_update_info(
        env.client,
        &current_ver,
        &target_ver,
        &target_tag,
        &target_body,
        opts.include_prerelease,
        metadata_unavailable,
        io.stderr,
    );

    if opts.check_only {
        write_line(
            io.stdout,
            &format!(
                "Installed: {} | Target: {target_tag} ({}) | Effective tier: {} ({})",
                display_version(env.current_version),
                direction_label(direction),
                resolved_tier.tier.as_str(),
                resolved_tier.source.as_str()
            ),
        );
        if let Some(impact) = &schema_impact {
            write_line(io.stdout, &format!("Schema Impact:\n{impact}"));
        }
        if let Some(notes) = &migration_notes {
            write_line(io.stdout, &format!("Migration Notes:\n{notes}"));
        }
        if !release_url.is_empty() {
            write_line(io.stdout, &format!("Release URL: {release_url}"));
        }
        return 0;
    }

    let gate_code = enforce_tier_gate(
        opts,
        io,
        &current_ver.to_tag(),
        &target_tag,
        resolved_tier,
        migration_notes.as_deref(),
        schema_impact.as_deref(),
        &release_url,
    );
    if gate_code != 0 {
        return gate_code;
    }

    let Some(asset) = env.asset else {
        write_line(
            io.stderr,
            "mcp-studio update: unsupported platform target for binary download.",
        );
        return 1;
    };

    if is_container_environment() {
        write_line(
            io.stdout,
            "Warning: container environment detected. Prefer updating the image tag (e.g. `docker pull ghcr.io/<owner>/<repo>:<tag>`).",
        );
    }

    let (canonical_exe, _) = match resolve_canonical_exe(env.exe_path) {
        Ok(pair) => pair,
        Err(e) => {
            write_line(io.stderr, &format!("mcp-studio update: {e}"));
            return 1;
        }
    };
    let Some(target_dir) = canonical_exe.parent().filter(|p| !p.as_os_str().is_empty()) else {
        write_line(
            io.stderr,
            "mcp-studio update: executable has no parent directory.",
        );
        return 1;
    };
    if let Err(e) = check_target_dir_writable(target_dir) {
        write_line(io.stderr, &format!("mcp-studio update: {e}"));
        return 1;
    }

    write_line(
        io.stdout,
        &format!(
            "Downloading {SHA256} manifest for {target_tag}...",
            SHA256 = "SHA256SUMS.txt"
        ),
    );
    let sums_txt = match env.client.fetch_sha256sums_for_tag(Some(&target_tag)) {
        Ok(txt) => txt,
        Err(e) => {
            write_line(
                io.stderr,
                &format!("Failed to download SHA256SUMS.txt: {e}"),
            );
            return 1;
        }
    };
    let expected_sha256 = match parse_sha256sums_for_asset(&sums_txt, asset.asset_name) {
        Ok(h) => h,
        Err(e) => {
            write_line(io.stderr, &format!("Checksum manifest error: {e}"));
            return 1;
        }
    };

    let seq = DOWNLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let archive_path = env.temp_dir.join(format!(
        "mcp-studio-dl-{}-{seq}-{}",
        std::process::id(),
        asset.asset_name
    ));
    let _dl_guard = TempDownloadGuard(Some(archive_path.clone()));

    write_line(io.stdout, &format!("Downloading {}...", asset.asset_name));
    let mut dl_file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&archive_path)
    {
        Ok(f) => f,
        Err(e) => {
            write_line(
                io.stderr,
                &format!("Failed creating temp download file: {e}"),
            );
            return 1;
        }
    };
    let digest =
        match env
            .client
            .download_asset_to_writer(Some(&target_tag), asset.asset_name, &mut dl_file)
        {
            Ok(d) => d,
            Err(e) => {
                write_line(io.stderr, &format!("Failed downloading release asset: {e}"));
                return 1;
            }
        };
    if let Err(e) = dl_file.flush() {
        write_line(
            io.stderr,
            &format!("Failed flushing downloaded archive: {e}"),
        );
        return 1;
    }
    drop(dl_file);

    if digest.sha256_hex != expected_sha256 {
        write_line(
            io.stderr,
            &format!(
                "SHA-256 mismatch for {} (expected {expected_sha256}, got {}). Aborting.",
                asset.asset_name, digest.sha256_hex
            ),
        );
        return 1;
    }

    let req = InstallRequest {
        exe_path: env.exe_path,
        data_dir: env.data_dir,
        current_version: &current_ver.to_tag(),
        target_version: &target_tag,
        tier: resolved_tier.tier,
        asset,
        archive_path: &archive_path,
        expected_sha256: &expected_sha256,
        create_backup: !opts.no_backup,
    };
    let outcome = match install_verified_archive(&req) {
        Ok(o) => o,
        Err(e) => {
            write_line(io.stderr, &format!("Update failed: {e}"));
            return 1;
        }
    };

    write_line(
        io.stdout,
        &format!(
            "Updated {} -> {target_tag} at {} (SHA-256 verified: {}).",
            display_version(env.current_version),
            outcome.installed_path.display(),
            outcome.verified_sha256
        ),
    );
    if outcome.was_symlink {
        write_line(
            io.stdout,
            "Note: executable path was a symlink; replaced the canonical target binary.",
        );
    }
    if let Some(prev) = &outcome.backup_binary_path {
        write_line(
            io.stdout,
            &format!("Rollback binary saved at: {}", prev.display()),
        );
    }
    if let Some(db_bak) = &outcome.db_backup_path {
        write_line(
            io.stdout,
            &format!("Pre-update SQLite backup saved at: {}", db_bak.display()),
        );
    }
    if let Some(archived) = &outcome.data_dir_archive_path {
        write_line(
            io.stdout,
            &format!(
                "Previous data directory archived to: {}",
                archived.display()
            ),
        );
    }
    let mode = detect_install_mode(&outcome.installed_path);
    write_line(
        io.stdout,
        &format!(
            "Install mode: {mode}. If running as a systemd service, restart it now (e.g. `systemctl --user restart mcp-studio`)."
        ),
    );
    0
}

#[allow(clippy::too_many_arguments)]
fn resolve_effective_update_info(
    client: &UpdaterClient,
    current_ver: &SemVer,
    target_ver: &SemVer,
    target_tag: &str,
    target_body: &str,
    include_prerelease: bool,
    metadata_unavailable: bool,
    stderr: &mut dyn Write,
) -> (ResolvedTier, Option<String>, Option<String>) {
    let sections = parse_release_notes(target_body);
    if target_ver <= current_ver {
        let tier = if metadata_unavailable {
            ResolvedTier {
                tier: UpdateTier::Safe,
                source: TierSource::Semver,
            }
        } else {
            match sections.tier_marker {
                Some(t) => ResolvedTier {
                    tier: t,
                    source: TierSource::Marker,
                },
                None => ResolvedTier {
                    tier: UpdateTier::Safe,
                    source: TierSource::Semver,
                },
            }
        };
        return (tier, sections.migration_notes, sections.schema_impact);
    }

    if metadata_unavailable {
        let single = resolve_release_tier(current_ver, target_ver, "");
        return (single, None, None);
    }

    match client.fetch_releases(DEFAULT_RELEASE_SCAN_LIMIT, 1) {
        Ok(list) => {
            let mut metas: Vec<ReleaseMetadata> =
                list.iter().map(GitHubRelease::to_metadata).collect();
            if !list.iter().any(|r| r.tag_name == target_tag) {
                metas.push(ReleaseMetadata {
                    tag_name: target_tag.to_string(),
                    body: target_body.to_string(),
                    prerelease: target_ver.is_prerelease(),
                    draft: false,
                    published_at: String::new(),
                });
            }
            let analysis =
                analyze_release_range(current_ver, target_ver, &metas, include_prerelease);
            let impact = if analysis.schema_impacts.is_empty() {
                sections.schema_impact
            } else {
                let joined = analysis
                    .schema_impacts
                    .iter()
                    .map(|(tag, txt)| format!("- {tag}: {txt}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                Some(joined)
            };
            (
                ResolvedTier {
                    tier: analysis.effective_tier,
                    source: analysis.tier_source,
                },
                analysis.merged_migration_notes.or(sections.migration_notes),
                impact,
            )
        }
        Err(err) => {
            write_line(
                stderr,
                &format!(
                    "Warning: could not scan intermediate releases ({err}); using target release metadata only."
                ),
            );
            let single = resolve_release_tier(current_ver, target_ver, target_body);
            (single, sections.migration_notes, sections.schema_impact)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn enforce_tier_gate(
    opts: &UpdateCliOptions,
    io: &mut CliIo<'_>,
    from_tag: &str,
    to_tag: &str,
    resolved: ResolvedTier,
    migration_notes: Option<&str>,
    schema_impact: Option<&str>,
    release_url: &str,
) -> i32 {
    match resolved.tier {
        UpdateTier::Safe => {
            if !opts.yes && io.is_tty {
                return match prompt_yes_no(
                    io,
                    &format!("Proceed with update {from_tag} -> {to_tag} (tier: safe)? [y/N]: "),
                ) {
                    Ok(true) => 0,
                    Ok(false) => {
                        write_line(io.stdout, "Cancelled.");
                        0
                    }
                    Err(e) => {
                        write_line(io.stderr, &format!("Prompt failed: {e}"));
                        1
                    }
                };
            }
            0
        }
        UpdateTier::MinorBreaking => {
            write_line(
                io.stdout,
                &format!(
                    "Breaking-change gate: {from_tag} -> {to_tag} requires tier 'minor-breaking' (source: {}).",
                    resolved.source.as_str()
                ),
            );
            write_line(
                io.stdout,
                "A pre-update SQLite snapshot will be saved at data_dir/backups/pre-update-<old>-to-<new>.db.",
            );
            if let Some(impact) = schema_impact {
                write_line(io.stdout, &format!("Schema Impact:\n{impact}"));
            }
            if let Some(notes) = migration_notes {
                write_line(io.stdout, &format!("Migration Notes:\n{notes}"));
            }
            if !release_url.is_empty() {
                write_line(io.stdout, &format!("Release URL: {release_url}"));
            }
            if opts.allow_minor_breaking {
                return 0;
            }
            if io.is_tty && !opts.yes {
                return match prompt_yes_no(
                    io,
                    &format!("Proceed with minor-breaking update {from_tag} -> {to_tag}? [y/N]: "),
                ) {
                    Ok(true) => 0,
                    Ok(false) => {
                        write_line(
                            io.stderr,
                            "Update halted by minor-breaking gate. Re-run with --allow-minor-breaking to proceed.",
                        );
                        BREAKING_GATE_EXIT_CODE
                    }
                    Err(e) => {
                        write_line(io.stderr, &format!("Prompt failed: {e}"));
                        1
                    }
                };
            }
            write_line(
                io.stderr,
                "Update halted by minor-breaking gate (exit 10). Review Migration Notes and pass --allow-minor-breaking.",
            );
            BREAKING_GATE_EXIT_CODE
        }
        UpdateTier::MajorBreaking => {
            write_line(
                io.stdout,
                &format!(
                    "HARD BLOCK: {from_tag} -> {to_tag} is tier 'major-breaking' (source: {}).",
                    resolved.source.as_str()
                ),
            );
            write_line(
                io.stdout,
                "In-place database migration is blocked. Overriding with --allow-major-breaking archives data_dir to data_dir.bak-<old_version>.",
            );
            if let Some(impact) = schema_impact {
                write_line(io.stdout, &format!("Schema Impact:\n{impact}"));
            }
            if let Some(notes) = migration_notes {
                write_line(io.stdout, &format!("Migration Notes:\n{notes}"));
            }
            if !release_url.is_empty() {
                write_line(io.stdout, &format!("Release URL: {release_url}"));
            }
            if opts.allow_major_breaking {
                return 0;
            }
            write_line(
                io.stderr,
                "Update blocked by major-breaking gate (exit 10). `--yes` cannot bypass this gate; explicit --allow-major-breaking is required.",
            );
            BREAKING_GATE_EXIT_CODE
        }
    }
}

fn print_range_summary(
    out: &mut dyn Write,
    analysis: &RangeAnalysis,
    compare: Option<&GitHubCompareResponse>,
    compare_url: &str,
    include_files: bool,
) {
    let commit_note = match compare {
        Some(c) => format!(
            ", {} commits{}",
            c.total_commits,
            if c.truncated { " (truncated)" } else { "" }
        ),
        None => String::new(),
    };
    write_line(
        out,
        &format!(
            "Diff: {} -> {} (direction: {}, {} release(s){commit_note})",
            analysis.from,
            analysis.to,
            direction_label(analysis.direction),
            analysis.releases_in_range.len()
        ),
    );
    write_line(
        out,
        &format!(
            "Effective tier: {} (source: {})",
            analysis.effective_tier.as_str(),
            analysis.tier_source.as_str()
        ),
    );

    if analysis.schema_downgrade_risk {
        write_line(
            out,
            "Warning: downgrading may fail at startup if mcp-studio.db already has a newer schema_version than the target release supports.",
        );
    }

    if !analysis.releases_in_range.is_empty() {
        write_line(out, "\nReleases in range:");
        for rel in &analysis.releases_in_range {
            let summary_snip = rel
                .summary
                .as_deref()
                .and_then(|s| s.lines().next())
                .map(|l| format!(" — {l}"))
                .unwrap_or_default();
            write_line(
                out,
                &format!(
                    "  - {} ({}, source: {}){summary_snip}",
                    rel.tag_name,
                    rel.tier.as_str(),
                    rel.tier_source.as_str()
                ),
            );
        }
    }

    if !analysis.schema_impacts.is_empty() {
        write_line(out, "\nSchema Impact:");
        for (tag, txt) in &analysis.schema_impacts {
            write_line(out, &format!("  [{tag}] {txt}"));
        }
    }

    if let Some(notes) = &analysis.merged_migration_notes {
        write_line(out, &format!("\nMigration Notes:\n{notes}"));
    }

    if let Some(cmp) = compare {
        if !cmp.commits.is_empty() {
            write_line(out, "\nCommits:");
            for commit in cmp.commits.iter().take(MAX_DISPLAY_COMMITS) {
                write_line(out, &format!("  {} {}", commit.short_sha, commit.message));
            }
            if cmp.commits.len() > MAX_DISPLAY_COMMITS {
                write_line(
                    out,
                    &format!(
                        "  ... ({} more commits omitted)",
                        cmp.commits.len() - MAX_DISPLAY_COMMITS
                    ),
                );
            }
        }
        if include_files && !cmp.files.is_empty() {
            write_line(out, "\nChanged files:");
            for file in cmp.files.iter().take(MAX_DISPLAY_FILES) {
                write_line(
                    out,
                    &format!(
                        "  {:<10} {} (+{} -{})",
                        file.status, file.filename, file.additions, file.deletions
                    ),
                );
            }
            if cmp.files.len() > MAX_DISPLAY_FILES {
                write_line(
                    out,
                    &format!(
                        "  ... ({} more files omitted)",
                        cmp.files.len() - MAX_DISPLAY_FILES
                    ),
                );
            }
        }
        if cmp.truncated {
            write_line(
                out,
                "Note: GitHub Compare API truncated commits/files; open the compare URL below for the full diff.",
            );
        }
    }

    write_line(out, &format!("\nCompare URL: {compare_url}"));
}

fn print_fetch_error(
    stderr: &mut dyn Write,
    client: &UpdaterClient,
    err: &UpdaterError,
    fallback_url: Option<&str>,
) {
    match err {
        UpdaterError::RateLimited(info) => {
            let url = fallback_url
                .map(str::to_string)
                .unwrap_or_else(|| client.releases_page_url());
            print_rate_limit_warning(stderr, info, Some(&url));
        }
        _ => write_line(stderr, &format!("mcp-studio update: {err}")),
    }
}

fn print_rate_limit_warning(out: &mut dyn Write, info: &RateLimitInfo, fallback_url: Option<&str>) {
    let retry_hint = info
        .retry_after_secs
        .map(|s| format!(" Retry after ~{s}s."))
        .unwrap_or_default();
    write_line(
        out,
        &format!(
            "Warning: GitHub API rate limit hit (HTTP {}).{retry_hint}",
            info.status
        ),
    );
    if let Some(url) = fallback_url {
        write_line(out, &format!("Browse directly at: {url}"));
    }
}

fn prompt_yes_no(io: &mut CliIo<'_>, prompt: &str) -> io::Result<bool> {
    write_inline(io.stdout, prompt);
    flush_out(io.stdout);
    let mut answer = String::new();
    let n = io.stdin.read_line(&mut answer)?;
    if n == 0 {
        return Ok(false);
    }
    let norm = answer.trim().to_ascii_lowercase();
    Ok(norm == "y" || norm == "yes")
}

fn parse_semver_opt(raw: &str) -> Option<SemVer> {
    SemVer::parse(raw).ok()
}

fn canonical_or_trimmed_tag(raw: &str) -> String {
    match normalize_tag(raw) {
        Ok(tag) => tag,
        Err(_) => raw.trim().to_string(),
    }
}

fn display_version(raw: &str) -> String {
    canonical_or_trimmed_tag(raw)
}

fn format_short_date(published_at: &str) -> &str {
    let trimmed = published_at.trim();
    if trimmed.is_empty() {
        return "-";
    }
    trimmed
        .char_indices()
        .nth(10)
        .and_then(|(end, _)| trimmed.get(..end))
        .unwrap_or(trimmed)
}

fn direction_label(dir: DiffDirection) -> &'static str {
    match dir {
        DiffDirection::Upgrade => "upgrade",
        DiffDirection::Downgrade => "downgrade",
        DiffDirection::Same => "same",
    }
}

fn write_line(w: &mut dyn Write, line: &str) {
    if let Err(e) = writeln!(w, "{line}")
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("mcp-studio update: output write error: {e}");
    }
}

fn write_inline(w: &mut dyn Write, text: &str) {
    if let Err(e) = write!(w, "{text}")
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("mcp-studio update: output write error: {e}");
    }
}

fn flush_out(w: &mut dyn Write) {
    if let Err(e) = w.flush()
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("mcp-studio update: output flush error: {e}");
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Cursor, Read};
    use std::net::{Ipv4Addr, TcpListener};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use mcp_studio_core::proxy::SsrfPolicy;
    use mcp_studio_core::versioning::ArchiveKind;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::updater::client::UpdaterEndpointConfig;

    struct MockResp {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockResp {
        fn json(status: u16, val: Value) -> Self {
            Self {
                status,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: serde_json::to_vec(&val).unwrap(),
            }
        }
    }

    fn spawn_mock<F>(handler: F) -> String
    where
        F: Fn(&str) -> MockResp + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                let first = text.lines().next().unwrap_or_default();
                let path = first.split_whitespace().nth(1).unwrap_or("");
                let resp = handler(path);
                let reason = match resp.status {
                    200 => "OK",
                    403 => "Forbidden",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                let mut head = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.body.len()
                );
                for (k, v) in resp.headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&resp.body);
            }
        });
        format!("http://{addr}")
    }

    fn dev_client(base_url: &str) -> UpdaterClient {
        UpdaterClient::new(UpdaterEndpointConfig {
            api_base: base_url.to_string(),
            web_base: base_url.to_string(),
            raw_base: base_url.to_string(),
            repo: "five-zombie/mcp-stio".to_string(),
            ssrf_policy: SsrfPolicy {
                allow_private_dev: true,
            },
            ..UpdaterEndpointConfig::default()
        })
        .unwrap()
    }

    fn make_tar_gz_bytes(binary_bytes: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        let name = b"./mcp-studio";
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", binary_bytes.len());
        h[124..136].copy_from_slice(size_oct.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        let sum_oct = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(sum_oct.as_bytes());

        let mut tar = Vec::new();
        tar.extend_from_slice(&h);
        tar.extend_from_slice(binary_bytes);
        let pad = (512 - (binary_bytes.len() % 512)) % 512;
        tar.resize(tar.len() + pad + 1024, 0);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    fn run_with_io(
        opts: &UpdateCliOptions,
        env: &CliEnv<'_>,
        input: &str,
        is_tty: bool,
    ) -> (i32, String, String) {
        let mut stdin = Cursor::new(input.as_bytes().to_vec());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            is_tty,
        };
        let code = execute_update(opts, env, &mut io);
        (
            code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }

    #[test]
    fn parse_and_validate_rejects_bad_pagination_and_conflicting_modes() {
        let args = vec![
            "--list".to_string(),
            "--limit".to_string(),
            "25".to_string(),
            "--page".to_string(),
            "2".to_string(),
            "--pre".to_string(),
        ];
        let parsed = parse_update_args(&args).unwrap();
        assert!(parsed.list && parsed.include_prerelease);
        assert_eq!((parsed.limit, parsed.page), (25, 2));

        assert!(parse_update_args(&["--list".into(), "--limit".into(), "0".into()]).is_err());
        assert!(parse_update_args(&["--list".into(), "--limit".into(), "101".into()]).is_err());
        assert!(parse_update_args(&["--list".into(), "--page".into(), "0".into()]).is_err());
        assert!(parse_update_args(&["--list".into(), "--select".into()]).is_err());
        assert!(
            parse_update_args(&["--diff".into(), "--diff-to".into(), "v0.3.0".into()]).is_err()
        );
        assert!(
            parse_update_args(&["--rollback".into(), "--version".into(), "v0.2.5".into()]).is_err()
        );
    }

    #[test]
    fn list_select_non_tty_guard_and_diff_multi_hop() {
        let base = spawn_mock(|path| match path {
            "/repos/five-zombie/mcp-stio/releases?per_page=10&page=1"
            | "/repos/five-zombie/mcp-stio/releases?per_page=100&page=1" => MockResp::json(
                200,
                json!([
                    {
                        "tag_name": "v0.3.0",
                        "body": "<!-- mcp-studio-update: safe -->\n## Summary\n- Patch 3.",
                        "prerelease": false,
                        "draft": false,
                        "published_at": "2026-12-20T00:00:00Z"
                    },
                    {
                        "tag_name": "v0.2.8",
                        "body": "<!-- mcp-studio-update: minor-breaking -->\n## Migration Notes\n- Split roles.\n## Schema Impact\n- v1-clean-8 -> v1-clean-9",
                        "prerelease": false,
                        "draft": false,
                        "published_at": "2026-12-15T00:00:00Z"
                    },
                    {
                        "tag_name": "v0.2.9-pre",
                        "body": "<!-- mcp-studio-update: major-breaking -->",
                        "prerelease": true,
                        "draft": false,
                        "published_at": "2026-12-18T00:00:00Z"
                    },
                    {
                        "tag_name": "v0.4.0-draft",
                        "body": "",
                        "prerelease": false,
                        "draft": true,
                        "published_at": "2026-12-22T00:00:00Z"
                    }
                ]),
            ),
            "/repos/five-zombie/mcp-stio/compare/v0.2.5...v0.3.0" => MockResp::json(
                200,
                json!({
                    "status": "ahead",
                    "ahead_by": 2,
                    "behind_by": 0,
                    "total_commits": 3,
                    "commits": [{
                        "sha": "abcdef1234567890",
                        "commit": { "message": "feat: split roles\n\nmore", "author": { "name": "dev", "date": "2026-12-15T00:00:00Z" } }
                    }],
                    "files": [{
                        "filename": "crates/storage/src/db.rs",
                        "status": "modified",
                        "additions": 10,
                        "deletions": 2,
                        "changes": 12
                    }]
                }),
            ),
            _ => MockResp::json(404, json!({ "message": "not found" })),
        });

        let client = dev_client(&base);
        let tmp = std::env::temp_dir().join(format!("mcp-studio-cli-t1-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        let exe = tmp.join("mcp-studio");
        fs::write(&exe, b"old").unwrap();

        let env = CliEnv {
            current_version: "v0.2.5",
            exe_path: &exe,
            data_dir: None,
            asset: None,
            client: &client,
            temp_dir: &tmp,
        };

        // 1. --list filters out drafts and prereleases by default.
        let list_opts = UpdateCliOptions {
            list: true,
            ..Default::default()
        };
        let (code, out, err) = run_with_io(&list_opts, &env, "", false);
        assert_eq!(code, 0, "stderr={err}");
        assert!(out.contains("v0.3.0") && out.contains("v0.2.8"));
        assert!(!out.contains("v0.2.9-pre") && !out.contains("v0.4.0-draft"));

        // 2. --select refuses non-TTY fail-closed.
        let select_opts = UpdateCliOptions {
            select: true,
            ..Default::default()
        };
        let (code, _, err) = run_with_io(&select_opts, &env, "", false);
        assert_eq!(code, 1);
        assert!(err.contains("interactive TTY"), "{err}");

        // 3. --select cancels cleanly on 'q' in TTY mode.
        let (code, out, _) = run_with_io(&select_opts, &env, "q\n", true);
        assert_eq!(code, 0);
        assert!(out.contains("Cancelled."));

        // 4. --diff-to accumulates strictest tier (minor-breaking from v0.2.8) + migration notes + files.
        let diff_opts = UpdateCliOptions {
            diff_to: Some("0.3.0".to_string()),
            include_files: true,
            ..Default::default()
        };
        let (code, out, err) = run_with_io(&diff_opts, &env, "", false);
        assert_eq!(code, 0, "stderr={err}");
        assert!(out.contains("Effective tier: minor-breaking"), "{out}");
        assert!(out.contains("Split roles."), "{out}");
        assert!(out.contains("crates/storage/src/db.rs"), "{out}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn breaking_gates_downgrade_guard_install_and_rollback_end_to_end() {
        use std::os::unix::fs::PermissionsExt;

        let new_bin = b"#!/bin/sh\necho v0.2.6\nexit 0\n".to_vec();
        let archive = make_tar_gz_bytes(&new_bin);
        let archive_sha = hex::encode(Sha256::digest(&archive));
        let archive_clone = archive.clone();

        let base = spawn_mock(move |path| match path {
            "/repos/five-zombie/mcp-stio/releases/tags/v0.2.6" => MockResp::json(
                200,
                json!({
                    "tag_name": "v0.2.6",
                    "body": "<!-- mcp-studio-update: safe -->\n## Summary\n- Safe patch."
                }),
            ),
            "/repos/five-zombie/mcp-stio/releases/tags/v0.3.0" => MockResp::json(
                200,
                json!({
                    "tag_name": "v0.3.0",
                    "body": "<!-- mcp-studio-update: minor-breaking -->\n## Migration Notes\n- Needs DB backup."
                }),
            ),
            "/repos/five-zombie/mcp-stio/releases/tags/v1.0.0" => MockResp::json(
                200,
                json!({
                    "tag_name": "v1.0.0",
                    "body": "<!-- mcp-studio-update: major-breaking -->\n## Migration Notes\n- Incompatible v2."
                }),
            ),
            "/repos/five-zombie/mcp-stio/releases/tags/v0.2.0" => MockResp::json(
                200,
                json!({
                    "tag_name": "v0.2.0",
                    "body": "<!-- mcp-studio-update: safe -->"
                }),
            ),
            "/repos/five-zombie/mcp-stio/releases?per_page=100&page=1" => {
                MockResp::json(200, json!([]))
            }
            "/five-zombie/mcp-stio/releases/download/v0.2.6/SHA256SUMS.txt" => MockResp {
                status: 200,
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: format!("{archive_sha}  mcp-studio-linux-amd64.tar.gz\n").into_bytes(),
            },
            "/five-zombie/mcp-stio/releases/download/v0.2.6/mcp-studio-linux-amd64.tar.gz" => {
                MockResp {
                    status: 200,
                    headers: vec![(
                        "Content-Type".to_string(),
                        "application/octet-stream".to_string(),
                    )],
                    body: archive_clone.clone(),
                }
            }
            _ => MockResp::json(404, json!({ "message": "not found" })),
        });

        let client = dev_client(&base);
        let dir = std::env::temp_dir().join(format!("mcp-studio-cli-e2e-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("mcp-studio");
        fs::write(&exe, b"#!/bin/sh\necho v0.2.5\nexit 0\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();

        let env = CliEnv {
            current_version: "v0.2.5",
            exe_path: &exe,
            data_dir: None,
            asset: Some(PlatformAsset {
                asset_name: "mcp-studio-linux-amd64.tar.gz",
                binary_name: "mcp-studio",
                archive_kind: ArchiveKind::TarGz,
            }),
            client: &client,
            temp_dir: &dir,
        };

        // 1. Downgrade blocked without --force.
        let down_opts = UpdateCliOptions {
            target_version: Some("v0.2.0".to_string()),
            yes: true,
            ..Default::default()
        };
        let (code, _, err) = run_with_io(&down_opts, &env, "", false);
        assert_eq!(code, 1);
        assert!(err.contains("--force"), "{err}");

        // 2. Minor-breaking halted with exit code 10 even with --yes.
        let minor_opts = UpdateCliOptions {
            target_version: Some("v0.3.0".to_string()),
            yes: true,
            ..Default::default()
        };
        let (code, out, _) = run_with_io(&minor_opts, &env, "", false);
        assert_eq!(code, BREAKING_GATE_EXIT_CODE);
        assert!(out.contains("Needs DB backup."), "{out}");

        // 3. Major-breaking hard-blocked with exit code 10 even with --yes.
        let major_opts = UpdateCliOptions {
            target_version: Some("v1.0.0".to_string()),
            yes: true,
            ..Default::default()
        };
        let (code, out, _) = run_with_io(&major_opts, &env, "", false);
        assert_eq!(code, BREAKING_GATE_EXIT_CODE);
        assert!(out.contains("HARD BLOCK"), "{out}");

        // 4. Safe patch installs cleanly, writes .prev, then --rollback restores v0.2.5.
        let safe_opts = UpdateCliOptions {
            target_version: Some("v0.2.6".to_string()),
            yes: true,
            ..Default::default()
        };
        let (code, out, err) = run_with_io(&safe_opts, &env, "", false);
        assert_eq!(code, 0, "stdout={out} stderr={err}");
        assert!(fs::read_to_string(&exe).unwrap().contains("v0.2.6"));

        let rb_opts = UpdateCliOptions {
            rollback: true,
            ..Default::default()
        };
        let (code, _, err) = run_with_io(&rb_opts, &env, "", false);
        assert_eq!(code, 0, "stderr={err}");
        assert!(fs::read_to_string(&exe).unwrap().contains("v0.2.5"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn t_f46c_2_format_short_date_is_utf8_safe() {
        assert_eq!(format_short_date("2026-12-27T12:00:00Z"), "2026-12-27");
        assert_eq!(format_short_date("  2026-12-27  "), "2026-12-27");
        assert_eq!(format_short_date("   "), "-");
        assert_eq!(format_short_date("2026-12"), "2026-12");
        assert_eq!(format_short_date("€€€€€"), "€€€€€");
        assert_eq!(format_short_date("€€€€€€€€€€€"), "€€€€€€€€€€");
        assert_eq!(format_short_date("2026-12-🎉1234"), "2026-12-🎉1");
        assert_eq!(format_short_date("🎉🎉🎉"), "🎉🎉🎉");
    }
}
