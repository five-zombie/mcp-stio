//! Control Plane Update Center API (`F45` / `T-45.6`).
//!
//! Exposes session-authenticated endpoints backed by the shared `updater` client
//! and bounded in-memory `UpdaterCache` (zero DB migration, zero lock hold across
//! outbound HTTP I/O, and CSRF enforcement on `POST /api/v1/system/updates/check`).

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use mcp_studio_core::versioning::{
    DEFAULT_LIST_LIMIT, DEFAULT_RELEASE_REPO, DiffDirection, ReleaseMetadata, ResolvedTier, SemVer,
    TierSource, UpdateTier, VersionError, analyze_release_range, current_platform_asset,
    normalize_tag, parse_release_notes, parse_tier_marker, resolve_release_tier,
    validate_list_pagination,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::VERSION;
use crate::http::SharedState;
use crate::updater::{
    GitHubCompareResponse, GitHubRelease, InstallMode, RateLimitInfo, UpdaterClient, UpdaterError,
    detect_install_mode, prev_binary_path, resolve_canonical_exe,
};

use super::{ApiError, ApiJson, now_ms, require_csrf, session_from};

const RELEASE_SCAN_PER_PAGE: u8 = 100;

#[derive(Debug, Default, Deserialize)]
pub(super) struct UpdatesStatusQuery {
    #[serde(default)]
    pre: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct UpdateCheckBody {
    #[serde(default)]
    include_prerelease: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct UpdatesReleasesQuery {
    #[serde(default)]
    pre: Option<String>,
    #[serde(default)]
    limit: Option<String>,
    #[serde(default)]
    page: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct UpdatesDiffQuery {
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    files: Option<String>,
    #[serde(default)]
    pre: Option<String>,
}

/// Non-blocking cached update summary embedded in `GET /api/v1/system/info`.
/// Never performs outbound HTTP requests or disk write probes.
pub(super) fn cached_update_status_summary(state: &SharedState, now: i64) -> Value {
    let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
    let active_rl = cache.active_rate_limit(now).cloned();
    let latest_lookup = cache.get_latest(DEFAULT_RELEASE_REPO, false, now);

    let Some(lookup) = latest_lookup else {
        return json!({
            "checked": false,
            "has_update": false,
            "current_version": VERSION,
            "latest_tag": Value::Null,
            "releases_behind": 0,
            "effective_tier": Value::Null,
            "tier_source": Value::Null,
            "rate_limited": active_rl.is_some(),
            "rate_limit": rate_limit_json(active_rl.as_ref(), now),
            "checked_at_ms": Value::Null,
            "stale": false,
        });
    };

    let scan_releases = cache
        .get_release_page(DEFAULT_RELEASE_REPO, RELEASE_SCAN_PER_PAGE, 1, now)
        .map(|p| p.value);
    drop(cache);

    let computed = evaluate_status_against_latest(&lookup.value, scan_releases.as_deref(), false);
    json!({
        "checked": true,
        "has_update": computed.has_update,
        "current_version": VERSION,
        "latest_tag": lookup.value.tag_name,
        "releases_behind": computed.releases_behind,
        "effective_tier": computed.effective_tier.as_str(),
        "tier_source": computed.tier_source.as_str(),
        "rate_limited": active_rl.is_some(),
        "rate_limit": rate_limit_json(active_rl.as_ref(), now),
        "checked_at_ms": lookup.checked_at_ms,
        "stale": lookup.stale,
    })
}

/// `GET /api/v1/system/updates/status?pre=false`
pub(super) async fn system_updates_status(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<UpdatesStatusQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let include_pre = parse_bool_query(query.pre.as_deref(), "pre")?;
    let client = build_updater_client(&state)?;
    let data = fetch_or_cache_status(&state, &client, include_pre, false, now).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

/// `POST /api/v1/system/updates/check` (CSRF-protected manual refresh with cooldown).
pub(super) async fn system_updates_check(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<UpdateCheckBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    {
        let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
        if let Err(retry_after_ms) = cache.check_refresh_cooldown(now) {
            return Err(map_updater_error(UpdaterError::CooldownActive {
                retry_after_ms,
            }));
        }
        cache.record_manual_check(now);
    }

    let client = build_updater_client(&state)?;
    let data = fetch_or_cache_status(&state, &client, body.include_prerelease, true, now).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

/// `GET /api/v1/system/updates/releases?pre=false&limit=10&page=1`
pub(super) async fn system_updates_releases(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<UpdatesReleasesQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let include_pre = parse_bool_query(query.pre.as_deref(), "pre")?;
    let limit = parse_u32_query(
        query.limit.as_deref(),
        u32::from(DEFAULT_LIST_LIMIT),
        "limit",
    )?;
    let page = parse_u32_query(query.page.as_deref(), 1, "page")?;
    let (per_page, valid_page) =
        validate_list_pagination(limit, page).map_err(|e| map_updater_error(e.into()))?;

    let client = build_updater_client(&state)?;
    let releases_url = client.releases_page_url();

    let (cached_page, cached_scan, active_rl) = {
        let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
        let entry = cache.get_release_page(DEFAULT_RELEASE_REPO, per_page, valid_page, now);
        let scan = if entry.as_ref().is_some_and(|hit| !hit.stale) {
            None
        } else {
            cache.get_release_page(DEFAULT_RELEASE_REPO, RELEASE_SCAN_PER_PAGE, 1, now)
        };
        let rl = cache.active_rate_limit(now).cloned();
        (entry, scan, rl)
    };

    let sliced_from_scan = cached_scan
        .as_ref()
        .filter(|scan| !scan.stale)
        .and_then(|scan| {
            let offset =
                (valid_page.saturating_sub(1) as usize).saturating_mul(usize::from(per_page));
            let scan_complete = scan.value.len() < usize::from(RELEASE_SCAN_PER_PAGE);
            if offset < scan.value.len() || scan_complete {
                let slice: Vec<GitHubRelease> = scan
                    .value
                    .iter()
                    .skip(offset)
                    .take(usize::from(per_page))
                    .cloned()
                    .collect();
                let more = if scan_complete {
                    offset.saturating_add(slice.len()) < scan.value.len()
                } else {
                    slice.len() >= usize::from(per_page)
                };
                Some((slice, scan.checked_at_ms, more))
            } else {
                None
            }
        });

    let (raw_releases, checked_at_ms, stale, rate_limited, rl_info, has_more_override) =
        match cached_page {
            Some(hit) if !hit.stale => (
                hit.value,
                Some(hit.checked_at_ms),
                false,
                active_rl.is_some(),
                active_rl,
                None,
            ),
            stale_opt => {
                if let Some((slice, scan_ts, more)) = sliced_from_scan {
                    (
                        slice,
                        Some(scan_ts),
                        false,
                        active_rl.is_some(),
                        active_rl,
                        Some(more),
                    )
                } else {
                    let client_bg = client.clone();
                    let fetched = tokio::task::spawn_blocking(move || {
                        client_bg.fetch_releases(per_page, valid_page)
                    })
                    .await
                    .map_err(|e| {
                        ApiError::owned(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            format!("release list task failed: {e}"),
                        )
                    })?;

                    match fetched {
                        Ok(list) => {
                            let fetched_at = now_ms();
                            let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                            cache.put_release_page(
                                DEFAULT_RELEASE_REPO,
                                per_page,
                                valid_page,
                                list.clone(),
                                fetched_at,
                            );
                            (list, Some(fetched_at), false, false, None, None)
                        }
                        Err(UpdaterError::RateLimited(info)) => {
                            let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                            cache.record_rate_limit(info.clone(), now_ms());
                            if let Some(hit) = stale_opt {
                                (
                                    hit.value,
                                    Some(hit.checked_at_ms),
                                    true,
                                    true,
                                    Some(info),
                                    None,
                                )
                            } else {
                                (Vec::new(), None, true, true, Some(info), None)
                            }
                        }
                        Err(err) => {
                            if let Some(hit) = stale_opt {
                                (
                                    hit.value,
                                    Some(hit.checked_at_ms),
                                    true,
                                    active_rl.is_some(),
                                    active_rl,
                                    None,
                                )
                            } else {
                                return Err(map_updater_error(err));
                            }
                        }
                    }
                }
            }
        };

    let has_more = has_more_override.unwrap_or(raw_releases.len() >= usize::from(per_page));
    let current_ver = SemVer::parse(VERSION).ok();
    let platform_asset_name = match current_platform_asset() {
        Ok(a) => Some(a.asset_name),
        Err(_) => None,
    };

    let items: Vec<Value> = raw_releases
        .into_iter()
        .filter(|r| !r.draft && (include_pre || !r.prerelease))
        .map(|rel| serialize_release_item(rel, current_ver.as_ref(), platform_asset_name))
        .collect();

    Ok(Json(json!({
        "data": {
            "current_version": VERSION,
            "release_repo": DEFAULT_RELEASE_REPO,
            "releases_url": releases_url,
            "include_prerelease": include_pre,
            "limit": per_page,
            "page": valid_page,
            "has_more": has_more,
            "items": items,
            "rate_limited": rate_limited,
            "rate_limit": rate_limit_json(rl_info.as_ref(), now_ms()),
            "checked_at_ms": checked_at_ms,
            "stale": stale,
        }
    }))
    .into_response())
}

/// `GET /api/v1/system/updates/diff?to=<tag>&files=false&pre=false`
pub(super) async fn system_updates_diff(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<UpdatesDiffQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let include_files = parse_bool_query(query.files.as_deref(), "files")?;
    let include_pre = parse_bool_query(query.pre.as_deref(), "pre")?;
    let explicit_to = match query.to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(validate_diff_tag(raw)?),
        None => None,
    };

    let current_ver = SemVer::parse(VERSION).map_err(|e| map_updater_error(e.into()))?;
    let from_tag = current_ver.to_tag();
    let client = build_updater_client(&state)?;

    let mut warnings: Vec<&'static str> = Vec::new();
    let mut rl_info: Option<RateLimitInfo> = None;
    let mut stale = false;
    let mut checked_at_ms: Option<i64> = None;

    // 1. Resolve target tag (explicit query param or latest release for channel).
    let target_tag = match explicit_to {
        Some(raw) => canonical_or_trimmed_tag(&raw),
        None => {
            let cached_latest = {
                let cache = mcp_studio_core::lock(&state.control.updater_cache);
                cache.get_latest(DEFAULT_RELEASE_REPO, include_pre, now)
            };
            match cached_latest {
                Some(hit) if !hit.stale => {
                    checked_at_ms = Some(hit.checked_at_ms);
                    hit.value.tag_name
                }
                stale_opt => {
                    let client_bg = client.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        client_bg.fetch_latest_release(include_pre)
                    })
                    .await
                    .map_err(|e| {
                        ApiError::owned(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            format!("diff latest lookup failed: {e}"),
                        )
                    })?;
                    match res {
                        Ok(rel) => {
                            let ts = now_ms();
                            checked_at_ms = Some(ts);
                            let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                            cache.put_latest(DEFAULT_RELEASE_REPO, include_pre, rel.clone(), ts);
                            rel.tag_name
                        }
                        Err(UpdaterError::RateLimited(info)) => {
                            let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                            cache.record_rate_limit(info.clone(), now_ms());
                            if let Some(hit) = stale_opt {
                                stale = true;
                                checked_at_ms = Some(hit.checked_at_ms);
                                rl_info = Some(info);
                                push_warning(&mut warnings, "rate_limited");
                                hit.value.tag_name
                            } else {
                                return Err(map_updater_error(UpdaterError::RateLimited(info)));
                            }
                        }
                        Err(err) => {
                            if let Some(hit) = stale_opt {
                                stale = true;
                                checked_at_ms = Some(hit.checked_at_ms);
                                hit.value.tag_name
                            } else {
                                return Err(map_updater_error(err));
                            }
                        }
                    }
                }
            }
        }
    };

    let target_ver = SemVer::parse(&target_tag).map_err(|e| map_updater_error(e.into()))?;

    // 2. Load releases for multi-hop tier accumulation and migration notes.
    let cached_scan = {
        let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
        cache.get_release_page(DEFAULT_RELEASE_REPO, RELEASE_SCAN_PER_PAGE, 1, now_ms())
    };
    let mut scan_releases = match cached_scan {
        Some(hit) if !hit.stale => {
            if checked_at_ms.is_none() {
                checked_at_ms = Some(hit.checked_at_ms);
            }
            hit.value
        }
        stale_opt => {
            let client_bg = client.clone();
            let res = tokio::task::spawn_blocking(move || {
                client_bg.fetch_releases(RELEASE_SCAN_PER_PAGE, 1)
            })
            .await
            .map_err(|e| {
                ApiError::owned(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    format!("diff release scan failed: {e}"),
                )
            })?;
            match res {
                Ok(list) => {
                    let ts = now_ms();
                    if checked_at_ms.is_none() {
                        checked_at_ms = Some(ts);
                    }
                    let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                    cache.put_release_page(
                        DEFAULT_RELEASE_REPO,
                        RELEASE_SCAN_PER_PAGE,
                        1,
                        list.clone(),
                        ts,
                    );
                    list
                }
                Err(UpdaterError::RateLimited(info)) => {
                    let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                    cache.record_rate_limit(info.clone(), now_ms());
                    rl_info = Some(info);
                    push_warning(&mut warnings, "rate_limited");
                    stale = true;
                    stale_opt.map(|h| h.value).unwrap_or_default()
                }
                Err(err) => {
                    if let Some(hit) = stale_opt {
                        stale = true;
                        hit.value
                    } else {
                        return Err(map_updater_error(err));
                    }
                }
            }
        }
    };

    // If the target tag was not present in the first scan page, query it directly.
    if !scan_releases.iter().any(|r| r.tag_name == target_tag) && rl_info.is_none() {
        let client_bg = client.clone();
        let tag_bg = target_tag.clone();
        let single_res =
            tokio::task::spawn_blocking(move || client_bg.fetch_release_by_tag(&tag_bg))
                .await
                .map_err(|e| {
                    ApiError::owned(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        format!("diff target tag fetch failed: {e}"),
                    )
                })?;
        match single_res {
            Ok(rel) => scan_releases.push(rel),
            Err(UpdaterError::NotFound(msg)) => {
                return Err(map_updater_error(UpdaterError::NotFound(msg)));
            }
            Err(UpdaterError::RateLimited(info)) => {
                let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                cache.record_rate_limit(info.clone(), now_ms());
                rl_info = Some(info);
                push_warning(&mut warnings, "rate_limited");
                stale = true;
            }
            Err(err) => return Err(map_updater_error(err)),
        }
    }

    let metas: Vec<ReleaseMetadata> = scan_releases
        .iter()
        .map(GitHubRelease::to_metadata)
        .collect();
    let analysis = analyze_release_range(&current_ver, &target_ver, &metas, include_pre);
    if analysis.schema_downgrade_risk {
        push_warning(&mut warnings, "schema_downgrade_risk");
    }

    let (cmp_from, cmp_to) = if analysis.direction == DiffDirection::Downgrade {
        (target_tag.as_str(), from_tag.as_str())
    } else {
        (from_tag.as_str(), target_tag.as_str())
    };
    let compare_url = client.compare_url(cmp_from, cmp_to);

    // 3. Call Compare API (skip when identical or already rate-limited without cache).
    let compare_data: Option<GitHubCompareResponse> = if analysis.direction == DiffDirection::Same {
        None
    } else {
        let cached_cmp = {
            let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
            cache.get_compare(
                DEFAULT_RELEASE_REPO,
                cmp_from,
                cmp_to,
                include_files,
                now_ms(),
            )
        };
        match cached_cmp {
            Some(hit) if !hit.stale => Some(hit.value),
            stale_cmp => {
                if rl_info.is_some() {
                    if let Some(hit) = stale_cmp {
                        stale = true;
                        Some(hit.value)
                    } else {
                        None
                    }
                } else {
                    let client_bg = client.clone();
                    let from_bg = cmp_from.to_string();
                    let to_bg = cmp_to.to_string();
                    let cmp_res = tokio::task::spawn_blocking(move || {
                        client_bg.compare_refs(&from_bg, &to_bg, include_files)
                    })
                    .await
                    .map_err(|e| {
                        ApiError::owned(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            format!("diff compare task failed: {e}"),
                        )
                    })?;
                    match cmp_res {
                        Ok(cmp) => {
                            let ts = now_ms();
                            let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                            cache.put_compare(
                                DEFAULT_RELEASE_REPO,
                                cmp_from,
                                cmp_to,
                                include_files,
                                cmp.clone(),
                                ts,
                            );
                            Some(cmp)
                        }
                        Err(UpdaterError::NotFound(_)) => {
                            push_warning(&mut warnings, "dev_build_skip_compare");
                            None
                        }
                        Err(UpdaterError::RateLimited(info)) => {
                            let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                            cache.record_rate_limit(info.clone(), now_ms());
                            rl_info = Some(info);
                            push_warning(&mut warnings, "rate_limited");
                            if let Some(hit) = stale_cmp {
                                stale = true;
                                Some(hit.value)
                            } else {
                                None
                            }
                        }
                        Err(err) => {
                            state.control.logger.warn(
                                "updater compare API call failed",
                                &[crate::logging::field("error", &err.to_string())],
                            );
                            if let Some(hit) = stale_cmp {
                                stale = true;
                                Some(hit.value)
                            } else {
                                return Err(map_updater_error(err));
                            }
                        }
                    }
                }
            }
        }
    };

    let schema_impacts: Vec<Value> = analysis
        .schema_impacts
        .into_iter()
        .map(|(tag_name, impact)| json!({ "tag_name": tag_name, "impact": impact }))
        .collect();

    let (ahead_by, behind_by, total_commits, commits, files, truncated) = match compare_data {
        Some(cmp) => (
            cmp.ahead_by,
            cmp.behind_by,
            cmp.total_commits,
            cmp.commits,
            cmp.files,
            cmp.truncated,
        ),
        None => (0, 0, 0, Vec::new(), Vec::new(), false),
    };

    Ok(Json(json!({
        "data": {
            "from": from_tag,
            "to": target_tag,
            "direction": analysis.direction,
            "effective_tier": analysis.effective_tier.as_str(),
            "tier_source": analysis.tier_source.as_str(),
            "releases_in_range": analysis.releases_in_range,
            "merged_migration_notes": analysis.merged_migration_notes,
            "schema_impacts": schema_impacts,
            "schema_downgrade_risk": analysis.schema_downgrade_risk,
            "ahead_by": ahead_by,
            "behind_by": behind_by,
            "total_commits": total_commits,
            "commits": commits,
            "files": files,
            "truncated": truncated,
            "compare_url": compare_url,
            "warnings": warnings,
            "rate_limited": rl_info.is_some(),
            "rate_limit": rate_limit_json(rl_info.as_ref(), now_ms()),
            "checked_at_ms": checked_at_ms,
            "stale": stale,
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------- helpers

struct EvaluatedStatus {
    has_update: bool,
    direction: DiffDirection,
    releases_behind: usize,
    effective_tier: UpdateTier,
    tier_source: TierSource,
    migration_notes: Option<String>,
    schema_impact: Option<String>,
}

fn evaluate_status_against_latest(
    latest: &GitHubRelease,
    scan_releases: Option<&[GitHubRelease]>,
    include_pre: bool,
) -> EvaluatedStatus {
    let sections = parse_release_notes(&latest.body);
    let current_ver = match SemVer::parse(VERSION) {
        Ok(v) => v,
        Err(_) => {
            let tier = sections.tier_marker.unwrap_or(UpdateTier::Safe);
            let source = if sections.tier_marker.is_some() {
                TierSource::Marker
            } else {
                TierSource::Semver
            };
            return EvaluatedStatus {
                has_update: false,
                direction: DiffDirection::Same,
                releases_behind: 0,
                effective_tier: tier,
                tier_source: source,
                migration_notes: sections.migration_notes,
                schema_impact: sections.schema_impact,
            };
        }
    };
    let target_ver = match SemVer::parse(&latest.tag_name) {
        Ok(v) => v,
        Err(_) => {
            let tier = sections.tier_marker.unwrap_or(UpdateTier::Safe);
            let source = if sections.tier_marker.is_some() {
                TierSource::Marker
            } else {
                TierSource::Semver
            };
            return EvaluatedStatus {
                has_update: false,
                direction: DiffDirection::Same,
                releases_behind: 0,
                effective_tier: tier,
                tier_source: source,
                migration_notes: sections.migration_notes,
                schema_impact: sections.schema_impact,
            };
        }
    };

    if target_ver == current_ver {
        return EvaluatedStatus {
            has_update: false,
            direction: DiffDirection::Same,
            releases_behind: 0,
            effective_tier: UpdateTier::Safe,
            tier_source: TierSource::Semver,
            migration_notes: None,
            schema_impact: None,
        };
    }

    if target_ver < current_ver {
        let tier = sections.tier_marker.unwrap_or(UpdateTier::Safe);
        let source = if sections.tier_marker.is_some() {
            TierSource::Marker
        } else {
            TierSource::Semver
        };
        return EvaluatedStatus {
            has_update: false,
            direction: DiffDirection::Downgrade,
            releases_behind: 0,
            effective_tier: tier,
            tier_source: source,
            migration_notes: sections.migration_notes,
            schema_impact: sections.schema_impact,
        };
    }

    if let Some(list) = scan_releases {
        let mut metas: Vec<ReleaseMetadata> = list.iter().map(GitHubRelease::to_metadata).collect();
        if !list.iter().any(|r| r.tag_name == latest.tag_name) {
            metas.push(latest.to_metadata());
        }
        let analysis = analyze_release_range(&current_ver, &target_ver, &metas, include_pre);
        let impact = if analysis.schema_impacts.is_empty() {
            sections.schema_impact
        } else {
            Some(
                analysis
                    .schema_impacts
                    .iter()
                    .map(|(tag, txt)| format!("- {tag}: {txt}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        };
        return EvaluatedStatus {
            has_update: true,
            direction: DiffDirection::Upgrade,
            releases_behind: analysis.releases_in_range.len(),
            effective_tier: analysis.effective_tier,
            tier_source: analysis.tier_source,
            migration_notes: analysis.merged_migration_notes.or(sections.migration_notes),
            schema_impact: impact,
        };
    }

    let resolved: ResolvedTier = resolve_release_tier(&current_ver, &target_ver, &latest.body);
    EvaluatedStatus {
        has_update: true,
        direction: DiffDirection::Upgrade,
        releases_behind: 1,
        effective_tier: resolved.tier,
        tier_source: resolved.source,
        migration_notes: sections.migration_notes,
        schema_impact: sections.schema_impact,
    }
}

async fn fetch_or_cache_status(
    state: &SharedState,
    client: &UpdaterClient,
    include_pre: bool,
    force_refresh: bool,
    now: i64,
) -> Result<Value, ApiError> {
    let (cached_latest, cached_scan, active_rl) = {
        let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
        let latest = cache.get_latest(DEFAULT_RELEASE_REPO, include_pre, now);
        let scan = cache.get_release_page(DEFAULT_RELEASE_REPO, RELEASE_SCAN_PER_PAGE, 1, now);
        let rl = cache.active_rate_limit(now).cloned();
        (latest, scan, rl)
    };

    let (install_mode, rollback_available) = tokio::task::spawn_blocking(current_install_facts)
        .await
        .map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                format!("install mode check failed: {e}"),
            )
        })?;

    if !force_refresh
        && let Some(hit) = cached_latest.as_ref()
        && !hit.stale
    {
        let scan_ref = cached_scan.as_ref().map(|s| s.value.as_slice());
        return Ok(build_status_json(
            client,
            Some(&hit.value),
            scan_ref,
            include_pre,
            install_mode,
            rollback_available,
            active_rl.as_ref(),
            Some(hit.checked_at_ms),
            false,
            now,
        ));
    }

    let client_bg = client.clone();
    let fetch_res = tokio::task::spawn_blocking(move || {
        client_bg.fetch_status_snapshot(include_pre, RELEASE_SCAN_PER_PAGE)
    })
    .await
    .map_err(|e| {
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            format!("update status check task failed: {e}"),
        )
    })?;

    match fetch_res {
        Ok((latest, scan_opt, scan_err)) => {
            if let Some(err_msg) = scan_err {
                state.control.logger.warn(
                    "updater release scan failed during status check; falling back to single-release metadata",
                    &[crate::logging::field("error", &err_msg)],
                );
            }
            let fetched_at = now_ms();
            {
                let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                cache.put_latest(
                    DEFAULT_RELEASE_REPO,
                    include_pre,
                    latest.clone(),
                    fetched_at,
                );
                if let Some(ref scan) = scan_opt {
                    cache.put_release_page(
                        DEFAULT_RELEASE_REPO,
                        RELEASE_SCAN_PER_PAGE,
                        1,
                        scan.clone(),
                        fetched_at,
                    );
                }
            }
            let fallback_scan = scan_opt
                .as_deref()
                .or_else(|| cached_scan.as_ref().map(|s| s.value.as_slice()));
            Ok(build_status_json(
                client,
                Some(&latest),
                fallback_scan,
                include_pre,
                install_mode,
                rollback_available,
                None,
                Some(fetched_at),
                false,
                fetched_at,
            ))
        }
        Err(UpdaterError::RateLimited(info)) => {
            let rl_now = now_ms();
            {
                let mut cache = mcp_studio_core::lock(&state.control.updater_cache);
                cache.record_rate_limit(info.clone(), rl_now);
            }
            let stale_latest = cached_latest.as_ref().map(|h| &h.value);
            let stale_ts = cached_latest.as_ref().map(|h| h.checked_at_ms);
            let stale_scan = cached_scan.as_ref().map(|s| s.value.as_slice());
            Ok(build_status_json(
                client,
                stale_latest,
                stale_scan,
                include_pre,
                install_mode,
                rollback_available,
                Some(&info),
                stale_ts,
                true,
                rl_now,
            ))
        }
        Err(err) => {
            if let Some(hit) = cached_latest.as_ref() {
                let stale_scan = cached_scan.as_ref().map(|s| s.value.as_slice());
                return Ok(build_status_json(
                    client,
                    Some(&hit.value),
                    stale_scan,
                    include_pre,
                    install_mode,
                    rollback_available,
                    active_rl.as_ref(),
                    Some(hit.checked_at_ms),
                    true,
                    now_ms(),
                ));
            }
            Err(map_updater_error(err))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_status_json(
    client: &UpdaterClient,
    latest: Option<&GitHubRelease>,
    scan_releases: Option<&[GitHubRelease]>,
    include_pre: bool,
    install_mode: InstallMode,
    rollback_available: bool,
    rate_limit: Option<&RateLimitInfo>,
    checked_at_ms: Option<i64>,
    stale: bool,
    now: i64,
) -> Value {
    let releases_url = client.releases_page_url();
    let Some(rel) = latest else {
        return json!({
            "has_update": false,
            "direction": DiffDirection::Same,
            "current_version": VERSION,
            "latest_tag": Value::Null,
            "latest_name": Value::Null,
            "latest_url": Value::Null,
            "published_at": Value::Null,
            "prerelease": false,
            "releases_behind": 0,
            "effective_tier": Value::Null,
            "tier_source": Value::Null,
            "migration_notes": Value::Null,
            "schema_impact": Value::Null,
            "install_mode": install_mode.as_str(),
            "rollback_available": rollback_available,
            "rate_limited": rate_limit.is_some(),
            "rate_limit": rate_limit_json(rate_limit, now),
            "checked_at_ms": checked_at_ms,
            "stale": stale,
            "include_prerelease": include_pre,
            "release_repo": DEFAULT_RELEASE_REPO,
            "releases_url": releases_url,
        });
    };

    let eval = evaluate_status_against_latest(rel, scan_releases, include_pre);
    json!({
        "has_update": eval.has_update,
        "direction": eval.direction,
        "current_version": VERSION,
        "latest_tag": rel.tag_name,
        "latest_name": rel.name,
        "latest_url": rel.html_url,
        "published_at": rel.published_at,
        "prerelease": rel.prerelease,
        "releases_behind": eval.releases_behind,
        "effective_tier": eval.effective_tier.as_str(),
        "tier_source": eval.tier_source.as_str(),
        "migration_notes": eval.migration_notes,
        "schema_impact": eval.schema_impact,
        "install_mode": install_mode.as_str(),
        "rollback_available": rollback_available,
        "rate_limited": rate_limit.is_some(),
        "rate_limit": rate_limit_json(rate_limit, now),
        "checked_at_ms": checked_at_ms,
        "stale": stale,
        "include_prerelease": include_pre,
        "release_repo": DEFAULT_RELEASE_REPO,
        "releases_url": releases_url,
    })
}

fn serialize_release_item(
    rel: GitHubRelease,
    current_ver: Option<&SemVer>,
    platform_asset_name: Option<&str>,
) -> Value {
    let sections = parse_release_notes(&rel.body);
    let rel_ver = SemVer::parse(&rel.tag_name).ok();

    let (is_installed, is_newer, is_downgrade, resolved) = match (current_ver, rel_ver.as_ref()) {
        (Some(cur), Some(target)) if target > cur => (
            false,
            true,
            false,
            resolve_release_tier(cur, target, &rel.body),
        ),
        (Some(cur), Some(target)) if target == cur => {
            let marker = parse_tier_marker(&rel.body);
            (
                true,
                false,
                false,
                ResolvedTier {
                    tier: marker.unwrap_or(UpdateTier::Safe),
                    source: if marker.is_some() {
                        TierSource::Marker
                    } else {
                        TierSource::Semver
                    },
                },
            )
        }
        (Some(cur), Some(target)) if target < cur => {
            let marker = parse_tier_marker(&rel.body);
            (
                false,
                false,
                true,
                ResolvedTier {
                    tier: marker.unwrap_or(UpdateTier::Safe),
                    source: if marker.is_some() {
                        TierSource::Marker
                    } else {
                        TierSource::Semver
                    },
                },
            )
        }
        _ => {
            let marker = parse_tier_marker(&rel.body);
            (
                false,
                false,
                false,
                ResolvedTier {
                    tier: marker.unwrap_or(UpdateTier::Safe),
                    source: if marker.is_some() {
                        TierSource::Marker
                    } else {
                        TierSource::Semver
                    },
                },
            )
        }
    };

    let matching_assets: Vec<_> = match platform_asset_name {
        Some(target_name) => rel
            .assets
            .into_iter()
            .filter(|a| a.name == target_name)
            .collect(),
        None => Vec::new(),
    };

    json!({
        "tag_name": rel.tag_name,
        "name": rel.name,
        "channel": if rel.prerelease { "prerelease" } else { "stable" },
        "published_at": rel.published_at,
        "tier": resolved.tier.as_str(),
        "tier_source": resolved.source.as_str(),
        "marker_conflict": sections.marker_conflict,
        "summary": sections.summary,
        "migration_notes": sections.migration_notes,
        "schema_impact": sections.schema_impact,
        "is_installed": is_installed,
        "is_newer": is_newer,
        "is_downgrade": is_downgrade,
        "html_url": rel.html_url,
        "assets": matching_assets,
    })
}

fn current_install_facts() -> (InstallMode, bool) {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return (InstallMode::SystemReadonly, false),
    };
    let mode = detect_install_mode(&exe);
    let rollback_available = match resolve_canonical_exe(&exe) {
        Ok((canon, _)) => match prev_binary_path(&canon) {
            Ok(prev) => prev.exists(),
            Err(_) => false,
        },
        Err(_) => false,
    };
    (mode, rollback_available)
}

fn build_updater_client(state: &SharedState) -> Result<UpdaterClient, ApiError> {
    #[cfg(test)]
    {
        if let Some((base_url, policy)) =
            mcp_studio_core::lock(&state.control.updater_test_endpoint).clone()
        {
            return UpdaterClient::new(crate::updater::UpdaterEndpointConfig {
                api_base: base_url.clone(),
                web_base: base_url.clone(),
                raw_base: base_url,
                repo: DEFAULT_RELEASE_REPO.to_string(),
                github_token: None,
                ssrf_policy: policy,
                ..crate::updater::UpdaterEndpointConfig::default()
            })
            .map_err(map_updater_error);
        }
    }
    // Runtime builds always use default updater endpoints; `state` is only read in the test hook above.
    #[cfg(not(test))]
    let _ = state;
    UpdaterClient::from_defaults(None, None).map_err(map_updater_error)
}

fn map_updater_error(err: UpdaterError) -> ApiError {
    match err {
        UpdaterError::RateLimited(info) => ApiError::owned(
            StatusCode::TOO_MANY_REQUESTS,
            "github_rate_limited",
            info.message,
        ),
        UpdaterError::CooldownActive { retry_after_ms } => ApiError::owned(
            StatusCode::TOO_MANY_REQUESTS,
            "cooldown_active",
            format!(
                "manual update check cooldown active; retry in {}s",
                retry_after_ms.div_ceil(1000)
            ),
        ),
        UpdaterError::NotFound(msg) => {
            ApiError::owned(StatusCode::NOT_FOUND, "release_not_found", msg)
        }
        UpdaterError::InvalidConfig(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        UpdaterError::Version(VersionError::InvalidPagination(msg)) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_pagination", msg)
        }
        UpdaterError::Version(ve) => ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_version",
            ve.to_string(),
        ),
        UpdaterError::UnsafeUrl(msg) => ApiError::owned(StatusCode::BAD_GATEWAY, "unsafe_url", msg),
        UpdaterError::HttpStatus { status, message } => ApiError::owned(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            format!("HTTP {status}: {message}"),
        ),
        other => ApiError::owned(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            other.to_string(),
        ),
    }
}

fn rate_limit_json(info: Option<&RateLimitInfo>, now_ms: i64) -> Value {
    let Some(rl) = info else {
        return Value::Null;
    };
    let now_secs = (now_ms.max(0) as u64) / 1000;
    json!({
        "status": rl.status,
        "remaining": rl.remaining,
        "reset_at_secs": rl.reset_at_secs,
        "retry_after_secs": rl.effective_retry_after_secs(now_secs),
        "message": rl.message,
    })
}

fn parse_bool_query(raw: Option<&str>, field: &str) -> Result<bool, ApiError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_param",
            format!("query parameter '{field}' must be true or false"),
        )),
    }
}

fn parse_u32_query(raw: Option<&str>, default: u32, field: &str) -> Result<u32, ApiError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    val.parse::<u32>().map_err(|_| {
        ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_pagination",
            format!("query parameter '{field}' must be a positive integer"),
        )
    })
}

fn validate_diff_tag(raw: &str) -> Result<String, ApiError> {
    if raw.len() > 128
        || raw == "."
        || raw == ".."
        || raw.contains('/')
        || raw.contains('\\')
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_version",
            "query parameter 'to' must be a valid release tag",
        ));
    }
    Ok(raw.to_string())
}

fn canonical_or_trimmed_tag(raw: &str) -> String {
    match normalize_tag(raw) {
        Ok(tag) => tag,
        Err(_) => raw.trim().to_string(),
    }
}

fn push_warning(list: &mut Vec<&'static str>, warning: &'static str) {
    if !list.contains(&warning) {
        list.push(warning);
    }
}
