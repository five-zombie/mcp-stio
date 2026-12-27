#!/usr/bin/env python3
"""Generate and maintain the static releases.json index for raw.githubusercontent.com.

Subcommands:
  upsert            Add or replace a single release entry from local CI build artifacts.
  from-github-json  Backfill releases.json from a GitHub REST API releases JSON array.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1
TAG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

CONTENT_TYPES = {
    ".tar.gz": "application/gzip",
    ".tgz": "application/gzip",
    ".deb": "application/vnd.debian.binary-package",
    ".zip": "application/zip",
    ".exe": "application/vnd.microsoft.portable-executable",
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json",
}


def fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    sys.exit(1)


def validate_repo(repo: str) -> str:
    cleaned = repo.strip()
    if not REPO_RE.match(cleaned) or ".." in cleaned:
        fail(f"invalid repository slug: {repo!r}")
    return cleaned


def validate_tag(tag: str) -> str:
    cleaned = tag.strip()
    if not cleaned or ".." in cleaned or not TAG_RE.match(cleaned):
        fail(f"invalid release tag: {tag!r}")
    return cleaned


def is_safe_asset_name(name: str) -> bool:
    return bool(name) and ".." not in name and bool(SAFE_NAME_RE.match(name))


def guess_content_type(name: str) -> str:
    lower = name.lower()
    for suffix, ctype in CONTENT_TYPES.items():
        if lower.endswith(suffix):
            return ctype
    return "application/octet-stream"


def normalize_asset_name(raw_name: str) -> str:
    # GitHub Releases normalizes '~' in uploaded .deb filenames to '.'.
    return raw_name.replace("~", ".") if raw_name.lower().endswith(".deb") else raw_name


def parse_sums_file(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    with path.open("r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            digest, name = parts
            name = name.lstrip("*").strip()
            if name.startswith("./"):
                name = name[2:]
            if not is_safe_asset_name(name):
                continue
            if not HEX64_RE.match(digest):
                fail(f"invalid SHA-256 digest for {name!r} in {path}")
            digest_lc = digest.lower()
            if name in sums and sums[name] != digest_lc:
                fail(f"conflicting SHA-256 entries for {name!r} in {path}")
            sums[name] = digest_lc
    return sums


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def lookup_asset_sha256(sums: dict[str, str], raw_name: str, normalized_name: str) -> str | None:
    if raw_name in sums:
        return sums[raw_name]
    if normalized_name in sums:
        return sums[normalized_name]
    if normalized_name.lower().endswith(".deb"):
        for candidate, digest in sums.items():
            if normalize_asset_name(candidate) == normalized_name:
                return digest
    return None


def release_download_url(repo: str, tag: str, asset_name: str) -> str:
    tag_enc = urllib.parse.quote(tag, safe="-._~")
    name_enc = urllib.parse.quote(asset_name, safe="-._~")
    return f"https://github.com/{repo}/releases/download/{tag_enc}/{name_enc}"


def release_html_url(repo: str, tag: str) -> str:
    tag_enc = urllib.parse.quote(tag, safe="-._~")
    return f"https://github.com/{repo}/releases/tag/{tag_enc}"


def parse_bool(value: str) -> bool:
    lower = value.strip().lower()
    if lower in ("true", "1", "yes"):
        return True
    if lower in ("false", "0", "no"):
        return False
    fail(f"invalid boolean value: {value!r}")


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_existing_releases(index_path: Path, expected_repo: str) -> list[dict]:
    if not index_path.exists():
        return []
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"failed to read existing index {index_path}: {exc}")
    if not isinstance(data, dict):
        fail(f"existing index {index_path} must be a JSON object")
    if data.get("schema_version") != SCHEMA_VERSION:
        fail(
            f"unsupported schema_version {data.get('schema_version')!r} in {index_path} "
            f"(expected {SCHEMA_VERSION})"
        )
    repo = data.get("repo")
    if repo and repo != expected_repo:
        fail(f"index repo mismatch: {repo!r} != {expected_repo!r}")
    releases = data.get("releases")
    if not isinstance(releases, list):
        fail(f"existing index {index_path} missing 'releases' array")
    return [r for r in releases if isinstance(r, dict) and r.get("tag_name")]


def sort_releases(releases: list[dict]) -> list[dict]:
    def sort_key(rel: dict) -> tuple[str, str]:
        published = str(rel.get("published_at") or "")
        tag = str(rel.get("tag_name") or "")
        return (published, tag)

    return sorted(releases, key=sort_key, reverse=True)


def write_index_atomic(index_path: Path, repo: str, releases: list[dict]) -> None:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_utc_iso(),
        "repo": repo,
        "releases": sort_releases(releases),
    }
    encoded = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    index_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".releases.", suffix=".tmp", dir=str(index_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(encoded)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, index_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def cmd_upsert(args: argparse.Namespace) -> None:
    repo = validate_repo(args.repo)
    tag = validate_tag(args.tag)
    prerelease = parse_bool(args.prerelease)
    published_at = args.published_at.strip() if args.published_at else now_utc_iso()
    name = args.name.strip() if args.name else tag

    body = ""
    if args.body_file:
        body_path = Path(args.body_file)
        if body_path.exists():
            body = body_path.read_text(encoding="utf-8").strip()

    sums: dict[str, str] = {}
    if args.sums_file:
        sums_path = Path(args.sums_file)
        if not sums_path.is_file():
            fail(f"SHA256SUMS file not found: {sums_path}")
        sums = parse_sums_file(sums_path)

    artifacts_dir = Path(args.artifacts_dir)
    if not artifacts_dir.is_dir():
        fail(f"artifacts directory not found: {artifacts_dir}")

    assets: list[dict] = []
    seen_names: set[str] = set()
    for entry in sorted(artifacts_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        raw_name = entry.name
        if not is_safe_asset_name(raw_name):
            fail(f"unsafe artifact filename: {raw_name!r}")
        normalized_name = normalize_asset_name(raw_name)
        if normalized_name in seen_names:
            fail(f"duplicate normalized asset name: {normalized_name!r}")
        seen_names.add(normalized_name)

        asset_obj: dict = {
            "name": normalized_name,
            "size": entry.stat().st_size,
            "browser_download_url": release_download_url(repo, tag, normalized_name),
            "content_type": guess_content_type(normalized_name),
        }
        if raw_name != "SHA256SUMS.txt":
            digest = lookup_asset_sha256(sums, raw_name, normalized_name)
            if digest is None:
                digest = sha256_file(entry)
            asset_obj["sha256"] = digest
        assets.append(asset_obj)

    if not assets:
        fail(f"no artifact files found in {artifacts_dir}")

    new_release = {
        "tag_name": tag,
        "name": name,
        "body": body,
        "prerelease": prerelease,
        "draft": False,
        "published_at": published_at,
        "html_url": release_html_url(repo, tag),
        "assets": assets,
    }

    index_path = Path(args.index_file)
    existing = load_existing_releases(index_path, repo)
    updated = [r for r in existing if r.get("tag_name") != tag]
    updated.append(new_release)
    write_index_atomic(index_path, repo, updated)
    print(f"Updated {index_path} with {tag} ({len(updated)} total releases).")


def cmd_from_github_json(args: argparse.Namespace) -> None:
    repo = validate_repo(args.repo)
    input_path = Path(args.input)
    try:
        raw_releases = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"failed to parse GitHub releases JSON {input_path}: {exc}")
    if not isinstance(raw_releases, list):
        fail("expected JSON array from GitHub releases export")

    sums_dir = Path(args.sums_dir) if args.sums_dir else None
    releases: list[dict] = []
    seen_tags: set[str] = set()

    for rel in raw_releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        raw_tag = rel.get("tag_name")
        if not isinstance(raw_tag, str) or not raw_tag.strip():
            continue
        tag = validate_tag(raw_tag)
        if tag in seen_tags:
            continue
        seen_tags.add(tag)

        sums: dict[str, str] = {}
        if sums_dir is not None:
            candidate_sums = sums_dir / tag / "SHA256SUMS.txt"
            if candidate_sums.is_file():
                sums = parse_sums_file(candidate_sums)

        assets: list[dict] = []
        for item in rel.get("assets") or []:
            if not isinstance(item, dict):
                continue
            asset_name = item.get("name")
            if not isinstance(asset_name, str) or not is_safe_asset_name(asset_name):
                continue
            url = item.get("browser_download_url")
            if not isinstance(url, str) or not url.startswith("https://"):
                url = release_download_url(repo, tag, asset_name)
            ctype = item.get("content_type")
            if not isinstance(ctype, str) or not ctype:
                ctype = guess_content_type(asset_name)
            asset_obj: dict = {
                "name": asset_name,
                "size": int(item.get("size") or 0),
                "browser_download_url": url,
                "content_type": ctype,
            }
            if asset_name != "SHA256SUMS.txt":
                digest = lookup_asset_sha256(sums, asset_name, asset_name)
                if digest:
                    asset_obj["sha256"] = digest
            assets.append(asset_obj)

        published_at = str(rel.get("published_at") or rel.get("created_at") or "")
        html_url = str(rel.get("html_url") or release_html_url(repo, tag))
        releases.append(
            {
                "tag_name": tag,
                "name": str(rel.get("name") or tag),
                "body": str(rel.get("body") or ""),
                "prerelease": bool(rel.get("prerelease")),
                "draft": False,
                "published_at": published_at,
                "html_url": html_url,
                "assets": assets,
            }
        )

    if not releases:
        fail("no non-draft releases found in input JSON")

    index_path = Path(args.index_file)
    write_index_atomic(index_path, repo, releases)
    print(f"Wrote {index_path} with {len(releases)} releases.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Maintain static releases.json index.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_upsert = sub.add_parser("upsert", help="Upsert one release from local CI artifacts.")
    p_upsert.add_argument("--index-file", required=True)
    p_upsert.add_argument("--repo", required=True)
    p_upsert.add_argument("--tag", required=True)
    p_upsert.add_argument("--name", default="")
    p_upsert.add_argument("--prerelease", required=True)
    p_upsert.add_argument("--published-at", default="")
    p_upsert.add_argument("--body-file", default="")
    p_upsert.add_argument("--artifacts-dir", required=True)
    p_upsert.add_argument("--sums-file", default="")
    p_upsert.set_defaults(func=cmd_upsert)

    p_import = sub.add_parser(
        "from-github-json", help="Generate releases.json from a GitHub API releases JSON array."
    )
    p_import.add_argument("--index-file", required=True)
    p_import.add_argument("--repo", required=True)
    p_import.add_argument("--input", required=True)
    p_import.add_argument("--sums-dir", default="")
    p_import.set_defaults(func=cmd_from_github_json)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
