#!/bin/sh
set -eu

REPO="five-zombie/mcp-stio"
RAW_HOST="raw.githubusercontent.com"
INDEX_BRANCH="release-index"
INDEX_URL="https://${RAW_HOST}/${REPO}/${INDEX_BRANCH}/releases.json"
ATOM_URL="https://github.com/${REPO}/releases.atom"
DL_BASE="https://github.com/${REPO}/releases/download"
USER_AGENT="mcp-studio-installer/1.0"
FETCH_STATUS=""
INDEX_FILE=""
LIST_SOURCE="direct"

VERSION="${MCP_STUDIO_VERSION:-}"
METHOD="${MCP_STUDIO_METHOD:-}"
INSTALL_DIR="${MCP_STUDIO_INSTALL_DIR:-/usr/local/bin}"
PREFIX_SET=0
ASSUME_YES=0
STABLE_ONLY=0
DRY_RUN=0
TMP_DIR=""

if [ -n "${MCP_STUDIO_INSTALL_DIR:-}" ]; then
    PREFIX_SET=1
fi

usage() {
    cat <<'EOF'
Usage: install.sh [options]

Detect your OS/architecture, choose a GitHub Release version of mcp-studio,
verify its SHA-256 checksum, and install it.

Options:
  --version TAG     Install a specific release tag (e.g. v0.3.5-pre, v0.3.0)
  --method METHOD   Package method on Debian/Ubuntu: deb | tar
  --prefix DIR      Install directory for tar.gz binary (default: /usr/local/bin;
                    e.g. "$HOME/.local/bin" for non-root installs)
  --stable-only     List/select only stable (non-prerelease) releases
  --yes             Non-interactive mode (picks latest matching release & default method)
  --dry-run         Resolve platform, version, and asset URLs without installing
  -h, --help        Show this help

Environment variables:
  MCP_STUDIO_VERSION      Same as --version
  MCP_STUDIO_METHOD       Same as --method
  MCP_STUDIO_INSTALL_DIR  Same as --prefix

Examples:
  sh scripts/install.sh
  sh scripts/install.sh --version v0.3.5-pre
  sh scripts/install.sh --yes --method tar --prefix "$HOME/.local/bin"
EOF
}

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

cleanup() {
    if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
        rm -rf "${TMP_DIR}"
    fi
}

# In `curl | sh`, stdin carries the script itself, so interactive prompts must
# probe and read /dev/tty directly (which can exist yet fail to open without a TTY).
has_tty() {
    ( : < /dev/tty ) 2>/dev/null
}

curl_fetch() {
    URL="$1"
    OUT="$2"
    ACCEPT="${3:-*/*}"
    FETCH_STATUS=""
    HTTP_CODE="$(curl --proto '=https' --tlsv1.2 -sSL \
        -A "${USER_AGENT}" \
        -H "Accept: ${ACCEPT}" \
        -o "${OUT}" \
        -w '%{http_code}' \
        "${URL}")" || {
        FETCH_STATUS="network"
        return 1
    }
    if [ "${HTTP_CODE}" = "200" ]; then
        FETCH_STATUS="200"
        return 0
    fi
    FETCH_STATUS="${HTTP_CODE}"
    return 1
}

describe_fetch_error() {
    LABEL="$1"
    FILE_PATH="$2"
    if [ "${FETCH_STATUS}" = "network" ]; then
        err "failed to fetch ${LABEL} (network or TLS error)"
    fi
    DETAIL=""
    if [ -s "${FILE_PATH}" ]; then
        DETAIL="$(python3 - "${FILE_PATH}" <<'PY'
import sys

with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    text = fh.read(512).strip()

if not text or "<html" in text.lower() or "<!doctype" in text.lower():
    sys.exit(0)
first_line = " ".join(text.splitlines()[0].split())
print(first_line[:160])
PY
)"
    fi
    if [ -n "${DETAIL}" ]; then
        err "failed to fetch ${LABEL} (HTTP ${FETCH_STATUS}: ${DETAIL})"
    fi
    err "failed to fetch ${LABEL} (HTTP ${FETCH_STATUS})"
}

validate_tag() {
    TAG="$1"
    case "${TAG}" in
        ""|*..*|*[!A-Za-z0-9._-]*)
            err "invalid release tag '${TAG}' (allowed: A-Z, a-z, 0-9, '.', '_', '-', no '..')"
            ;;
    esac
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                [ "$#" -ge 2 ] || err "--version requires a tag value"
                VERSION="$2"
                shift 2
                ;;
            --method)
                [ "$#" -ge 2 ] || err "--method requires deb or tar"
                METHOD="$2"
                shift 2
                ;;
            --prefix)
                [ "$#" -ge 2 ] || err "--prefix requires a directory path"
                INSTALL_DIR="$2"
                PREFIX_SET=1
                shift 2
                ;;
            --stable-only)
                STABLE_ONLY=1
                shift
                ;;
            --yes)
                ASSUME_YES=1
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                err "unknown option: $1 (use --help)"
                ;;
        esac
    done

    if [ -n "${VERSION}" ]; then
        validate_tag "${VERSION}"
    fi

    if [ -n "${METHOD}" ]; then
        case "${METHOD}" in
            deb|tar) ;;
            *) err "invalid --method '${METHOD}' (expected deb or tar)" ;;
        esac
    fi

    if [ "${PREFIX_SET}" = "1" ] && [ "${METHOD}" = "deb" ]; then
        err "--prefix cannot be combined with --method deb (.deb always installs to /usr/bin/mcp-studio)"
    fi
}

detect_platform() {
    RAW_OS="$(uname -s)"
    RAW_ARCH="$(uname -m)"

    case "${RAW_OS}" in
        Linux)
            OS="linux"
            ;;
        Darwin)
            OS="macos"
            ;;
        MINGW*|MSYS*|CYGWIN*)
            err "Windows shell detected. Download mcp-studio-windows-amd64.exe or .zip from https://github.com/${REPO}/releases"
            ;;
        *)
            err "unsupported OS: ${RAW_OS}"
            ;;
    esac

    case "${RAW_ARCH}" in
        x86_64|amd64)
            ARCH="amd64"
            TRIPLE_ARCH="x86_64"
            ;;
        aarch64|arm64)
            ARCH="arm64"
            TRIPLE_ARCH="aarch64"
            ;;
        *)
            err "unsupported architecture: ${RAW_ARCH}"
            ;;
    esac

    IS_DEBIAN=0
    if [ "${OS}" = "linux" ] && [ -f /etc/debian_version ]; then
        if command -v dpkg >/dev/null 2>&1; then
            IS_DEBIAN=1
        fi
    fi

    say "Detected platform: ${OS}/${ARCH} (debian_like=${IS_DEBIAN})"
    if [ "${OS}" = "macos" ]; then
        say "Note: macOS builds were retired starting with v0.3.5-pre; only older releases provide macOS archives."
    fi
}

parse_releases_index() {
    JSON_FILE="$1"
    python3 - "${JSON_FILE}" "${STABLE_ONLY}" <<'PY'
import json
import re
import sys

json_path, stable_only_flag = sys.argv[1:3]
stable_only = stable_only_flag == "1"
tag_re = re.compile(r"^[A-Za-z0-9._-]+$")

try:
    with open(json_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except (OSError, json.JSONDecodeError) as exc:
    sys.exit(f"error: failed to parse releases.json: {exc}")

if not isinstance(data, dict):
    sys.exit("error: unexpected releases.json format (expected JSON object)")

if data.get("schema_version") != 1:
    sys.exit(f"error: unsupported releases.json schema_version: {data.get('schema_version')!r} (expected 1)")

releases = data.get("releases")
if not isinstance(releases, list):
    sys.exit("error: releases.json missing 'releases' array")

seen = set()
for rel in releases:
    if not isinstance(rel, dict) or rel.get("draft"):
        continue
    tag = rel.get("tag_name")
    if not isinstance(tag, str):
        continue
    tag = tag.strip()
    if not tag or ".." in tag or not tag_re.match(tag) or tag in seen:
        continue
    seen.add(tag)

    pre = bool(rel.get("prerelease"))
    if stable_only and pre:
        continue

    kind = "prerelease" if pre else "stable"
    pub = rel.get("published_at") or rel.get("created_at") or ""
    date = pub[:10] if isinstance(pub, str) and len(pub) >= 10 else "unknown"
    print(f"{tag}\t{kind}\t{date}")
PY
}

parse_releases_atom() {
    ATOM_FILE="$1"
    python3 - "${ATOM_FILE}" "${REPO}" "${STABLE_ONLY}" <<'PY'
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET

atom_path, repo, stable_only_flag = sys.argv[1:4]
stable_only = stable_only_flag == "1"

with open(atom_path, "r", encoding="utf-8") as fh:
    raw_xml = fh.read()

upper_xml = raw_xml.upper()
if "<!DOCTYPE" in upper_xml or "<!ENTITY" in upper_xml:
    sys.exit("error: refusing Atom feed containing DOCTYPE or ENTITY declarations")

try:
    root = ET.fromstring(raw_xml)
except ET.ParseError as exc:
    sys.exit(f"error: failed to parse releases.atom XML: {exc}")

ATOM_NS = "{http://www.w3.org/2005/Atom}"
expected_prefix = f"/{repo}/releases/tag/"
tag_re = re.compile(r"^[A-Za-z0-9._-]+$")
prerelease_re = re.compile(r"-(?:pre|prerelease|alpha|beta|rc)(?:[._-]|$|\d)")
repo_id_re = re.compile(r"/Repository/[0-9]+/([^/]+)$")


def is_valid_tag(candidate):
    return bool(candidate) and ".." not in candidate and bool(tag_re.match(candidate))


def is_prerelease(tag_value, title_text):
    tag_lc = tag_value.lower()
    if tag_lc == "prerelease" or tag_lc.startswith("prerelease-"):
        return True
    if prerelease_re.search(tag_lc):
        return True
    return "(prerelease)" in title_text.lower()


def extract_tag(entry):
    for link in entry.findall(f"{ATOM_NS}link"):
        href = link.attrib.get("href", "")
        parsed = urllib.parse.urlparse(href)
        if parsed.scheme == "https" and parsed.netloc == "github.com" and parsed.path.startswith(expected_prefix):
            raw_tag = urllib.parse.unquote(parsed.path[len(expected_prefix):])
            if is_valid_tag(raw_tag):
                return raw_tag

    entry_id = (entry.findtext(f"{ATOM_NS}id") or "").strip()
    match = repo_id_re.search(entry_id)
    if match:
        raw_tag = match.group(1)
        if is_valid_tag(raw_tag):
            return raw_tag

    return ""


seen = set()
entries = root.findall(f"{ATOM_NS}entry")
for entry in entries:
    tag = extract_tag(entry)
    if not tag or tag in seen:
        continue
    seen.add(tag)

    title_text = (entry.findtext(f"{ATOM_NS}title") or "").strip()
    pre = is_prerelease(tag, title_text)
    if stable_only and pre:
        continue

    kind = "prerelease" if pre else "stable"
    updated = (entry.findtext(f"{ATOM_NS}updated") or entry.findtext(f"{ATOM_NS}published") or "").strip()
    date = updated[:10] if len(updated) >= 10 else "unknown"
    print(f"{tag}\t{kind}\t{date}")
PY
}

select_version() {
    if [ -n "${VERSION}" ]; then
        return 0
    fi

    LIST_FILE="${TMP_DIR}/releases.tsv"
    RAW_INDEX_PATH="${TMP_DIR}/releases.json"
    if curl_fetch "${INDEX_URL}" "${RAW_INDEX_PATH}" "application/json,*/*;q=0.8"; then
        INDEX_FILE="${RAW_INDEX_PATH}"
        LIST_SOURCE="releases.json"
        parse_releases_index "${INDEX_FILE}" > "${LIST_FILE}"
        [ -s "${LIST_FILE}" ] || err "no matching releases found in ${INDEX_URL}"
    elif [ "${FETCH_STATUS}" = "404" ]; then
        say "Note: release-index releases.json not found (HTTP 404); falling back to releases.atom."
        ATOM_FILE="${TMP_DIR}/releases.atom"
        if ! curl_fetch "${ATOM_URL}" "${ATOM_FILE}" "application/atom+xml,application/xml,text/xml;q=0.9,*/*;q=0.8"; then
            describe_fetch_error "releases feed (${ATOM_URL})" "${ATOM_FILE}"
        fi
        LIST_SOURCE="releases.atom"
        parse_releases_atom "${ATOM_FILE}" > "${LIST_FILE}"
        [ -s "${LIST_FILE}" ] || err "no matching releases found in ${ATOM_URL}"
    else
        describe_fetch_error "releases index (${INDEX_URL})" "${RAW_INDEX_PATH}"
    fi

    if [ "${ASSUME_YES}" = "1" ] || ! has_tty; then
        VERSION="$(awk -F '\t' 'NR == 1 { print $1 }' "${LIST_FILE}")"
        validate_tag "${VERSION}"
        say "Non-interactive mode: selecting latest matching release ${VERSION} (via ${LIST_SOURCE})"
        return 0
    fi

    say ""
    say "Available releases for ${REPO} (via ${LIST_SOURCE}):"
    awk -F '\t' '{ printf "  [%d] %-16s (%s, %s)\n", NR, $1, $2, $3 }' "${LIST_FILE}"
    TOTAL_COUNT="$(wc -l < "${LIST_FILE}" | tr -d ' ')"

    while :; do
        printf 'Select version [1-%s] (default: 1): ' "${TOTAL_COUNT}" > /dev/tty
        IFS= read -r CHOICE < /dev/tty || err "aborted while reading version choice"
        CHOICE="${CHOICE:-1}"
        case "${CHOICE}" in
            ""|*[!0-9]*)
                say "Please enter a number between 1 and ${TOTAL_COUNT}."
                ;;
            *)
                if [ "${CHOICE}" -ge 1 ] && [ "${CHOICE}" -le "${TOTAL_COUNT}" ]; then
                    VERSION="$(awk -F '\t' -v n="${CHOICE}" 'NR == n { print $1 }' "${LIST_FILE}")"
                    validate_tag "${VERSION}"
                    break
                fi
                say "Please enter a number between 1 and ${TOTAL_COUNT}."
                ;;
        esac
    done
}

choose_method() {
    if [ -z "${METHOD}" ]; then
        if [ "${PREFIX_SET}" = "1" ]; then
            METHOD="tar"
        elif [ "${IS_DEBIAN}" = "1" ]; then
            if [ "${ASSUME_YES}" = "1" ] || ! has_tty; then
                METHOD="deb"
            else
                printf 'Install method on Debian/Ubuntu: [1] .deb (recommended)  [2] tar.gz (default: 1): ' > /dev/tty
                IFS= read -r M_CHOICE < /dev/tty || err "aborted while reading install method"
                case "${M_CHOICE:-1}" in
                    ""|1) METHOD="deb" ;;
                    2) METHOD="tar" ;;
                    *)
                        err "invalid install method choice '${M_CHOICE}' (expected 1 or 2)"
                        ;;
                esac
            fi
        else
            METHOD="tar"
        fi
    fi

    if [ "${METHOD}" = "deb" ] && [ "${IS_DEBIAN}" != "1" ]; then
        err "--method deb requires a Debian/Ubuntu system with dpkg installed"
    fi
}

resolve_assets() {
    SUMS_FILE="${TMP_DIR}/SHA256SUMS.txt"
    SUMS_URL="${DL_BASE}/${VERSION}/SHA256SUMS.txt"

    if ! curl_fetch "${SUMS_URL}" "${SUMS_FILE}" "text/plain,*/*;q=0.8"; then
        describe_fetch_error "SHA256SUMS.txt for release '${VERSION}' (${SUMS_URL})" "${SUMS_FILE}"
    fi

    ASSET_INFO="$(python3 - "${SUMS_FILE}" "${VERSION}" "${OS}" "${ARCH}" "${TRIPLE_ARCH}" "${METHOD}" "${DL_BASE}" "${INDEX_FILE}" <<'PY'
import json
import re
import sys

sums_path, tag, os_name, arch, triple_arch, method, dl_base, index_path = sys.argv[1:9]
name_re = re.compile(r"^[A-Za-z0-9._~-]+$")


def strip_prefix(text, prefix):
    return text[len(prefix):] if text.startswith(prefix) else text


def is_safe_asset_name(name):
    return bool(name) and ".." not in name and bool(name_re.match(name))


entries = {}
with open(sums_path, "r", encoding="utf-8") as fh:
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
        digest_lc = digest.lower()
        if len(digest_lc) != 64 or any(c not in "0123456789abcdef" for c in digest_lc):
            sys.exit(f"error: invalid SHA-256 format for {name} in SHA256SUMS.txt")
        if name in entries and entries[name] != digest_lc:
            sys.exit(f"error: conflicting checksum entries found for {name}")
        entries[name] = digest_lc

if not entries:
    sys.exit(f"error: SHA256SUMS.txt for release {tag} contains no valid checksum entries")

candidates = []
if method == "deb":
    raw = strip_prefix(tag, "v")
    raw = strip_prefix(raw, "release-")
    raw = strip_prefix(raw, "prerelease-")
    raw = strip_prefix(raw, "v")
    ver_tilde = raw.replace("-", "~")
    ver_dot = ver_tilde.replace("~", ".")
    candidates = [
        f"mcp-studio_{ver_tilde}_{arch}.deb",
        f"mcp-studio_{ver_dot}_{arch}.deb",
    ]
    for name in sorted(entries):
        if name.startswith("mcp-studio_") and name.endswith(f"_{arch}.deb") and name not in candidates:
            candidates.append(name)
else:
    if os_name == "linux":
        candidates = [
            f"mcp-studio-linux-{arch}.tar.gz",
            f"mcp-studio-{triple_arch}-unknown-linux-gnu.tar.gz",
        ]
    elif os_name == "macos":
        candidates = [
            f"mcp-studio-macos-{arch}.tar.gz",
            f"mcp-studio-{triple_arch}-apple-darwin.tar.gz",
        ]

sums_entry = next((c for c in candidates if c in entries), None)
if not sums_entry:
    sys.exit(f"error: no compatible {method} asset for {os_name}/{arch} in {tag} SHA256SUMS.txt")

# GitHub Releases normalizes '~' in uploaded .deb filenames to '.'.
download_name = sums_entry.replace("~", ".") if method == "deb" else sums_entry
if not is_safe_asset_name(download_name):
    sys.exit(f"error: unsafe resolved download filename: {download_name}")

expected_sha = entries[sums_entry]
if index_path:
    with open(index_path, "r", encoding="utf-8") as fh:
        idx_data = json.load(fh)
    rel = next((r for r in idx_data.get("releases", []) if isinstance(r, dict) and r.get("tag_name") == tag), None)
    if rel:
        for item in rel.get("assets") or []:
            if not isinstance(item, dict):
                continue
            item_name = item.get("name")
            item_sha = item.get("sha256")
            if item_name in (download_name, sums_entry) and isinstance(item_sha, str) and item_sha:
                if item_sha.lower() != expected_sha:
                    sys.exit(
                        f"error: SHA-256 mismatch between releases.json and SHA256SUMS.txt for {item_name}"
                    )

asset_url = f"{dl_base}/{tag}/{download_name}"
print(f"{download_name}\t{sums_entry}\t{asset_url}\t{expected_sha}")
PY
)" || exit 1

    ASSET_NAME="$(printf '%s' "${ASSET_INFO}" | cut -f1)"
    SUMS_ENTRY="$(printf '%s' "${ASSET_INFO}" | cut -f2)"
    ASSET_URL="$(printf '%s' "${ASSET_INFO}" | cut -f3)"
    EXPECTED_HASH="$(printf '%s' "${ASSET_INFO}" | cut -f4)"
}

verify_sha256() {
    FILE_PATH="$1"
    TARGET_NAME="$2"
    EXPECTED_DIGEST="$3"

    case "${EXPECTED_DIGEST}" in
        ""|*[!0-9a-f]*)
            err "invalid expected SHA-256 digest for ${TARGET_NAME}"
            ;;
    esac
    [ "${#EXPECTED_DIGEST}" -eq 64 ] || err "invalid expected SHA-256 digest length for ${TARGET_NAME}"

    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL_HASH="$(sha256sum "${FILE_PATH}" | awk '{ print tolower($1) }')"
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL_HASH="$(shasum -a 256 "${FILE_PATH}" | awk '{ print tolower($1) }')"
    else
        err "sha256sum or shasum is required to verify SHA-256 checksums"
    fi

    if [ "${ACTUAL_HASH}" != "${EXPECTED_DIGEST}" ]; then
        err "SHA-256 mismatch for ${TARGET_NAME} (expected ${EXPECTED_DIGEST}, got ${ACTUAL_HASH})"
    fi
    say "Checksum verified (SHA-256 OK)."
}

extract_binary_safe() {
    ARCHIVE_PATH="$1"
    OUT_BIN="$2"
    python3 - "${ARCHIVE_PATH}" "${OUT_BIN}" <<'PY'
import os
import posixpath
import shutil
import sys
import tarfile

archive_path, out_bin = sys.argv[1:3]

found_member = None
with tarfile.open(archive_path, "r:gz") as tf:
    for member in tf.getmembers():
        if member.name.startswith("/") or ".." in member.name.split("/"):
            sys.exit(f"error: unsafe path in archive: {member.name}")
        norm = posixpath.normpath(member.name)
        if norm == "mcp-studio":
            if not member.isfile():
                sys.exit("error: archive entry 'mcp-studio' is not a regular file")
            if found_member is not None:
                sys.exit("error: duplicate 'mcp-studio' entries in archive")
            found_member = member

    if found_member is None:
        sys.exit("error: archive does not contain a top-level 'mcp-studio' binary")

    src = tf.extractfile(found_member)
    if src is None:
        sys.exit("error: unable to extract 'mcp-studio' from archive")
    with src, open(out_bin, "wb") as dst:
        shutil.copyfileobj(src, dst)

os.chmod(out_bin, 0o755)
PY
}

install_release() {
    if [ "${DRY_RUN}" = "1" ]; then
        say ""
        say "Dry run summary:"
        say "  Source:    ${LIST_SOURCE}"
        say "  Release:   ${VERSION}"
        say "  Method:    ${METHOD}"
        say "  Asset:     ${ASSET_NAME}"
        say "  Asset URL: ${ASSET_URL}"
        say "  Sums URL:  ${SUMS_URL}"
        if [ "${METHOD}" = "deb" ]; then
            say "  Target:    /usr/bin/mcp-studio (via apt-get/dpkg)"
        else
            say "  Target:    ${INSTALL_DIR}/mcp-studio"
        fi
        return 0
    fi

    DEST_FILE="${TMP_DIR}/${ASSET_NAME}"

    say "Downloading ${ASSET_NAME} (${VERSION})..."
    if ! curl_fetch "${ASSET_URL}" "${DEST_FILE}" "application/octet-stream,*/*;q=0.8"; then
        if [ "${FETCH_STATUS}" = "404" ] && [ "${SUMS_ENTRY}" != "${ASSET_NAME}" ]; then
            ALT_URL="${DL_BASE}/${VERSION}/${SUMS_ENTRY}"
            if ! curl_fetch "${ALT_URL}" "${DEST_FILE}" "application/octet-stream,*/*;q=0.8"; then
                describe_fetch_error "${SUMS_ENTRY} (${ALT_URL})" "${DEST_FILE}"
            fi
        else
            describe_fetch_error "${ASSET_NAME} (${ASSET_URL})" "${DEST_FILE}"
        fi
    fi

    verify_sha256 "${DEST_FILE}" "${ASSET_NAME}" "${EXPECTED_HASH}"

    if [ "${METHOD}" = "deb" ]; then
        # Make temp dir/file readable so apt's unprivileged _apt user does not warn or fail.
        chmod 0755 "${TMP_DIR}"
        chmod 0644 "${DEST_FILE}"
        if [ "$(id -u)" -eq 0 ]; then
            if command -v apt-get >/dev/null 2>&1; then
                apt-get install -y "${DEST_FILE}"
            else
                dpkg -i "${DEST_FILE}"
            fi
        else
            need_cmd sudo
            if command -v apt-get >/dev/null 2>&1; then
                sudo apt-get install -y "${DEST_FILE}"
            else
                sudo dpkg -i "${DEST_FILE}"
            fi
        fi
        INSTALLED_BIN="/usr/bin/mcp-studio"
    else
        EXTRACTED_BIN="${TMP_DIR}/mcp-studio"
        extract_binary_safe "${DEST_FILE}" "${EXTRACTED_BIN}"

        # Check nearest existing ancestor so e.g. a not-yet-created ~/.local/bin
        # is created as the current user instead of root via sudo.
        CHECK_DIR="${INSTALL_DIR}"
        while [ ! -e "${CHECK_DIR}" ] && [ "${CHECK_DIR}" != "/" ]; do
            CHECK_DIR="$(dirname "${CHECK_DIR}")"
        done
        if [ "$(id -u)" -eq 0 ] || { [ -d "${CHECK_DIR}" ] && [ -w "${CHECK_DIR}" ]; }; then
            mkdir -p "${INSTALL_DIR}"
            install -m 0755 "${EXTRACTED_BIN}" "${INSTALL_DIR}/mcp-studio"
        else
            need_cmd sudo
            sudo mkdir -p "${INSTALL_DIR}"
            sudo install -m 0755 "${EXTRACTED_BIN}" "${INSTALL_DIR}/mcp-studio"
        fi
        INSTALLED_BIN="${INSTALL_DIR}/mcp-studio"
    fi

    [ -x "${INSTALLED_BIN}" ] || err "installed binary not found or not executable: ${INSTALLED_BIN}"
    "${INSTALLED_BIN}" --help >/dev/null 2>&1 || err "installed binary failed smoke check: ${INSTALLED_BIN} --help"

    say ""
    say "Installed mcp-studio ${VERSION} at ${INSTALLED_BIN}."
    if [ "${METHOD}" = "tar" ]; then
        case ":${PATH}:" in
            *":${INSTALL_DIR}:"*) ;;
            *)
                say "Note: ${INSTALL_DIR} is not currently in PATH. Add it with:"
                say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
                ;;
        esac
    fi
    if [ "${OS}" = "linux" ]; then
        say "Next step: run 'mcp-studio --trusted-dir /path/to/projects' (or add --install-service for systemd --user autostart)."
    else
        say "Next step: run 'mcp-studio --trusted-dir /path/to/projects'."
    fi
}

main() {
    parse_args "$@"
    need_cmd curl
    need_cmd python3
    need_cmd uname
    need_cmd mktemp
    need_cmd awk
    need_cmd cut
    need_cmd tr
    need_cmd wc
    need_cmd dirname
    need_cmd id
    need_cmd install

    umask 077
    TMP_DIR="$(mktemp -d)"
    trap cleanup EXIT INT TERM

    detect_platform
    select_version
    choose_method
    resolve_assets
    install_release
}

main "$@"
