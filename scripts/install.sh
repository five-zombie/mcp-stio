#!/bin/sh
set -eu

REPO="five-zombie/mcp-stio"
API_BASE="https://api.github.com/repos/${REPO}"
DL_BASE="https://github.com/${REPO}/releases/download"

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
  GITHUB_TOKEN            Optional GitHub token to raise API rate limits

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

curl_api() {
    URL="$1"
    OUT="$2"
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        curl --proto '=https' --tlsv1.2 -fsSL \
            -H "Accept: application/vnd.github+json" \
            -H "Authorization: Bearer ${GITHUB_TOKEN}" \
            -o "${OUT}" "${URL}"
    else
        curl --proto '=https' --tlsv1.2 -fsSL \
            -H "Accept: application/vnd.github+json" \
            -o "${OUT}" "${URL}"
    fi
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

parse_releases_list() {
    JSON_FILE="$1"
    python3 - "${JSON_FILE}" "${STABLE_ONLY}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    releases = json.load(fh)
stable_only = sys.argv[2] == "1"

if not isinstance(releases, list):
    sys.exit("error: unexpected GitHub Releases API response (expected list)")

for rel in releases:
    if not isinstance(rel, dict) or rel.get("draft"):
        continue
    if stable_only and rel.get("prerelease"):
        continue
    tag = rel.get("tag_name")
    if not isinstance(tag, str) or not tag:
        continue
    kind = "prerelease" if rel.get("prerelease") else "stable"
    pub = rel.get("published_at")
    date = pub[:10] if isinstance(pub, str) else "unknown"
    print(f"{tag}\t{kind}\t{date}")
PY
}

select_version() {
    if [ -n "${VERSION}" ]; then
        SINGLE_JSON="${TMP_DIR}/release-tag.json"
        if ! curl_api "${API_BASE}/releases/tags/${VERSION}" "${SINGLE_JSON}"; then
            err "failed to fetch release '${VERSION}' from GitHub API (check tag name, network, or rate limit / GITHUB_TOKEN)"
        fi
        RELEASE_JSON="${SINGLE_JSON}"
        return 0
    fi

    RELEASES_JSON="${TMP_DIR}/releases.json"
    if ! curl_api "${API_BASE}/releases?per_page=30" "${RELEASES_JSON}"; then
        err "failed to list releases from GitHub API (check network or set GITHUB_TOKEN if rate-limited)"
    fi

    LIST_FILE="${TMP_DIR}/releases.tsv"
    parse_releases_list "${RELEASES_JSON}" > "${LIST_FILE}"
    [ -s "${LIST_FILE}" ] || err "no matching releases found in ${REPO}"

    if [ "${ASSUME_YES}" = "1" ] || ! has_tty; then
        VERSION="$(awk -F '\t' 'NR == 1 { print $1 }' "${LIST_FILE}")"
        validate_tag "${VERSION}"
        say "Non-interactive mode: selecting latest matching release ${VERSION}"
        RELEASE_JSON="${RELEASES_JSON}"
        return 0
    fi

    say ""
    say "Available releases for ${REPO}:"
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

    RELEASE_JSON="${RELEASES_JSON}"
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
    ASSET_INFO="$(python3 - "${RELEASE_JSON}" "${VERSION}" "${OS}" "${ARCH}" "${TRIPLE_ARCH}" "${METHOD}" "${DL_BASE}" <<'PY'
import json
import sys

json_path, tag, os_name, arch, triple_arch, method, dl_base = sys.argv[1:8]


def strip_prefix(text, prefix):
    return text[len(prefix):] if text.startswith(prefix) else text


def safe_asset_name(name):
    return (
        isinstance(name, str)
        and bool(name)
        and "/" not in name
        and "\\" not in name
        and ".." not in name
        and "\t" not in name
        and "\n" not in name
    )


with open(json_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

if isinstance(data, dict):
    rel = data
elif isinstance(data, list):
    rel = next((r for r in data if isinstance(r, dict) and r.get("tag_name") == tag), None)
else:
    sys.exit("error: unexpected release metadata format")

if not rel:
    sys.exit(f"error: release metadata not found for {tag}")

if rel.get("draft"):
    sys.exit(f"error: refusing to install draft release {tag}")

expected_url_prefix = f"{dl_base}/{rel.get('tag_name', tag)}/"
assets = {}
for item in rel.get("assets", []):
    if not isinstance(item, dict):
        continue
    name = item.get("name")
    url = item.get("browser_download_url")
    if safe_asset_name(name) and isinstance(url, str) and url.startswith(expected_url_prefix):
        assets[name] = url

candidates = []
if method == "deb":
    raw = strip_prefix(tag, "v")
    raw = strip_prefix(raw, "release-")
    raw = strip_prefix(raw, "prerelease-")
    raw = strip_prefix(raw, "v")
    ver_tilde = raw.replace("-", "~")
    # GitHub Releases normalizes '~' in uploaded .deb filenames to '.'.
    ver_dot = ver_tilde.replace("~", ".")
    candidates = [
        f"mcp-studio_{ver_dot}_{arch}.deb",
        f"mcp-studio_{ver_tilde}_{arch}.deb",
    ]
    for name in sorted(assets):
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

picked = next((c for c in candidates if c in assets), None)
if not picked:
    sys.exit(f"error: no compatible {method} asset for {os_name}/{arch} in release {tag}")

sums_url = assets.get("SHA256SUMS.txt")
if not sums_url:
    sys.exit(f"error: SHA256SUMS.txt missing in release {tag} (refusing unverified install)")

print(f"{picked}\t{assets[picked]}\t{sums_url}")
PY
)" || exit 1

    ASSET_NAME="$(printf '%s' "${ASSET_INFO}" | cut -f1)"
    ASSET_URL="$(printf '%s' "${ASSET_INFO}" | cut -f2)"
    SUMS_URL="$(printf '%s' "${ASSET_INFO}" | cut -f3)"
}

verify_sha256() {
    FILE_PATH="$1"
    SUMS_PATH="$2"
    EXPECTED_ASSET="$3"
    TAG="$4"
    PKG_ARCH="$5"

    EXPECTED_HASH="$(python3 - "${SUMS_PATH}" "${EXPECTED_ASSET}" "${TAG}" "${PKG_ARCH}" <<'PY'
import sys

sums_path, asset_name, tag, arch = sys.argv[1:5]


def strip_prefix(text, prefix):
    return text[len(prefix):] if text.startswith(prefix) else text


accepted = {asset_name}
if asset_name.endswith(".deb"):
    # Match both GitHub's '.' filename and SHA256SUMS.txt's '~' Debian version.
    accepted.add(asset_name.replace(".pre_", "~pre_").replace(".alpha_", "~alpha_").replace(".beta_", "~beta_").replace(".rc_", "~rc_"))
    raw = strip_prefix(tag, "v")
    raw = strip_prefix(raw, "release-")
    raw = strip_prefix(raw, "prerelease-")
    raw = strip_prefix(raw, "v")
    ver_tilde = raw.replace("-", "~")
    accepted.add(f"mcp-studio_{ver_tilde}_{arch}.deb")
    accepted.add(f"mcp-studio_{ver_tilde.replace('~', '.')}_{arch}.deb")

matches = []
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
        if name in accepted:
            digest_lc = digest.lower()
            if len(digest_lc) != 64 or any(c not in "0123456789abcdef" for c in digest_lc):
                sys.exit(f"error: invalid SHA-256 format for {name}")
            matches.append(digest_lc)

if not matches:
    sys.exit(f"error: checksum entry missing for {asset_name}")
if len(set(matches)) > 1:
    sys.exit(f"error: conflicting checksum entries found for {asset_name}")

print(matches[0])
PY
)" || exit 1

    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL_HASH="$(sha256sum "${FILE_PATH}" | awk '{ print tolower($1) }')"
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL_HASH="$(shasum -a 256 "${FILE_PATH}" | awk '{ print tolower($1) }')"
    else
        err "sha256sum or shasum is required to verify SHA-256 checksums"
    fi

    if [ "${ACTUAL_HASH}" != "${EXPECTED_HASH}" ]; then
        err "SHA-256 mismatch for ${EXPECTED_ASSET} (expected ${EXPECTED_HASH}, got ${ACTUAL_HASH})"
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
    SUMS_FILE="${TMP_DIR}/SHA256SUMS.txt"

    say "Downloading ${ASSET_NAME} (${VERSION})..."
    curl --proto '=https' --tlsv1.2 -fsSL -o "${DEST_FILE}" "${ASSET_URL}"
    curl --proto '=https' --tlsv1.2 -fsSL -o "${SUMS_FILE}" "${SUMS_URL}"

    verify_sha256 "${DEST_FILE}" "${SUMS_FILE}" "${ASSET_NAME}" "${VERSION}" "${ARCH}"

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
