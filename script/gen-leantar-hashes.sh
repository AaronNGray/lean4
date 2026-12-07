#!/usr/bin/env bash
set -euo pipefail

# Default values
GITHUB_HOST="github.com"
GITHUB_USER="Kha"
GITHUB_REPO="leangz"
LEANTAR_VERSIONS=("v0.1.22-pre2")
LEANTAR_TARGET_ARCHS=("aarch64" "x86_64")
LEANTAR_TARGET_OSES=("apple-darwin" "unknown-linux-musl" "pc-windows-msvc")
DEFAULT_ARCHIVE_SUFFIX="tar.gz"
WINDOWS_ARCHIVE_SUFFIX="zip"
JSON_OUTPUT_FILE="hashes.json"
QUIET=false
INCLUDE_SRI=false
NO_STDOUT=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Download GitHub release archives (.tar.gz for Unix, .zip for pc-windows-msvc)
with a temporary progress bar, compute their SHA512 hashes, save a nested JSON
object indexed by user/repo/version/arch/os, and print legible vertical
subsections and an erratum.

Options:
  -u, --user <user/org>     GitHub user or organisation (default: ${GITHUB_USER})
  -r, --repo <repo>         GitHub repository name (default: ${GITHUB_REPO})
  -v, --version <version>   Release version tag (default: ${LEANTAR_VERSIONS[0]})
                            Can be specified multiple times.
  -o, --json-out <file>     Output JSON file path (default: ${JSON_OUTPUT_FILE})
  -s, --sri                 Include Nix SRI hashes (sha512-...) in output & JSON
  -q, --quiet               Suppress stderr progress messages and progress bars
      --no-stdout           Suppress vertical subsections and erratum on stdout
  -h, --help                Show this help message and exit

Examples:
  $(basename "$0")
  $(basename "$0") --sri
  $(basename "$0") --quiet --no-stdout -o release-hashes.json
  $(basename "$0") --user my-org --repo my-repo --version v1.0.0 -s
EOF
}

log_info() {
  if [[ "$QUIET" == false ]]; then
    echo "$@" >&2
  fi
}

# Parse command-line arguments
CUSTOM_VERSIONS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -u|--user)
      GITHUB_USER="$2"
      shift 2
      ;;
    -r|--repo)
      GITHUB_REPO="$2"
      shift 2
      ;;
    -v|--version)
      CUSTOM_VERSIONS+=("$2")
      shift 2
      ;;
    -o|--json-out)
      JSON_OUTPUT_FILE="$2"
      shift 2
      ;;
    -s|--sri)
      INCLUDE_SRI=true
      shift
      ;;
    -q|--quiet)
      QUIET=true
      shift
      ;;
    --no-stdout)
      NO_STDOUT=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ ${#CUSTOM_VERSIONS[@]} -gt 0 ]]; then
  LEANTAR_VERSIONS=("${CUSTOM_VERSIONS[@]}")
fi

RELEASE_BASE_URL="https://${GITHUB_HOST}/${GITHUB_USER}/${GITHUB_REPO}/releases/download"

# Determine the available SHA512 command (Linux vs macOS)
if command -v sha512sum >/dev/null 2>&1; then
  SHA512_CMD="sha512sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA512_CMD="shasum -a 512"
else
  echo "Error: Neither sha512sum nor shasum found." >&2
  exit 1
fi

# Helper function to generate Nix SRI hash (sha512-<base64>)
compute_sri_hash() {
  local filepath="$1"
  local hex_hash="$2"

  if command -v nix >/dev/null 2>&1; then
    nix hash file --type sha512 --sri "$filepath"
  elif command -v xxd >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1; then
    local b64
    b64=$(printf '%s' "$hex_hash" | xxd -r -p | base64 | tr -d '\n')
    echo "sha512-${b64}"
  else
    echo "Error: --sri requires 'nix' or 'xxd' + 'base64'." >&2
    exit 1
  fi
}

# Create a temporary directory and clean it up automatically on exit
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

# Configure curl flags and terminal cleanup behavior
IS_TTY=false
if [[ -t 2 ]] && command -v tput >/dev/null 2>&1; then
  IS_TTY=true
fi

CURL_FLAGS=(-f -L)
if [[ "$QUIET" == true || "$IS_TTY" == false ]]; then
  CURL_FLAGS+=(-s)
else
  CURL_FLAGS+=(--progress-bar)
fi

clear_fetch_lines() {
  if [[ "$QUIET" == false && "$IS_TTY" == true ]]; then
    printf "\r\n" >&2
    tput cuu 2 >&2
    tput ed >&2
  fi
}

# Arrays to store fetched results and missing archives
res_versions=()
res_arches=()
res_oses=()
res_targets=()
res_filenames=()
res_urls=()
res_hashes=()
res_sri_hashes=()

missing_versions=()
missing_targets=()
missing_filenames=()
missing_urls=()

# Phase 1: Fetch all archives and compute hashes
for version in "${LEANTAR_VERSIONS[@]}"; do
  for arch in "${LEANTAR_TARGET_ARCHS[@]}"; do
    for os in "${LEANTAR_TARGET_OSES[@]}"; do
      target="${arch}-${os}"

      # Select archive extension based on target OS
      if [[ "$os" == "pc-windows-msvc" ]]; then
        archive_suffix="$WINDOWS_ARCHIVE_SUFFIX"
      else
        archive_suffix="$DEFAULT_ARCHIVE_SUFFIX"
      fi

      filename="leantar-${version}-${target}.${archive_suffix}"
      url="${RELEASE_BASE_URL}/${version}/${filename}"
      filepath="${TMP_DIR}/${filename}"

      log_info "Fetching ${filename}..."

      fetch_ok=0
      curl "${CURL_FLAGS[@]}" "$url" -o "$filepath" || fetch_ok=$?
      clear_fetch_lines

      if [[ $fetch_ok -eq 0 ]]; then
        hash=$($SHA512_CMD "$filepath" | awk '{print $1}')
        sri_hash=""
        if [[ "$INCLUDE_SRI" == true ]]; then
          sri_hash=$(compute_sri_hash "$filepath" "$hash")
        fi

        res_versions+=("$version")
        res_arches+=("$arch")
        res_oses+=("$os")
        res_targets+=("$target")
        res_filenames+=("$filename")
        res_urls+=("$url")
        res_hashes+=("$hash")
        res_sri_hashes+=("$sri_hash")
      else
        missing_versions+=("$version")
        missing_targets+=("$target")
        missing_filenames+=("$filename")
        missing_urls+=("$url")
      fi
    done
  done
done

# Phase 2: Write nested JSON object indexed by USER -> REPO -> VERSION -> ARCH -> OS
{
  echo "{"
  echo "  \"${GITHUB_USER}\": {"
  echo "    \"${GITHUB_REPO}\": {"

  # Collect distinct versions that have at least one valid entry
  valid_versions=()
  for version in "${LEANTAR_VERSIONS[@]}"; do
    for i in "${!res_targets[@]}"; do
      if [[ "${res_versions[$i]}" == "$version" ]]; then
        valid_versions+=("$version")
        break
      fi
    done
  done

  for v_idx in "${!valid_versions[@]}"; do
    version="${valid_versions[$v_idx]}"
    echo "      \"${version}\": {"

    # Collect distinct arches for this version
    valid_arches=()
    for arch in "${LEANTAR_TARGET_ARCHS[@]}"; do
      for i in "${!res_targets[@]}"; do
        if [[ "${res_versions[$i]}" == "$version" && "${res_arches[$i]}" == "$arch" ]]; then
          valid_arches+=("$arch")
          break
        fi
      done
    done

    for a_idx in "${!valid_arches[@]}"; do
      arch="${valid_arches[$a_idx]}"
      echo "        \"${arch}\": {"

      # Collect matching indices for this version + arch
      matching_indices=()
      for i in "${!res_targets[@]}"; do
        if [[ "${res_versions[$i]}" == "$version" && "${res_arches[$i]}" == "$arch" ]]; then
          matching_indices+=("$i")
        fi
      done

      for m_idx in "${!matching_indices[@]}"; do
        i="${matching_indices[$m_idx]}"
        os="${res_oses[$i]}"

        echo "          \"${os}\": {"
        echo "            \"filename\": \"${res_filenames[$i]}\","
        echo "            \"url\": \"${res_urls[$i]}\","
        if [[ "$INCLUDE_SRI" == true ]]; then
          echo "            \"sha512\": \"${res_hashes[$i]}\","
          echo "            \"sha512_sri\": \"${res_sri_hashes[$i]}\""
        else
          echo "            \"sha512\": \"${res_hashes[$i]}\""
        fi

        if [[ $m_idx -lt $((${#matching_indices[@]} - 1)) ]]; then
          echo "          },"
        else
          echo "          }"
        fi
      done

      if [[ $a_idx -lt $((${#valid_arches[@]} - 1)) ]]; then
        echo "        },"
      else
        echo "        }"
      fi
    done

    if [[ $v_idx -lt $((${#valid_versions[@]} - 1)) ]]; then
      echo "      },"
    else
      echo "      }"
    fi
  done

  echo "    }"
  echo "  }"
  echo "}"
} > "$JSON_OUTPUT_FILE"

log_info "Saved JSON results to ${JSON_OUTPUT_FILE}"

# Phase 3: Print vertical subsections and erratum after all fetches complete
if [[ "$NO_STDOUT" == false ]]; then
  for version in "${LEANTAR_VERSIONS[@]}"; do
    echo ""
    echo "============================================================"
    echo "Release: ${GITHUB_USER}/${GITHUB_REPO} (${version})"
    echo "============================================================"

    for i in "${!res_targets[@]}"; do
      if [[ "${res_versions[$i]}" == "$version" ]]; then
        echo ""
        echo "[${res_targets[$i]}]"
        printf "  %-12s %s\n" "Version:"  "${res_versions[$i]}"
        printf "  %-12s %s\n" "Filename:" "${res_filenames[$i]}"
        printf "  %-12s %s\n" "URL:"      "${res_urls[$i]}"
        printf "  %-12s %s\n" "SHA512:"   "${res_hashes[$i]}"
        if [[ "$INCLUDE_SRI" == true ]]; then
          printf "  %-12s %s\n" "Nix SRI:"  "${res_sri_hashes[$i]}"
        fi
      fi
    done
  done

  if [[ ${#missing_targets[@]} -gt 0 ]]; then
    echo ""
    echo "============================================================"
    echo "Erratum: Missing Release Archives (Skipped)"
    echo "============================================================"
    for i in "${!missing_targets[@]}"; do
      echo ""
      echo "[${missing_targets[$i]}]"
      printf "  %-12s %s\n" "Version:"  "${missing_versions[$i]}"
      printf "  %-12s %s\n" "Filename:" "${missing_filenames[$i]}"
      printf "  %-12s %s\n" "URL:"      "${missing_urls[$i]}"
    done
  fi
  echo ""
fi
