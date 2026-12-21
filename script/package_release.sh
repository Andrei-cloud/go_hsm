#!/usr/bin/env bash
# Package self-contained go_hsm release bundles (binary + WASM plugins + default config)
# for Linux, macOS, and Windows, along with SHA-256 checksums.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

VERSION="${VERSION:-}"
PLUGINS_DIR="${PLUGINS_DIR:-./plugins}"
CONFIG_FILE="${CONFIG_FILE:-./internal/config/default_config.yaml}"
OUT_DIR="${OUT_DIR:-./dist}"
TARGETS="${TARGETS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}"

while [ "$#" -gt 0 ]; do
	case "$1" in
		--version)
			VERSION="${2:?missing value for --version}"
			shift 2
			;;
		--plugins-dir)
			PLUGINS_DIR="${2:?missing value for --plugins-dir}"
			shift 2
			;;
		--config-file)
			CONFIG_FILE="${2:?missing value for --config-file}"
			shift 2
			;;
		--out-dir)
			OUT_DIR="${2:?missing value for --out-dir}"
			shift 2
			;;
		--targets)
			TARGETS="${2:?missing value for --targets}"
			shift 2
			;;
		-h|--help)
			cat <<'EOF'
Usage: package_release.sh [options]

Options:
  --version <ver>      Release version/tag (default: git describe --tags --always)
  --plugins-dir <dir>  Directory with compiled *.wasm plugins (default: ./plugins)
  --config-file <file> Default config.yaml source (default: ./internal/config/default_config.yaml)
  --out-dir <dir>      Output directory for release archives (default: ./dist)
  --targets "<list>"   Space-separated GOOS/GOARCH pairs
EOF
			exit 0
			;;
		*)
			echo "Unknown option: $1" >&2
			exit 1
			;;
	esac
done

if [ -z "$VERSION" ]; then
	VERSION="$(git describe --tags --always 2>/dev/null || echo "v0.0.0-dev")"
fi

ARCHIVE_VERSION="$VERSION"
BINARY_VERSION="${VERSION#v}"

for req in "$CONFIG_FILE" LICENSE README.md; do
	if [ ! -s "$req" ]; then
		echo "Error: required file missing or empty: $req" >&2
		exit 1
	fi
done

shopt -s nullglob
scaffolds=(internal/commands/plugins/*)
if [ "${#scaffolds[@]}" -eq 0 ]; then
	echo "Error: no plugin scaffolds found under internal/commands/plugins" >&2
	exit 1
fi

plugin_count=0
for scaffold in "${scaffolds[@]}"; do
	if [ -d "$scaffold" ]; then
		code="$(basename "$scaffold")"
		wasm="${PLUGINS_DIR}/${code}.wasm"
		if [ ! -s "$wasm" ]; then
			echo "Error: expected compiled plugin missing or empty: $wasm (run 'make plugins' first)" >&2
			exit 1
		fi
		plugin_count=$((plugin_count + 1))
	fi
done

echo "Packaging go_hsm ${ARCHIVE_VERSION} (binary version ${BINARY_VERSION}) with ${plugin_count} WASM plugins..."

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
ABS_OUT_DIR="$(cd -- "$OUT_DIR" && pwd)"

STAGE_ROOT="$(mktemp -d)"
cleanup() {
	rm -rf "$STAGE_ROOT"
}
trap cleanup EXIT

sha256_files() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$@"
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$@"
	else
		echo "Error: neither sha256sum nor shasum found on PATH" >&2
		exit 1
	fi
}

archives=()
for target in $TARGETS; do
	goos="${target%/*}"
	goarch="${target#*/}"

	if [ -z "$goos" ] || [ -z "$goarch" ] || [ "$goos" = "$target" ]; then
		echo "Error: invalid target '${target}' (expected GOOS/GOARCH)" >&2
		exit 1
	fi

	bundle_name="go_hsm_${ARCHIVE_VERSION}_${goos}_${goarch}"
	bundle_dir="${STAGE_ROOT}/${bundle_name}"
	bin_name="go_hsm"
	if [ "$goos" = "windows" ]; then
		bin_name="go_hsm.exe"
	fi

	mkdir -p "${bundle_dir}/plugins"

	echo "  -> building ${goos}/${goarch}"
	CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build \
		-trimpath \
		-ldflags="-s -w -X github.com/andrei-cloud/go_hsm/internal/commands/cli.Version=${BINARY_VERSION}" \
		-o "${bundle_dir}/${bin_name}" \
		./cmd/go_hsm

	cp "$CONFIG_FILE" "${bundle_dir}/config.yaml"
	cp "${PLUGINS_DIR}"/*.wasm "${bundle_dir}/plugins/"
	cp LICENSE README.md "${bundle_dir}/"

	chmod 0755 "${bundle_dir}/${bin_name}"
	chmod 0644 "${bundle_dir}/config.yaml" "${bundle_dir}/LICENSE" "${bundle_dir}/README.md" "${bundle_dir}/plugins/"*.wasm

	if [ "$goos" = "windows" ]; then
		archive_name="${bundle_name}.zip"
		# -X strips local Unix UID/GID and extended file attributes from zip entries.
		(cd "$STAGE_ROOT" && zip -r -q -X "${ABS_OUT_DIR}/${archive_name}" "$bundle_name")
	else
		archive_name="${bundle_name}.tar.gz"
		# Strip local username, group name, and numeric UID/GID from tar headers.
		if tar --version 2>/dev/null | grep -qi gnu; then
			tar --owner=0 --group=0 --numeric-owner -czf "${ABS_OUT_DIR}/${archive_name}" -C "$STAGE_ROOT" "$bundle_name"
		else
			COPYFILE_DISABLE=1 tar --uid=0 --gid=0 --uname= --gname= -czf "${ABS_OUT_DIR}/${archive_name}" -C "$STAGE_ROOT" "$bundle_name"
		fi
	fi

	archives+=("$archive_name")
	rm -rf "$bundle_dir"
done

(
	cd "$ABS_OUT_DIR"
	sorted_archives=()
	while IFS= read -r archive; do
		sorted_archives+=("$archive")
	done < <(printf '%s\n' "${archives[@]}" | LC_ALL=C sort)
	sha256_files "${sorted_archives[@]}" > checksums.txt
)

echo "Created release artifacts in ${OUT_DIR}:"
ls -lh "$ABS_OUT_DIR"
