#!/usr/bin/env bash
# Build the Linux `acct` release archive for one target and optionally publish it.
#
# The CLI and four notice files are stored at the archive root.
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)

usage() {
    cat <<'EOF'
Usage: scripts/release/build-release.sh [options]

  --tag <vX.Y.Z>    Release tag (default: v<workspace version from Cargo.toml>)
  --out-dir <dir>   Directory for archives and SHA256SUMS.txt
                    (default: dist/release/<tag>)
  --target <triple> Linux musl triple; repeat for several targets
                    (default: detected from uname -m)
  --repo <owner/repo>
                    GitHub repository to publish to; required by --publish
  --publish         Publish a new CLI-only release without changing the latest desktop release
  --dry-run         Print the exact build, packaging and upload commands and exit
  -h, --help        Show this help

The release repository is never hardcoded: pass --repo, or set ACCT_RELEASE_REPO.
EOF
}

tag=
out_dir=
repo=
publish=0
dry_run=0
targets=()

while [ $# -gt 0 ]; do
    case "$1" in
        --tag) tag=${2:?--tag needs a value}; shift 2 ;;
        --tag=*) tag=${1#--tag=}; shift ;;
        --out-dir) out_dir=${2:?--out-dir needs a value}; shift 2 ;;
        --out-dir=*) out_dir=${1#--out-dir=}; shift ;;
        --target) targets+=("${2:?--target needs a value}"); shift 2 ;;
        --target=*) targets+=("${1#--target=}"); shift ;;
        --repo) repo=${2:?--repo needs a value}; shift 2 ;;
        --repo=*) repo=${1#--repo=}; shift ;;
        --publish) publish=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'unknown argument: %s\n\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
done

workspace_version() {
    local version
    version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$repo_root/Cargo.toml" | head -n 1)
    if [ -z "$version" ]; then
        printf 'could not read the workspace version from %s\n' "$repo_root/Cargo.toml" >&2
        exit 1
    fi
    printf '%s\n' "$version"
}

detect_target() {
    if [ "$(uname -s)" != Linux ]; then
        printf 'this script builds Linux archives; pass --target <triple>\n' >&2
        exit 1
    fi
    case "$(uname -m)" in
        x86_64 | amd64) printf 'x86_64-unknown-linux-musl\n' ;;
        aarch64 | arm64) printf 'aarch64-unknown-linux-musl\n' ;;
        *)
            printf 'unsupported architecture %s; pass --target <triple>\n' "$(uname -m)" >&2
            exit 1
            ;;
    esac
}

validate_repo() {
    if ! printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
        printf 'invalid repository %s; expected owner/repo\n' "$1" >&2
        exit 2
    fi
    printf '%s\n' "$1"
}

# A tag reaches `gh`, `tar` and the archive names, so it may never look like an option.
validate_tag() {
    if [ "${1#-}" != "$1" ] || ! printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._-]+$'; then
        printf 'invalid release tag %s\n' "$1" >&2
        exit 2
    fi
    printf '%s\n' "$1"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

unset LOGIN_FERRY_UPDATE_SECRET_KEY_FILE LOGIN_FERRY_UPDATE_SECRET_KEY_PASSWORD
version=$(workspace_version)
[ -n "$tag" ] || tag="v$version"
tag=$(validate_tag "$tag")
if [ -z "$out_dir" ]; then
    out_dir="$repo_root/dist/release/$tag"
fi
# A dry run never calls `uname`, so a default target stays a placeholder in the plan.
targets_detected=0
if [ ${#targets[@]} -eq 0 ]; then
    targets_detected=1
    if [ "$dry_run" -eq 1 ]; then
        targets=('<triple from uname -m>')
    else
        targets=("$(detect_target)")
    fi
fi
if [ "$publish" -eq 1 ] && [ -z "$repo" ]; then
    repo=${ACCT_RELEASE_REPO:-}
fi
if [ "$publish" -eq 1 ] && [ -z "$repo" ]; then
    printf -- '--publish needs --repo <owner/repo> (or ACCT_RELEASE_REPO)\n' >&2
    exit 2
fi
if [ -n "$repo" ]; then
    repo=$(validate_repo "$repo")
fi

# Only the dry run must stay free of external commands, so the host triple is detected after it.
host_triple=
cargo_target_dir=${CARGO_TARGET_DIR:-$repo_root/target}

# One artifact per target, plus the manifest that covers every file in the out dir.
artifacts=()
for target in "${targets[@]}"; do
    case "$target" in
        x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) ;;
        '<triple from uname -m>') [ "$dry_run" = 1 ] && [ "$targets_detected" = 1 ] || exit 2 ;;
        *) printf 'unsupported musl release target: %s\n' "$target" >&2; exit 2 ;;
    esac
    artifacts+=("$out_dir/acct-$target.tar.gz")
done

if [ "$dry_run" -eq 1 ]; then
    printf 'Release plan for %s (dry run: nothing is built, packaged or uploaded)\n' "$tag"
    printf '  out dir: %s\n' "$out_dir"
    printf '  targets: %s\n' "${targets[*]}"
    if [ "$targets_detected" -eq 1 ]; then
        printf '  (no --target was given, so the triple above comes from uname -m at build time)\n'
    fi
    if [ -n "$repo" ]; then
        printf '  repo:    %s\n' "$repo"
    else
        printf '  repo:    <set --repo or ACCT_RELEASE_REPO when publishing>\n'
    fi
    printf '  steps:\n'
    # The build host is only known at build time; both branches are spelled out instead.
    printf '    (a target equal to the host rustc triple drops --target and the target sub-directory)\n'
    for target in "${targets[@]}"; do
        printf '    cargo build --release -p acct-cli --target %s\n' "$target"
        printf '    strip --strip-all %s/%s/release/acct; inspect ELF with readelf\n' "$cargo_target_dir" "$target"
        printf '    collect CLI licenses for %s\n' "$target"
        printf '    tar -czf %s/acct-%s.tar.gz -C <staging> acct LICENSE <notices and Rust runtime>\n' "$out_dir" "$target"
    done
    printf '    include Rust-Linux-LICENSE.html from the active Rust sysroot\n'
    if [ "$publish" -eq 1 ]; then
        printf '    node scripts/release/collect-licenses.mjs --cli-only --out-dir %s <actual targets>\n' "$out_dir"
        printf '    include project license, dependency notices and manifest\n'
    fi
    printf '    %s > %s/SHA256SUMS.txt\n' 'sha256sum <artifacts>' "$out_dir"
    if [ "$publish" -eq 1 ]; then
        printf '    gh release view %s --repo %s\n' "$tag" "$repo"
        printf '    abort if %s already exists\n' "$tag"
        printf '    gh release create %s %s/SHA256SUMS.txt %s --repo %s --draft\n' "$tag" "$out_dir" "${artifacts[*]}" "$repo"
        printf '    gh release edit %s --repo %s --draft=false --latest=false\n' "$tag" "$repo"
    fi
    exit 0
fi

# A missing toolchain is reported by `cargo` itself.
host_triple=$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' || true)

staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
mkdir -p -- "$out_dir"

rust_license="$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html"
if [ ! -s "$rust_license" ]; then
    printf 'missing Rust standard library copyright file: %s\n' "$rust_license" >&2
    exit 1
fi
cp -- "$rust_license" "$out_dir/Rust-Linux-LICENSE.html"
artifacts+=("$out_dir/Rust-Linux-LICENSE.html")

for target in "${targets[@]}"; do
    if [ "$target" = "$host_triple" ]; then
        (cd -- "$repo_root" && cargo --config build.incremental=false build --locked --release -p acct-cli)
        binary="$cargo_target_dir/release/acct"
    else
        (cd -- "$repo_root" && cargo --config build.incremental=false build --locked --release -p acct-cli --target "$target")
        binary="$cargo_target_dir/$target/release/acct"
    fi
    if [ ! -f "$binary" ]; then
        printf 'the build did not produce %s\n' "$binary" >&2
        exit 1
    fi
    rm -rf -- "$staging"/*
    cp -- "$binary" "$staging/acct"
    chmod 0755 "$staging/acct"
    # The release profile already strips, so a failure here only means "nothing to do".
    if command -v strip >/dev/null 2>&1; then
        strip --strip-all "$staging/acct" >/dev/null 2>&1 || true
    fi
    # Do not ship a dynamically linked CLI under a static target name.
    program_headers=$(LC_ALL=C readelf -W -l "$staging/acct")
    dynamic_entries=$(LC_ALL=C readelf -W -d "$staging/acct")
    if grep -q INTERP <<<"$program_headers" || grep -q NEEDED <<<"$dynamic_entries"; then
        printf 'unexpected dynamic dependency in %s\n' "$target" >&2
        grep -E 'INTERP|Requesting program interpreter' <<<"$program_headers" >&2 || true
        grep -F '(NEEDED)' <<<"$dynamic_entries" >&2 || true
        exit 1
    fi
    if [ "$target" = "$(detect_target)" ] && [ "$("$staging/acct" --version)" != "acct $version" ]; then
        printf 'unexpected native CLI version for %s\n' "$target" >&2
        exit 1
    fi
    archive="$out_dir/acct-$target.tar.gz"
    cp -- "$repo_root/LICENSE" "$staging/LICENSE"
    cp -- "$rust_license" "$staging/Rust-Linux-LICENSE.html"
    node "$repo_root/scripts/release/collect-licenses.mjs" --cli-only --target "$target" --out-dir "$staging"
    tar -czf "$archive" -C "$staging" acct LICENSE THIRD-PARTY-NOTICES.txt THIRD-PARTY-MANIFEST.json Rust-Linux-LICENSE.html
    printf '%s %s\n' "$version" "$(sha256_of "$archive")" >"$archive.info"
    printf 'packaged %s\n' "$out_dir/acct-$target.tar.gz"
done

if [ "$publish" -eq 1 ]; then
    notice_args=(--cli-only --out-dir "$out_dir")
    for target in "${targets[@]}"; do notice_args+=(--target "$target"); done
    node "$repo_root/scripts/release/collect-licenses.mjs" "${notice_args[@]}"
    cp -- "$repo_root/LICENSE" "$out_dir/AccountSwitcher-LICENSE.txt"
    for name in AccountSwitcher-LICENSE.txt THIRD-PARTY-NOTICES.txt THIRD-PARTY-MANIFEST.json; do
        test -s "$out_dir/$name"
        artifacts+=("$out_dir/$name")
    done
fi

# Hash only the assets selected for this invocation.
sums="$out_dir/SHA256SUMS.txt"
: >"$sums"
for artifact in "${artifacts[@]}"; do
    name=$(basename -- "$artifact")
    printf '%s  %s\n' "$(sha256_of "$artifact")" "$name" >>"$sums"
done
printf 'wrote %s\n' "$sums"

if [ "$publish" -eq 1 ]; then
    if gh release view "$tag" --repo "$repo" >/dev/null 2>&1; then
        printf 'release %s already exists, no files changed\n' "$tag" >&2
        exit 1
    fi
    gh release create "$tag" "$sums" "${artifacts[@]}" --repo "$repo" --draft --title "$tag" --notes "acct $tag"
    gh release edit "$tag" --repo "$repo" --draft=false --latest=false
    printf 'published %s to %s\n' "$tag" "$repo"
fi
