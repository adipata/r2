#!/usr/bin/env bash
# Build a SoftHSM2 with ML-DSA for the post-quantum CI job (spec §8, §5.22; pqc.md Q17).
#
#   scripts/build-softhsm-pqc.sh [PREFIX]
#
# No SoftHSM release has ML-DSA yet: it is on the `main` branch, behind -DENABLE_MLDSA=ON,
# and needs OpenSSL >= 3.5 (Ubuntu 24.04 ships 3.0). So this script builds two pinned
# sources under PREFIX (default $HOME/.local/softhsm-pqc):
#   1. OpenSSL $OPENSSL_PQC_TAG as static, position-independent libraries (libraries
#      only: no apps, tests or docs);
#   2. SoftHSM at commit $SOFTHSM_PQC_COMMIT, linked statically against that OpenSSL.
# The static link with -Bsymbolic and --exclude-libs,ALL matters: r2 itself loads the
# system libcrypto.so.3, and a SoftHSM linked dynamically against another libcrypto.so.3
# would be bound to the one already in the process (the same soname) and find no ML-DSA.
# Linked this way the module carries its own OpenSSL and exports none of it.
#
# A PREFIX that already holds the module (a CI cache hit) is reused as is. Needs git,
# cmake, make, perl and a C/C++ compiler. Prints the module path on stdout; point
# $SOFTHSM2_LIB at it and put PREFIX/bin first on PATH (softhsm2-util) before running
# scripts/softhsm-init.sh. To move the pins, change the two defaults below (the CI cache
# key is this file's hash).
set -euo pipefail

openssl_tag="${OPENSSL_PQC_TAG:-openssl-3.5.9}"
openssl_repo="${OPENSSL_PQC_REPO:-https://github.com/openssl/openssl.git}"
softhsm_commit="${SOFTHSM_PQC_COMMIT:-8791ac1c497eb7e106b6a07a96954aca1184b137}"
softhsm_repo="${SOFTHSM_PQC_REPO:-https://github.com/softhsm/SoftHSMv2.git}"
prefix="${1:-$HOME/.local/softhsm-pqc}"
module="$prefix/lib/softhsm/libsofthsm2.so"

die() {
    printf 'build-softhsm-pqc: %s\n' "$*" >&2
    exit 1
}

if [[ -f "$module" && -x "$prefix/bin/softhsm2-util" ]]; then
    printf 'build-softhsm-pqc: reusing %s\n' "$prefix" >&2
    printf '%s\n' "$module"
    exit 0
fi

for tool in git cmake make perl; do
    command -v "$tool" >/dev/null || die "$tool not found on PATH"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/softhsm-pqc-build.XXXXXX")"
trap 'rm -rf "$work"' EXIT
jobs="${SOFTHSM_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"
openssl_prefix="$work/openssl"

git clone --quiet --depth 1 --branch "$openssl_tag" "$openssl_repo" "$work/openssl-src" >&2 ||
    die "cannot clone $openssl_repo at tag $openssl_tag"
(
    cd "$work/openssl-src"
    ./Configure no-shared no-tests no-docs no-apps -fPIC \
        --prefix="$openssl_prefix" --libdir=lib >"$work/openssl-configure.log" 2>&1 ||
        { tail -n 40 "$work/openssl-configure.log" >&2; exit 1; }
    make -j"$jobs" build_libs >"$work/openssl-build.log" 2>&1 ||
        { tail -n 40 "$work/openssl-build.log" >&2; exit 1; }
    make install_dev >"$work/openssl-install.log" 2>&1 ||
        { tail -n 40 "$work/openssl-install.log" >&2; exit 1; }
) || die "OpenSSL $openssl_tag build failed"

git init --quiet "$work/src" >&2
git -C "$work/src" fetch --quiet --depth 1 "$softhsm_repo" "$softhsm_commit" >&2 ||
    die "cannot fetch $softhsm_repo at commit $softhsm_commit"
git -C "$work/src" checkout --quiet FETCH_HEAD >&2
[[ "$(git -C "$work/src" rev-parse HEAD)" == "$softhsm_commit" ]] ||
    die "fetched something other than $softhsm_commit"

own_symbols='-Wl,-Bsymbolic -Wl,--exclude-libs,ALL'
cmake -S "$work/src" -B "$work/build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DCMAKE_INSTALL_SYSCONFDIR="$prefix/etc" \
    -DCMAKE_INSTALL_LOCALSTATEDIR="$prefix/var" \
    -DENABLE_P11_KIT=OFF \
    -DBUILD_TESTS=OFF \
    -DENABLE_MLDSA=ON \
    -DOPENSSL_ROOT_DIR="$openssl_prefix" \
    -DOPENSSL_USE_STATIC_LIBS=TRUE \
    -DCMAKE_SHARED_LINKER_FLAGS="$own_symbols" \
    -DCMAKE_MODULE_LINKER_FLAGS="$own_symbols" >&2 || die "cmake configure failed"
cmake --build "$work/build" --parallel "$jobs" >&2 || die "build failed"
cmake --install "$work/build" >&2 || die "install failed"

[[ -f "$module" ]] || die "build finished but $module is missing"
printf 'build-softhsm-pqc: SoftHSM %s with ML-DSA (OpenSSL %s) installed in %s\n' \
    "${softhsm_commit:0:12}" "$openssl_tag" "$prefix" >&2
printf '%s\n' "$module"
