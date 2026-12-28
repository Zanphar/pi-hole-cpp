#!/usr/bin/env bash
# Build, test, and package the Windows C++ port from Git Bash.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) ;;
    *)
        echo "build.sh builds the Windows port; run it from Git Bash on Windows." >&2
        exit 1
        ;;
esac

for tool in cmake ctest ninja powershell cygpath; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Required tool not found: $tool" >&2
        exit 1
    fi
done

BUILD_DIR="${BUILD_DIR:-$ROOT/cpp/build}"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"

echo "== Configure (MinGW/Ninja) =="
cmake -S cpp -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release

echo "== Build =="
cmake --build "$BUILD_DIR" --parallel

echo "== Test =="
ctest --test-dir "$BUILD_DIR" --output-on-failure

echo "== Package =="
powershell -NoProfile -ExecutionPolicy Bypass \
    -File "$(cygpath -w "$ROOT/cpp/packaging/package.ps1")" \
    -BinDir "$(cygpath -w "$BUILD_DIR")" \
    -StubExe "$(cygpath -w "$BUILD_DIR/zanhole-setup-stub.exe")" \
    -OutputDir "$(cygpath -w "$DIST_DIR")"

# The source zip cannot carry Unix permissions, so the same sources are also
# published as a tarball with the executable bits intact.  It is built here
# rather than in package.ps1 because only the MSYS toolchain sees the mode
# bits Git checked the scripts out with.
echo "== Source tarball =="
VERSION="$(sed -n 's/^project(zanhole_cpp VERSION \([0-9.]*\).*/\1/p' cpp/CMakeLists.txt | head -n 1)"
VERSION="${VERSION:-6.156.24}"
SOURCE_TGZ="$DIST_DIR/Zan-hole-$VERSION-source.tar.gz"
rm -f "$SOURCE_TGZ"
tar -czf "$SOURCE_TGZ" -C "$ROOT" \
    --exclude='./.git' --exclude='./dist' --exclude='./.freebuff' \
    --exclude='./test/libs' --exclude='./cpp/build*' --exclude='*/.git' \
    --transform "s,^\.,Zan-hole-$VERSION-source," .
echo "Source tarball: $SOURCE_TGZ"

echo
echo "Artifacts in $DIST_DIR:"
ls -lh "$DIST_DIR"
