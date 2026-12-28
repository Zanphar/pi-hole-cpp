#!/usr/bin/env bash
# Clean rebuild and release packaging for the Windows C++ port.
#
# Runs the test suite and writes four artifacts to dist/:
#   Zan-hole-<version>-windows-x64.zip   portable binaries and templates
#   Zan-hole-Setup-<version>.exe         installer with the payload appended
#   Zan-hole-<version>-source.zip        complete source tree
#   Zan-hole-<version>-cpp-source.zip    C++ port sources only
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) ;;
    *)
        echo "release.sh builds the Windows port; run it from Git Bash on Windows." >&2
        exit 1
        ;;
esac

for tool in cmake ctest ninja powershell python cygpath; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Required tool not found: $tool" >&2
        exit 1
    fi
done

BUILD_DIR="${BUILD_DIR:-$ROOT/cpp/build}"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"

echo "== Clean =="
rm -rf "$BUILD_DIR"

# The embedded web interface is compiled from generated resources, so refresh
# them before configuring when the AdminLTE tree has changed.
echo "== Web assets =="
python "$ROOT/cpp/web/make_rc.py"

echo "== Configure (MinGW/Ninja) =="
cmake -S cpp -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release

echo "== Build =="
cmake --build "$BUILD_DIR" --parallel

echo "== Test =="
ctest --test-dir "$BUILD_DIR" --output-on-failure

# The elevation-only service test is skipped by ctest in a normal shell; it is
# still worth knowing whether it ran.
echo "== Package binaries =="
powershell -NoProfile -ExecutionPolicy Bypass \
    -File "$(cygpath -w "$ROOT/cpp/packaging/package.ps1")" \
    -BinDir "$(cygpath -w "$BUILD_DIR")" \
    -StubExe "$(cygpath -w "$BUILD_DIR/zanhole-setup-stub.exe")" \
    -OutputDir "$(cygpath -w "$DIST_DIR")"

echo "== Package sources =="
RELEASE_BUILD_DIR="$BUILD_DIR" python - "$ROOT" "$DIST_DIR" <<'PY'
import os
import re
import sys
import zipfile
from pathlib import Path

root = Path(sys.argv[1]).resolve()
dist = Path(sys.argv[2]).resolve()
dist.mkdir(parents=True, exist_ok=True)

cmake = (root / "cpp" / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
match = re.search(r"project\s*\(\s*zanhole_cpp\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)", cmake)
version = match.group(1) if match else "6.156.24"

skip_parts = {".git", ".freebuff", "__pycache__"}
skip_roots = {"dist", "test-web-root", "test-metrics"}
skip_prefixes = ["cpp/build/", "cpp/build-msvc/", "cpp/build-vs/"]
skip_files = {"null", "build-web.log", "build-msvc-web.log"}

build_dir = Path(os.environ.get("RELEASE_BUILD_DIR", "")).resolve()
if build_dir != root and build_dir.is_relative_to(root):
    skip_prefixes.append(build_dir.relative_to(root).as_posix() + "/")


def skipped(rel):
    if any(part in skip_parts for part in rel.parts):
        return True
    if rel.parts[0] in skip_roots:
        return True
    if rel.as_posix().startswith(tuple(skip_prefixes)):
        return True
    return rel.name in skip_files


def write_archive(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for source, name in entries:
            archive.write(source, name)
    return path


full_entries = [
    (path, Path(f"Zan-hole-{version}-source") / path.relative_to(root))
    for path in sorted(root.rglob("*"))
    if path.is_file() and not skipped(path.relative_to(root))
]
full = write_archive(dist / f"Zan-hole-{version}-source.zip", full_entries)

cpp_entries = []
for path in sorted((root / "cpp").rglob("*")):
    rel = path.relative_to(root / "cpp")
    if not path.is_file() or ".git" in rel.parts or rel.parts[0].startswith("build"):
        continue
    cpp_entries.append((path, Path(f"Zan-hole-{version}-cpp-source") / "cpp" / rel))
cpp_entries.append((root / "LICENSE", Path(f"Zan-hole-{version}-cpp-source") / "LICENSE"))
cpp = write_archive(dist / f"Zan-hole-{version}-cpp-source.zip", cpp_entries)

for archive_path in (full, cpp):
    with zipfile.ZipFile(archive_path) as archive:
        print(f"{archive_path.name}: {len(archive.infolist())} files, {archive_path.stat().st_size} bytes")
PY

echo
echo "Artifacts in $DIST_DIR:"
ls -lh "$DIST_DIR"/Zan-hole-*.zip "$DIST_DIR"/Zan-hole-Setup-*.exe \
    "$DIST_DIR"/Zan-hole-ControlPanel-Setup-*.exe
