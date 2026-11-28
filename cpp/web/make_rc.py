from pathlib import Path

root = Path("cpp/web/admin")
rc = Path("cpp/resources/web_assets.rc")
inc = Path("cpp/include/zanhole/web_assets.inc")
lines = [
    "// Generated from the official Zan-hole v6.0.2 web interface assets.",
    "// Copyright (C) 2017-2025 Pi-hole, LLC. Licensed under the EUPL 1.2.",
    "// This file is generated; keep the asset names in sync with cpp/web/admin.",
    "",
]
entries = []
files = [
    path
    for path in sorted(root.rglob("*"))
    # npm installs the dev dependencies here; they are not part of the
    # interface and must not be embedded in the binary.
    if path.is_file() and "node_modules" not in path.relative_to(root).parts
]
for index, path in enumerate(files):
    rel = path.relative_to(root).as_posix()
    win = "../web/admin/" + rel
    resource_id = 1000 + index
    lines.append(f'{resource_id} RCDATA "{win}"')
    entries.append((rel, resource_id))
rc.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
inc.write_text(
    "// Generated resource ids for cpp/web/admin.\n"
    + "".join(f'{{"{rel}", {rid}}},\n' for rel, rid in entries),
    encoding="utf-8",
    newline="\n",
)
print(f"{rc}: {len(entries)} assets, {rc.stat().st_size} bytes")
print(f"{inc}: {inc.stat().st_size} bytes")
