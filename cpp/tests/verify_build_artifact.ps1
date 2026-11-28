# Verifies that the Windows build artifact shared between CI jobs contains
# everything ctest and the packaging script read from the build tree.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE

param([string]$Root = 'cpp/build')

if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
    throw "The Windows build artifact root does not exist: $Root"
}
$rootPath = (Resolve-Path -LiteralPath $Root).Path

$required = @(
    'CTestTestfile.cmake',
    'Release/zanhole.exe',
    'Release/zanhole-FTL.exe',
    'Release/zanhole-gui.exe',
    'Release/zanhole_tests.exe',
    'Release/zanhole_ftl_tests.exe',
    'Release/fake_zanhole.exe',
    'Release/zanhole-setup-stub.exe',
    'Release/zanhole-panel-setup-stub.exe',
    'Release/templates/gravity.db.sql')

$missing = @($required | Where-Object {
        -not (Test-Path -LiteralPath (Join-Path $Root $_) -PathType Leaf)
    })
if ($missing.Count -gt 0) {
    throw "The Windows build artifact is missing: $($missing -join ', ')"
}

# The upload is meant to carry build output only. Object files and PDBs (or a
# CMakeFiles tree) mean the artifact grew back and needs pruning again.
$junkExtensions = @('.obj', '.pdb')
$junk = @(Get-ChildItem -LiteralPath $rootPath -Recurse -File -Force |
    Where-Object { $junkExtensions -contains $_.Extension.ToLowerInvariant() } |
    ForEach-Object { $_.FullName.Substring($rootPath.Length).TrimStart('\', '/') })
$junk += @(Get-ChildItem -LiteralPath $rootPath -Recurse -Directory -Force |
    Where-Object { $_.Name -eq 'CMakeFiles' } |
    ForEach-Object { $_.FullName.Substring($rootPath.Length).TrimStart('\', '/') + '/' })
if ($junk.Count -gt 0) {
    throw "The Windows build artifact contains compile-only output: $($junk -join ', ')"
}

Write-Output ("The Windows build artifact contains all $($required.Count) required files " +
    'and no compile-only output.')
