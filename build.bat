@echo off
rem Build, test, and package the Windows C++ port from a Windows command prompt.
rem Same steps as build.sh, using the tools the build already needs (CMake,
rem Ninja and PowerShell). Set BUILD_DIR or DIST_DIR to override the defaults.
setlocal EnableExtensions

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"
if errorlevel 1 (
    echo Cannot change to the repository root: "%ROOT%" 1>&2
    exit /b 1
)

if not defined BUILD_DIR set "BUILD_DIR=%ROOT%\cpp\build"
if not defined DIST_DIR set "DIST_DIR=%ROOT%\dist"

for %%T in (cmake ctest ninja powershell) do (
    where %%T >nul 2>nul
    if errorlevel 1 (
        echo Required tool not found: %%T 1>&2
        exit /b 1
    )
)

echo == Configure (MinGW/Ninja) ==
cmake -S cpp -B "%BUILD_DIR%" -G Ninja -DCMAKE_BUILD_TYPE=Release
if errorlevel 1 (
    echo Configure failed. 1>&2
    exit /b 1
)

echo == Build ==
cmake --build "%BUILD_DIR%" --parallel
if errorlevel 1 (
    echo Build failed. 1>&2
    exit /b 1
)

echo == Test ==
ctest --test-dir "%BUILD_DIR%" --output-on-failure
if errorlevel 1 (
    echo Tests failed. 1>&2
    exit /b 1
)

echo == Package ==
powershell -NoProfile -ExecutionPolicy Bypass ^
    -File "%ROOT%\cpp\packaging\package.ps1" ^
    -BinDir "%BUILD_DIR%" ^
    -StubExe "%BUILD_DIR%\zanhole-setup-stub.exe" ^
    -OutputDir "%DIST_DIR%"
if errorlevel 1 (
    echo Packaging failed. 1>&2
    exit /b 1
)

rem package.ps1 also writes the versioned source zip. build.sh additionally
rem publishes a source tarball so Unix permission bits survive: only the MSYS
rem toolchain sees the mode bits Git checked the scripts out with, so that
rem archive stays a Git Bash job and is not attempted here.

echo.
echo Artifacts in "%DIST_DIR%":
dir /b "%DIST_DIR%"
exit /b 0
