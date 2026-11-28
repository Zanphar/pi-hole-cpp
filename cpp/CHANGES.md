# Changelog

Notable changes to the Windows and C++ port, newest first. The version matches
`project(zanhole_cpp VERSION ...)` in `cpp/CMakeLists.txt`. This file is
installed beside the binaries, so a machine carries the notes for the build it
runs.

## Unreleased

### Added

- A Hotspot component (`zanhole-hotspot.exe`) and a *Hotspot* page in the web
  interface turn the computer into a Wi-Fi access point. The network name,
  password, security, band and sign-in start are saved in
  `%ProgramData%\Zan-hole\Hotspot\hotspot.ini`; the password is encrypted for
  that computer with machine-scoped DPAPI and is never sent back to the browser.
  *Apply now* restarts the hotspot with the saved values in the session of the
  user signed in at the console.

### Fixed

- The Hotspot settings folder is restricted to SYSTEM and Administrators, with
  inheritance removed, on every save by both the panel and the web interface,
  and the settings file is written afterwards so it inherits that list. An
  existing folder that was created without a list, or that was widened since,
  no longer leaves `hotspot.ini` readable by other accounts; a save that cannot
  restrict the folder fails instead of writing the password.
- A password stored in clear text as `passphrase=` by an older build is
  replaced by the encrypted value on the next load or save.

## 6.156.24 (2026-11-18)

### Added

- `zanhole repair` restores a binary that has vanished from the bin directory
  from the package beside the executable, through the same verified swap an
  install uses, and rewrites the Desktop and Start Menu shortcuts. It ends with
  the probe `install --check` runs, so its exit status is the verdict: 0 healthy,
  2 when what remains needs `install --repair`.
- An installation keeps `zanhole.exe`, `zanhole-FTL.exe`, `zanhole-gui.exe` and
  `sqlite3.exe` in `<data>\pkg`, next to the record of what was installed, so a
  repair has a verified source on a machine with no build tree and no network.
- The `Zan-hole Boot Check` task runs `repair --boot-check` as SYSTEM two
  minutes after start-up and writes one line per boot to `logs\boot-repair.log`:
  healthy, repaired, or the problems that remain. It writes nothing when the
  files already match the record.
- `zanhole doctor` prints, in one read-only pass, the verdict of
  `install --check`, every Desktop and Start Menu shortcut with the file it
  starts and whether that file exists, the service manager's events since the
  last boot, Defender's recent detections and the last 20 lines of `FTL.log`. It
  exits with the check's status, so a script can use it as a test.
- `zanhole install` copies `LICENSE`, `README.md` and `CHANGES.md` into the
  install directory, and the distribution carries them, so a machine installed
  from a zip or an installer has the terms and the notes it runs under.
- A fresh installation also subscribes to x-o-r-r-o's Mobile Ads list
  (`mobile-ads.txt`, ad networks used inside Android and iOS apps) beside the
  Pihole Adlist the distribution already shipped, and `Reset to default`
  restores both. The POSIX installer suggests the two lists together.
- The binaries are Authenticode-signed after each link when a certificate is
  configured, and the executables inside the distributed zips are signed as they
  are packaged. `cpp/packaging/new-signing-cert.ps1` and
  `trust-signing-cert.ps1` create and trust a self-signed certificate for
  internal builds; the same signing path takes a PFX or a certificate from a
  public CA. No Defender exclusion is added.

### Fixed

- Defender's machine-learning verdict for an unwanted program
  (`Trojan:Win32/Bearfoos.A!ml`) deleted `bin\zanhole.exe` and quarantined the
  scheduled tasks. A signature names the publisher and covers the file it was
  made for, which is what the heuristic is reading for.
- A start that failed during a reboot no longer leaves the service stopped for
  good. The service reports `SERVICE_START_PENDING` until the DNS sockets are
  bound instead of claiming to run before anything is listening, and its
  registration sets the failure-actions flag, so Windows applies the recovery
  actions it was already given.
- An install can no longer leave the installation without a startable image. The
  new image is staged beside the served path, compared byte for byte and only
  then moved into place; an image a killed swap left under `.old` is restored
  before anything else; and the installer reads the service's registered path
  back and fails the install if it does not resolve to the verified image.
- A binary that disappeared, was truncated by a stopped copy, emptied by a full
  disk or replaced by another build no longer reads as healthy.
  `install --check` compares every file in the bin directory against the size and
  SHA-256 recorded in `bin.manifest`, and `repair` restores what disagrees.
- A missing `zanhole-gui.exe` is reported once, as a missing file, instead of
  twice and instead of leaving a blank icon on the Desktop.
- A missing `LICENSE`, `README.md` or `CHANGES.md` is a fault of the same kind
  as a missing binary, and `repair` puts it back.
- The daemon's own messages reach `FTL.log` again. The service manager discards
  a service's stdout, so a start that failed at boot left only a bare event to
  diagnose it with. The log is written per line, appended across restarts and
  started over past 5 MB.

### Changed

- SHA-256 moved from the FTL library to the shared core so the CLI can hash the
  images it installs, and hashing a file is streaming, so the 60 MiB engine is
  never held in memory as one string.
- The licence is installed as `LICENSE`, the name the repository ships and the
  one packaging tools and licence scanners look for. A source tree that carries
  `LICENSE.md` keeps that name, and the check accepts either.
- `install --check` reports a missing package copy and the missing boot task, so
  the pieces the boot check depends on are part of the verdict too.
