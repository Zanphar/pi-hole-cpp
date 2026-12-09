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
  user signed in at the console. The *Hotspot* page and the configuration now
expose the rest of the tethering API: the connection whose internet is shared,
the Wi-Fi adapter that broadcasts, Windows' five-minute idle turn-off, the
session-only tethering priority, connected-device MAC addresses and host names,
the live broadcast configuration, and the tethering capability. Matching
read-only commands are available as `--sources`, `--adapters`, `--clients`,
`--current` and `--capability`. The panel's *More settings* button opens that
page from the compact window.
- The *Hotspot* page has *Start*, *Stop* and *Restart* controls. Stop runs in
the signed-in user's session through the same one-shot task as Apply, records
the desired off state so the watchdog stays away, and reports a Windows stop
that does not complete instead of reporting success.

### Fixed

- `zanhole-FTL` names the gravity database and the reason in its log when it
  cannot read it, instead of printing `loaded 0 blocked domains` as if the
  database were healthy and empty. A damaged or unreadable `gravity.db` now
  says that lookups are not filtered.
- `zanhole -g -r recover` runs the sqlite3 binary the installation is
  configured for (`ZANHOLE_SQLITE`, else the copy beside the binaries) instead
  of whichever `zanhole-FTL` or `sqlite3` comes first on PATH. A damaged
  `sqlite3.exe` on PATH made every recovery fail while the working copy was
  never tried.
- `zanhole-FTL sqlite3` looks for the sqlite3 installed beside the binaries
  before any copy on PATH, the same order the rest of the database code uses.
  A damaged `sqlite3.exe` on PATH used to shadow the working copy for every
  database call the daemon makes through that command.
- The Hotspot seals its settings folder, and the generated engine script
  itself, to SYSTEM and Administrators before writing or running the script,
  instead of only when settings are saved. A folder left with weaker
  permissions can no longer be used to replace the code the engine runs.
- The Hotspot saves the network name, password, security and band to Windows'
  own hotspot configuration before starting it, then starts from that
  configuration. Windows Settings therefore shows the chosen values instead of
  calling them a temporary app configuration, and a build that refuses the save
  uses the per-run configuration and reports the refusal as a warning. If the
  per-run start is refused too, the hotspot starts from the configuration
  Windows had already saved instead of failing, with a warning that the
  requested settings were not used.
- Starting the Hotspot reads the operational state Windows reports instead of
  waiting on the asynchronous operation, whose status is not updated from
  Windows PowerShell even when the hotspot comes up. A starting hotspot is no
  longer mistaken for a stuck one, stopping no longer waits on a status that
  never changes, and a stop that Windows refuses is reported instead of being
  silently treated as done.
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
