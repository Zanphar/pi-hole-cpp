# Zan-hole core, ported to C++

This directory is a complete C++20 reimplementation of the Zan-hole core
repository: the `zanhole` command line interface, gravity, the installer and
uninstaller, the update/checkout helpers, log flushing, the network flush
helper and the debug log generator.

The original shell tree is left untouched. Nothing outside `cpp/` is required
to build or run the port.

## Building

Requires a C++20 compiler and CMake 3.16+.

```sh
cmake -S cpp -B cpp/build -G Ninja
cmake --build cpp/build
ctest --test-dir cpp/build --output-on-failure
```

### Windows

The same project builds natively with MinGW-w64 and MSVC:

```powershell
cmake -S cpp -B cpp/build -G "Visual Studio 17 2022"
cmake --build cpp/build --config Release
ctest --test-dir cpp/build -C Release --output-on-failure
```

Or run `build.bat` from a Windows command prompt, which does the same with Ninja
in one step and also packages the result (it needs CMake, Ninja and PowerShell).

Windows has no `/etc`, `systemctl`, `cron`, `logrotate` or `dig`, so the port
uses the platform equivalents automatically and ships its own `zanhole-FTL`:

| POSIX | Windows |
| --- | --- |
| `/etc/zanhole` | `%ProgramData%\Zan-hole\etc` |
| `/var/log/zanhole` | `%ProgramData%\Zan-hole\logs` |
| `/opt/zanhole` | `%ProgramData%\Zan-hole\opt` |
| `/usr/local/bin/zanhole` | `%ProgramData%\Zan-hole\bin\zanhole.exe` |
| `/etc/.zanhole` | `%ProgramData%\Zan-hole\.zanhole` |
| `systemctl` / `service` | `sc.exe` service control |
| cron + logrotate | Task Scheduler tasks + `zanhole flush once` |
| `dig` / `getent` | built-in DNS client (TXT/A), `nslookup` |

`zanhole install` must run from an elevated (Administrator) prompt. Before it
installs anything it looks for an existing Zan-hole installation — the
`zanhole-FTL` service, installed binaries, the scheduled tasks and the
`%ProgramData%\Zan-hole` data directory — and removes it, so every run leaves a
complete, fresh installation rather than a patched-over one. It installs
missing tools through `winget` when available (`Git.Git`, `cURL.cURL`,
`SQLite.SQLite`), writes `zanhole.toml` and the configuration directories, and
creates three scheduled tasks (`Zan-hole Gravity`, `Zan-hole Update`,
`Zan-hole Flush`). `curl.exe` ships with Windows 10/11; `sqlite3.exe` is needed
for gravity and every database command.

An installation carries its documentation beside the files it runs: `LICENSE`,
`README.md` and `CHANGES.md` in the install directory (`/opt/zanhole`,
`%ProgramData%\Zan-hole\opt`). They are copied under the name the repository
uses, so the terms are `LICENSE` and not `LICENSE.md`: a `.md` suffix would make
the licence read as documentation, and packaging tools and licence scanners look
for `LICENSE`. A source tree that carries `LICENSE.md` is installed under that
name rather than renamed, and the check accepts either. A missing one of the
three is reported like a missing binary and put back by `zanhole repair` from
the copy the installation keeps beside its package images in `<data>\pkg`, so
the repair works on a machine whose build tree is gone.

`zanhole install --check` runs the same probes without changing anything and
reports what it found: it exits 0 for a complete installation, 1 when Zan-hole
is not installed and 2 when it is installed but needs repair. `zanhole install
--upgrade` and `zanhole install --repair` (also `zanhole -r`) replace the files
in place: `zanhole.toml` and the query history are kept, and the gravity run
rebuilds `gravity.db` from its schema while copying the groups, clients,
blocklist subscriptions and allow/deny entries into the new file. Anything else
stored in `gravity.db` (a table gravity does not know) is not carried over; it
only remains in `gravity_old.db` and the `gravity_backups` copies. `--repair`
also lists the missing or stopped pieces it found first, so a broken installation
is fixed rather than reinstalled, and it adds the backup resolver to adapters
that use this Zan-hole alone (`1.1.1.1` and `2606:4700:4700::1111`), so a
service that is stopped later does not take DNS with it. The `zanhole-FTL`
service is registered with
failure actions and a dependency on the network stack, so a crashed daemon is
restarted by Windows instead of leaving a computer that uses it for DNS without
a resolver.

The Windows build also produces `zanhole-gui.exe`, an elevated control panel. It
shows whether blocking and the DNS service are running, has an on/off switch
for blocking, buttons to start and stop the `zanhole-FTL` service, and editors
for the DNS port and upstream servers. A "This computer" card shows the
resolver Windows currently uses, lists the connected adapters with a checkbox
for each, and has two buttons of its own: `Use Zan-hole` points the checked
adapters at the local filter, after starting the DNS service if it is stopped or
disabled, and `Automatic` hands every adapter that uses Zan-hole back to DHCP. Virtual adapters start unchecked, so VMware, WSL and
loopback adapters are left alone; the choice is kept in `zanhole-gui.conf`
next to the configuration. `zanhole install` copies the panel into
the Zan-hole bin directory and adds a `Zan-hole Control Panel` shortcut to the
Start Menu. The panel is also distributed on its own as
`Zan-hole-ControlPanel-Setup-<version>.exe`: it reports whether Zan-hole is
already installed and asks before it continues, then deploys only
`zanhole-gui.exe` and its shortcuts, leaving the service, the scheduled tasks
and the configuration untouched. Every Windows executable links the C++ runtime
statically, so the binaries do not need MinGW or Visual C++ redistributable DLLs
at runtime.

## Web admin interface

`zanhole-FTL` embeds the official Zan-hole v6 AdminLTE web interface, so no PHP,
lighttpd, web root, Lua runtime or external web dependency is required. After
installation, open:

```text
http://localhost/admin/
```

or `http://<this-computer's-IP>/admin/` from another device on the LAN. The
page templates, styles, JavaScript, fonts and logos from Zan-hole Web v6.0.2 are
compiled into the executable as Windows RCDATA resources. The interface uses
the same `webserver.api.password` setting as the REST API; when no password is
set the console and API are open to the local network. Set a password, and
optionally a username, under System → Admin in the web interface after
installation.

On Windows the dashboard has a Windows Service card with Start, Stop and
Restart buttons for the `zanhole-FTL` service. FTL is that service, so a stop
takes the web interface offline with it and it has to be started again from the
control panel or the Windows Services list. A stop or restart is carried out by
a short-lived helper process after the request has been answered, because
stopping the service ends the process that served the page.

The query log is persisted in `zanhole-FTL-queries.jsonl` under the data
directory (`%ProgramData%\Zan-hole` on Windows). The sidecar uses one JSON
object per line, is loaded when `zanhole-FTL` starts, and keeps the newest
`database.maxHistory` entries (2,000 by default, up to 1,000,000). It is
compacted when it grows beyond 1 MB, so the dashboard's recent queries and
chart survive service restarts without requiring SQLite.

Every query is also copied into `zanhole-FTL.db` when SQLite is available. On
Windows the daemon loads the `winsqlite3.dll` that ships with the system, so no
separate SQLite install is needed; the file is `files.database` in the data
directory by default. `GET /api/database/queries?limit=N` reads the newest rows
back, and `database.maxDBdays` (91 by default) bounds retention: older rows are
deleted when the daemon starts. If SQLite cannot be loaded the daemon logs why
and keeps working with the recent ring and the JSONL sidecar.

The upstream Zan-hole v6 dashboard is implemented as Lua server pages inside
FTL. This port keeps the self-contained C++ design and serves generated static
versions of those pages from resources embedded in the executable. The C++ API
implements the subset used by the dashboard, query log, domain management,
settings, search, gravity and log pages. DNSSEC validation remains
unimplemented: the `dns.dnssec` setting is stored but no validation takes
place, so answers are never marked secure.

### HTTPS

Append `s` to the web server port to serve the interface over HTTPS, using the
same setting as Zan-hole v6:

```toml
[webserver]
port = "443s"
```

The Windows build terminates TLS in `zanhole-FTL` through Schannel, so no
OpenSSL, lighttpd or other web server is needed. The certificate is a PKCS#12
(PFX) file: set `webserver.tls.cert` to its path, or leave that setting empty
to use `zanhole.pfx` in the configuration directory (`%ProgramData%\Zan-hole\etc`).
When the file does not exist it is generated as a password-less self-signed
certificate for the computer name (RSA 2048, valid for 10 years), so HTTPS works
immediately; replace it with a CA-issued PFX (also password-less) for a
certificate browsers trust. A generated certificate produces the usual browser
warning until it is added to the trust store.

The certificate can also be chosen in the web interface under
*Settings → Web interface / API → Trusted certificate* (expert settings), which
stores the path in `webserver.tls.cert` and asks for a restart. The path is checked when saving, so
a missing or unreadable file is rejected instead of leaving HTTPS without a
certificate; if a configured file becomes unusable later, `zanhole-FTL` logs a
warning and keeps serving with the generated self-signed certificate so the
interface stays reachable.

Every entry of a comma-separated `webserver.port` list is bound: `80o,443os`
serves plain HTTP and HTTPS at the same time, each listener using its own TLS
setting, and the firewall rule the installer adds covers all of them. A port
change takes effect when `zanhole-FTL` restarts. The POSIX build has no TLS
backend and refuses to start with an `s` port instead of silently serving plain
HTTP.

## Hotspot

`zanhole-hotspot.exe` turns the computer into a Wi-Fi access point through the
Windows mobile hotspot API, and the same settings can be edited from the
*Hotspot* page of the web interface. The network name, password, security type,
band, sharing connection, broadcast adapter, idle turn-off, tethering priority
and the choice to start at sign-in are stored in
`%ProgramData%\Zan-hole\Hotspot\hotspot.ini`:

```ini
[hotspot]
ssid=Hotspot
passphrase_dpapi=AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA...
security=wpa2
band=auto
autostart=0
source=
adapter=
auto_off=keep
performance=default
```

`source` is the adapter GUID of the connection whose internet is shared; empty
uses the connection Windows currently prefers. `adapter` is the Wi-Fi adapter
that broadcasts; empty lets Windows choose. `auto_off` is `keep` (leave the
Windows setting alone), `on` (turn the hotspot off five minutes after the last
device leaves), or `off`. `performance` is `default`, or `tethering` to ask
Windows to prioritise the hotspot for one run; priority is a per-session API
field and cannot be stored by Windows, so it may make Settings call the
configuration temporary and may be refused when the hotspot is already running.

`passphrase_dpapi` is the password encrypted with DPAPI at machine scope
(`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`), so the file is a
complete backup of the hotspot on that computer and the password cannot be read
from it on another one. The web interface never sends the stored password back
to the browser; an empty password field keeps the saved value, and a new one
must be 8 to 63 characters. A `passphrase=` line written in clear text by an
older version is removed on the next load or save, after the password has been
encrypted.

The `Hotspot` folder holds that secret, so it is restricted to SYSTEM and the
local Administrators group with inheritance removed. Both the panel and the web
interface apply that list before the settings file is written, on every save.
An existing folder that was created without a list, or that an administrator
widened afterwards, is sealed again, and the new `hotspot.ini` inherits the
administrator-only list rather than whatever list the folder had before. The
engine applies the same list to the folder and to its generated script before
it writes or runs that script, so a folder left with weaker permissions cannot
be used to replace the code the engine runs. A save or an engine run that
cannot restrict what it is about to write fails instead of continuing.

*Save settings* on the page writes the file. *Apply now* also restarts the
hotspot with the new values in the session of the user signed in at the console,
because the service that answers the web request runs as SYSTEM and cannot use
their mobile hotspot API; without such a user the settings are still saved and
the page reports why applying failed.

Applying writes the chosen name, password, security and band to Windows' own
hotspot configuration first and then starts the hotspot from it, so Windows
Settings shows those values and does not call them a temporary configuration by
an app. The engine reads the operational state rather than the asynchronous
operation's status, because Windows PowerShell does not update that status even
when the hotspot comes up. If a build refuses to change the saved
configuration, the values are used for the current run instead; if that start is
refused as well, the hotspot is started from the configuration Windows had
already saved and the apply succeeds with a warning saying that the requested
settings were not used.

The *Hotspot* page also has *Start*, *Stop* and *Restart*. *Start* applies the
saved settings only when the hotspot is stopped (clicking it while running just
restores the "keep running" intent). *Stop* records that the hotspot should stay
off before asking Windows to stop it, so the sign-in watchdog does not bring it
back. *Restart* stops and then applies the saved settings. Some Windows builds
never complete `StopTetheringAsync` while the Settings toggle stops the hotspot
normally; when that happens the page reports the stop failure instead of
pretending the hotspot stopped.

*More settings* in the panel opens the *Hotspot* page, where the share source,
broadcast adapter, idle turn-off, tethering priority, live configuration and
connected-device details are available. The panel keeps the name, password,
security, band and sign-in switch for quick changes.

Windows always broadcasts the mobile hotspot name: the tethering API has no
hidden-network setting and Windows Settings offers no such switch, so the name
cannot be hidden from nearby devices. A neutral network name and a strong
password are the available mitigations; the panel and the Hotspot page say so
next to the settings.

The API exposes more than the Settings page summarises, and the Hotspot page
shows all of it: the full list of connected devices (MAC address and host
names) instead of only a count, the configuration Windows is actually
broadcasting, the sharing connection and broadcast adapter in use, and whether
Windows is willing to tether at all. The same information is available without
the page:

```text
zanhole-hotspot.exe --sources     list the connections the hotspot can share
zanhole-hotspot.exe --adapters    list the Wi-Fi adapters it can broadcast from
zanhole-hotspot.exe --clients     list connected devices (MAC and names)
zanhole-hotspot.exe --current     print what Windows is broadcasting
zanhole-hotspot.exe --capability  print tethering capability and idle setting
```

## Icons

The CLI, control panel, FTL engine, and setup executable each embed a
multi-resolution icon from `cpp/resources/icons`. Windows resource compiler
input is generated by CMake, so the icon data lives inside the executables and
no `.ico` file is needed at runtime or in the distribution archive.

## Packaging

`build.sh` (MinGW/Ninja from Git Bash) and `build.bat` (Visual Studio) build,
test and package the Windows port. Both write these artifacts to `dist/`:

* `Zan-hole-<version>-windows-x64.zip` - portable layout with `bin/zanhole.exe`,
  `bin/zanhole-FTL.exe`, `bin/zanhole-gui.exe`, `bin/zanhole-hotspot.exe`, plus
  `templates/`, README and license.
* `Zan-hole-Setup-<version>.exe` - a self-contained installer. It embeds the
  same payload with the executables under `bin/`, installs and configures
  Zan-hole, registers the `zanhole-FTL` service, and adds Desktop shortcuts for
  the control panel, command prompt and browser admin console. Run it elevated
  (it prompts for elevation when double-clicked).
* `Zan-hole-ControlPanel-<version>-windows-x64.zip` - the control panel on its
  own: `bin/zanhole-gui.exe` with the README, license and its own
  `FILE_ID.DIZ`, for copying onto a machine that already runs Zan-hole.
* `Zan-hole-ControlPanel-Setup-<version>.exe` - the same panel with its own
  installer. It looks for an existing Zan-hole installation, reports what it
  found and asks whether to continue before it deploys the panel and its
  shortcuts. It can also be run before Zan-hole itself is installed; nothing but
  `zanhole-gui.exe` and the shortcuts is written.

Set `BUILD_DIR` / `DIST_DIR` when running `build.sh` to use different output
directories.

## Signing

An unsigned executable from a publisher Windows has never seen is exactly what
Defender's machine-learning heuristics call a likely unwanted program, and
Zan-hole looks like one on purpose: it installs into a `bin` directory, runs
with LocalSystem, and registers scheduled tasks. Authenticode signing is what
tells Defender and SmartScreen who built the file and that it has not been
altered since.

**Which certificate.** For a build that other people install, use a
code-signing certificate from a public CA (OV is enough to name the publisher;
EV helps SmartScreen from day one) or Microsoft Trusted Signing, which issues
short-lived certificates per build and needs no exportable key. For an internal
or development build, `cpp/packaging/new-signing-cert.ps1` creates a
self-signed one -- a signature those machines trust, but one that builds no
reputation anywhere else:

```
powershell -File cpp\packaging\new-signing-cert.ps1
powershell -File cpp\packaging\trust-signing-cert.ps1 -CerPath "%LOCALAPPDATA%\Zan-hole\signing\zanhole-codesign.cer"   (elevated)
```

It creates `CN=Zan-hole Code Signing` (RSA 3072, SHA-256, code-signing EKU,
three years), keeps the private key in `Cert:\CurrentUser\My`, writes the public
half to `%LOCALAPPDATA%\Zan-hole\signing`, and the trust script installs it into
`LocalMachine\TrustedPublisher` (and `LocalMachine\Root`, because a self-signed
certificate has no CA to chain to). Pass `-PfxPath` and `-PfxPassword` to export
a PFX for a build machine, and `-MachineKey` to keep the key machine-wide.

**What the build needs.** `signtool.exe` from the Windows SDK, and one of:

* `-DZANHOLE_SIGN_THUMBPRINT=<thumbprint>` (or `ZANHOLE_SIGN_THUMBPRINT` in the
  environment) -- a certificate in `CurrentUser\My`, or in `LocalMachine\My`
  when it is only there; or
* `ZANHOLE_SIGN_PFX` and `ZANHOLE_SIGN_PFX_PASSWORD` -- a PFX file.

With either set, each executable is signed and verified after it links, and
`package.ps1` signs the binaries inside both zips and both installers, the
installers after their payload is appended. Without them the build still works
and says the executables are unsigned. Signatures are timestamped through
`http://timestamp.digicert.com` so they survive the certificate expiring; set
`ZANHOLE_SIGN_TIMESTAMP_URL` for another server or pass `-SkipTimestamp` for an
offline build. `SIGNTOOL` points the scripts at a different copy of signtool.

Signing does not replace an exclusion and none is added: a modified binary
fails verification, which is the point.

## zanhole-FTL

The build also produces `zanhole-FTL`, a C++ implementation of the FTL daemon
that runs natively on Windows as well as POSIX:

* filtering DNS server (UDP and TCP) with gravity, exact and regex rules,
  allowlist precedence, NULL/IP/NXDOMAIN/NODATA blocking modes, a TTL cache,
  upstream forwarding (including TCP fallback for truncated replies) and
  dnsmasq-style `zanhole.log` entries;
* CHAOS TXT discovery (`local.api.ftl`, `version.bind`);
* REST API under `/api/` covering authentication with password sessions,
  blocking control, summary statistics, recent query history, configuration,
  logs, gravity updates, search, allow/deny list management, local DNS and
  CNAME records, Teleporter archives, DHCP lease inspection/deletion, log and
  network flushing, version/host information, and `GET /api/diagnostics/firewall`
  listing the Windows Firewall rules Zan-hole installs for DNS, the web
  interface, DHCP and NTP;
* the official Zan-hole v6 AdminLTE interface embedded at `/admin/` with
  dashboard, query log, allow/deny management, settings, search and logs; its
  System settings page shows whether the DNS, web interface, DHCP, DHCPv6 and
  NTP firewall rules are installed, including the port and remote scope Windows
  reports for them;
* HTTPS for the web interface through the Windows Schannel stack, using a
  configured PKCS#12 certificate or a generated self-signed certificate;
* `--config` get/set against `zanhole.toml`, `sqlite3` passthrough to the real
  shell, `tag`/`version`/`branch`/`sigrtmin`/`test` modes, a `sweep-test-rules`
  mode that removes firewall rules a killed test left behind, and a Windows
  service entry point.

`zanhole install` copies `zanhole-FTL.exe` from beside `zanhole.exe` into
`%ProgramData%\Zan-hole\bin` and registers the `zanhole-FTL` service with
`sc.exe`. On POSIX the upstream binary is still downloaded as before. Blocking
rules come from `gravity.db` when `sqlite3` is available, with a plain-text
`files.blocklist` / `blocklist.txt` fallback for systems without it. On
Windows, FTL looks for `sqlite3.exe` on `PATH` and next to the binaries; set
`ZANHOLE_SQLITE` to use a specific build. Without a SQLite shell, gravity falls
back to the plain-text blocklist and group, client and list management is
unavailable.

Groups, clients and subscribed lists are stored in `gravity.db` and can be
created, edited, assigned to groups and deleted from the web interface,
including bulk deletion. A fresh installation subscribes to the blocklists the
distribution ships with, r0xd4n3t's Pihole Adlist
(`https://raw.githubusercontent.com/r0xd4n3t/pihole-adblock-lists/refs/heads/main/`
`pihole_adlists.txt`) and x-o-r-r-o's Mobile Ads
(`https://raw.githubusercontent.com/x-o-r-r-o/Pi-Hole-Block-Lists/refs/heads/`
`master/mobile-ads.txt`), in the Default group, and `Reset to default` on the
lists page restores them. DNS filtering honours those group assignments:
rules assigned to a group only apply to clients in that group, and disabled
groups are ignored. Local DNS records, CNAME records and Teleporter
import/export are implemented. DHCP settings (including static leases) and
lease inspection/deletion are exposed.

Not implemented: DNSSEC validation and IPv6 router advertisements. The
embedded interface is the official Zan-hole v6 UI; features still without a
backend show their normal empty/default state.

The DHCPv4 server is implemented: `dhcp.active` starts it on UDP port 67
(`dhcp.port`), it leases `dhcp.start`–`dhcp.end` with `dhcp.router`,
`dhcp.netmask`, `dhcp.domain` and `dhcp.leaseTime`, honours the static
assignments in `dhcp.hosts`, and can be limited to known clients with
`dhcp.ignoreUnknownClients`. It answers DISCOVER, REQUEST, RELEASE, DECLINE and
INFORM, and writes `dhcp.leases` in dnsmasq's format, so the DNS side answers
the names it hands out and the web interface lists and deletes the same leases.
Starting it adds the `Zan-hole DHCP` inbound UDP rule (for any remote address,
because clients send from 0.0.0.0 before they have one), and disabling it
removes that rule again.

The DHCPv6 server is implemented as well. `dhcp.ipv6 = true` starts it on UDP
port 547 (`dhcp.ipv6Port`) with the explicit pool `dhcp.ipv6Start`–
`dhcp.ipv6End`; there is no automatic prefix because Zan-hole does not send
Router Advertisements, so the router has to point clients here with the
managed/other flags. It answers SOLICIT (ADVERTISE, and REPLY when the client
asks for rapid commit), REQUEST, RENEW, REBIND, CONFIRM, RELEASE, DECLINE and
INFORMATION-REQUEST, keeps IA_NA leases per DUID and IAID, and stores them in
`dhcpv6.leases` (or `dhcp.ipv6LeaseFile`) next to a persisted server DUID.
DHCPv6 lease names are not yet added to the local DNS answers.

Application passwords are implemented: Settings → API asks `/api/auth/app` for
a fresh 32-character password, stores only its PBKDF2-SHA256 hash in
`webserver.api.app_pwhash`, and shows the plain password once. Posting that
password to `/api/auth` returns a session without a TOTP code (the normal
password still needs one), the session list marks it as an app login, and
replacing or clearing the hash signs existing sessions out.

Two-factor sign-in is implemented: `webserver.api.totp_secret` holds a base32
secret, the settings page enrols it with an authenticator app, and `/api/auth`
rejects a correct password until the current RFC 6238 code is supplied. The
JSONL sidecar keeps recent queries without requiring SQLite, and
`database.maxHistory` sets how many records it holds (2,000 by default, up to
1,000,000). An optional SNTP server answers time requests from the LAN when
`ntp.ipv4.active` is `true` (UDP port 123, or `ntp.port`); starting it adds the
`Zan-hole NTP` inbound UDP firewall rule for the local subnet, and turning it
off removes that rule again.

Backslashes are escaped in `zanhole.toml`, and configuration changes are written
directly to that file when FTL is not present.

The build produces `zanhole`, `zanhole-FTL`, and the `zanhole_tests` /
`zanhole_ftl_tests` test binaries.

* `zanhole` replaces the shell dispatcher and all of its subsystems.
* `zanhole-FTL` replaces the DNS filtering daemon and is installed as the
  Windows `zanhole-FTL` service (`zanhole-FTL -f` also runs in the foreground).
* `zanhole install` runs the installer (formerly `automated install/basic-install.sh`).
* `zanhole uninstall` runs the uninstaller (formerly `automated install/uninstall.sh`).
* `zanhole dns` checks the DNS servers configured on this computer's adapters and
  reports the ones that do not send their queries to Zan-hole, including an
  adapter that uses this Zan-hole alone: it works only while the service runs,
  so it is reported as having no fallback. `--fix` corrects what can be changed
  (needs an elevated prompt); `--adapter <name>` limits the run to one adapter
  and `--dry-run` only prints the commands. `--set` points every installed
  adapter at this Zan-hole (`127.0.0.1`, `::1`) and also needs an elevated
  prompt. Both keep the same backup resolver behind Zan-hole (`1.1.1.1` for
  IPv4, `2606:4700:4700::1111` for IPv6), so a stopped or restarting service
  does not take name resolution with it; `--backup <address>` replaces it
  (repeat for both families), and `--backup none` keeps Zan-hole alone, with
  `--fix` leaving adapters that already use Zan-hole only as they are. Windows
  lists `fec0:0:0:ffff::1`-`::3` on an interface that has no IPv6 resolver of
  its own; they are ignored as DNS servers everywhere and, because Windows
  stores nothing for them, are reported as "no DNS server" rather than as
  something to clear. The dashboard has an adapter DNS check panel that lists
  the same problems and offers a one-click fix for each one that can be
  changed, or Fix All for every adapter at once, and `zanhole debug` records
  the per-adapter verdict in its log.

Install with:

```sh
sudo cmake --install cpp/build
```

or copy `build/zanhole` to `/usr/local/bin/zanhole` and the `templates/` directory
to `/opt/zanhole/templates`.

## Design

* **No third-party libraries.** The JSON parser/serializer, SHA-1, process
  runner, HTTP client and SQLite plumbing are all local code.
* **SQLite** is accessed through the sqlite3 shell that ships with
  `zanhole-FTL` (falling back to a system `sqlite3`), exactly as the shell
  implementation did. This keeps the build dependency-free while still using
  the same database files and schema.
* **HTTP** uses libcurl when development headers are available at configure
  time (`ZANHOLE_HAVE_CURL`); otherwise it invokes the `curl` command line tool
  with an argv array (never a shell), matching the original scripts.
* **Subprocesses** are started with `fork`/`execv` (POSIX) or
  `CreateProcess` (Windows) and stdout/stderr are captured through temporary
  files, so large outputs cannot deadlock.
* **Paths** are centralised in `paths::` and can be overridden for testing:
  `ZANHOLE_DATA_DIR`, `ZANHOLE_CONFIG_DIR`, `ZANHOLE_INSTALL_DIR`, `ZANHOLE_BIN_DIR`,
  `ZANHOLE_REPO_DIR`, `ZANHOLE_LOG_DIR`, `ZANHOLE_RUN_DIR`, `ZANHOLE_WEB_ROOT`,
  `ZANHOLE_TEMPLATES_DIR`, `ZANHOLE_TEST_ROOT`, `ZANHOLE_FTL_BIN`, `ZANHOLE_SQLITE`.
* **Templates** (schema, migrations, service units, cron, logrotate, man page,
  bash completions) are installed under `/opt/zanhole/templates` and read from
  there at runtime.

## File-by-file mapping

| Original | C++ |
| --- | --- |
| `zanhole` | `src/main.cpp` (dispatch, aliases, root rules) |
| `zanhole-FTL` (DNS/API daemon) | `src/ftl_main.cpp`, `src/ftl_dns.cpp`, `src/ftl_api.cpp`, `src/ftl_engine.cpp` |
| Web interface | `src/web_admin.cpp` (RCDATA lookup), `cpp/web/admin/` (upstream v6 pages and assets) |
| `advanced/Scripts/COL_TABLE` | `src/core.cpp` (`col::`) |
| `advanced/Scripts/utils.sh` | `src/core.cpp`, `src/config.cpp` |
| `advanced/Scripts/api.sh` | `src/api.cpp` |
| `advanced/Scripts/list.sh` | `src/cmd_allowdeny.cpp` |
| `advanced/Scripts/query.sh` | `src/cmd_query.cpp`, `src/cmd_api.cpp` |
| `advanced/Scripts/zanholeCheckout.sh` | `src/cmd_checkout.cpp` |
| `advanced/Scripts/update.sh` | `src/cmd_update.cpp` |
| `advanced/Scripts/updatecheck.sh` | `src/cmd_version.cpp` (`cmd_updatecheck`) |
| `advanced/Scripts/zanholeLogFlush.sh` | `src/cmd_logflush.cpp` |
| `advanced/Scripts/zanholeNetworkFlush.sh` | `src/cmd_networkflush.cpp` |
| `advanced/Scripts/zanholeDebug.sh` | `src/cmd_debug.cpp` |
| `gravity.sh` | `src/cmd_gravity.cpp`, `src/gravity_parse.cpp` |
| `advanced/Scripts/gravity-db.sh` | `src/gravity_migrate.cpp`, `src/db.cpp` |
| `automated install/basic-install.sh` | `src/installer.cpp` |
| `automated install/uninstall.sh` | `src/uninstall.cpp` |
| `advanced/Templates/gravity.db.sql` | `templates/gravity.db.sql` |
| `advanced/Templates/gravity_copy.sql` | `templates/gravity_copy.sql` |
| `advanced/01-zanhole.conf` / `zanhole-FTL.conf` | replaced by `zanhole.toml` via `zanhole-FTL --config` |
| `advanced/zanhole.cron` | `templates/zanhole.cron` |
| `advanced/logrotate` | `templates/logrotate` |
| `advanced/zanhole-FTL.service` / `.systemd` / `.openrc` | `templates/` |
| `advanced/Templates/zanhole-FTL-prestart.sh` | `src/cmd_services.cpp` (`zanhole __prestart`) |
| `advanced/Templates/zanhole-FTL-poststop.sh` | `src/cmd_services.cpp` (`zanhole __poststop`) |
| `manpages/zanhole.8` | `templates/zanhole.8` |
| `advanced/bash-completion/*` | `templates/zanhole.bash`, `templates/zanhole-ftl.bash` |
| `test/` (BATS) | `tests/test_core.cpp` (unit tests); the BATS suite is unchanged |
| migrations | `templates/migrations/` (20 files, schema 1 → 21) |

## Behaviour notes

* Output strings, status symbols and exit codes follow the shell originals.
* Root-required commands print the same `sudo zanhole ...` hint and exit 1.
* Gravity re-executes itself as the `zanhole` user through `sudo -u zanhole`.
* Updatechecker runs as `zanhole` through `su -s /bin/sh zanhole -c`.
* The installer renders the cron schedule with randomized minutes/hours and
  writes a colour-free transcript to `/etc/zanhole/install.log`.
* The debug log redacts passwords and API tokens before writing.

## Not ported

DNSSEC validation remains out of scope: a validating resolver needs signature
verification, a DNSKEY/DS chain walk and NSEC/NSEC3 denial proofs for every
answer, which this port does not implement. The official Zan-hole v6 AdminLTE interface is served from embedded
resources, while the REST API and DNS engine implement the core dashboard,
query log, domain management, local DNS, Teleporter, settings and log
workflows; see the `zanhole-FTL` section above for the implemented subset.

## Verification

`ctest` covers the JSON parser, SHA-1 vectors, string helpers, domain and URL
parsing, the versions-file allowlist, TOML editing and time formatting. The FTL
suite (`zanhole_ftl_tests`) covers gravity/exact/regex matching, allowlist
precedence, the DNS wire format and TTL extraction.

On Windows the FTL clone was also exercised end to end on non-privileged ports:
filtered A/AAAA/suffix lookups, upstream forwarding, CHAOS TXT discovery, the
REST API (including password sessions and domain lists) and the CLI's
`zanhole api` round trip. HTTPS was exercised on a non-privileged port with a
generated self-signed certificate: password login, configuration and metrics
requests, dashboard pages (`data-tls`), certificate reuse across restarts and
rejection of plain HTTP on the TLS port. Installing the Windows service requires
an elevated prompt and was not exercised on this build host.
