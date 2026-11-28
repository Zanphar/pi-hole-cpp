# Requirements

This document describes what is needed to run the C++ port of Zan-hole on
Windows, and what is needed to build it from source. It complements the
[main README](README.md) and [`cpp/README.md`](cpp/README.md), which cover the
feature set and the design.

The port replaces the shell core with native Windows executables:

| Executable | Role |
| --- | --- |
| `zanhole.exe` | Command line interface (install, gravity, allow/deny, config, update, debug) |
| `zanhole-FTL.exe` | Filtering DNS server, REST API, and the embedded AdminLTE web interface |
| `zanhole-gui.exe` | Elevated control panel (blocking switch, service start/stop, DNS port and upstreams) |
| `Zan-hole-Setup-<version>.exe` | Self-contained installer with the payload embedded |
| `Zan-hole-ControlPanel-Setup-<version>.exe` | Installer for the control panel on its own |

Nothing outside the packaged files is required at runtime: the web interface,
fonts, icons and TLS are all built in. There is no PHP, lighttpd, Lua, MySQL,
.NET or Visual C++ redistributable dependency.

## Minimum

| Item | Minimum |
| --- | --- |
| Operating system | Windows 10 x64 (version 1809 or newer) or Windows 11 x64 |
| Processor | x64, 2 cores |
| Memory | 512 MB system RAM (the daemon itself uses about 25 MB) |
| Disk space | 200 MB free |
| Privileges | Administrator to install, to run the `zanhole-FTL` service, and to bind ports 53 and 80 |
| Network | IPv4 connectivity to at least one upstream DNS resolver |
| Browser | Chromium 111+ (Chrome/Edge), Firefox 121+, or Safari 16.4+ |
| JavaScript | Enabled, with cookies and local storage |
| DNS tools | `curl.exe` for blocklist downloads (included with Windows 10 1803+) |
| Blocklists | `sqlite3.exe` for `gravity.db` (see below) |

The DNS engine and CLI are compiled against the Windows 7 API level, but only
Windows 10/11 x64 is built, packaged and tested. Windows 7, 8.1 and 32-bit
Windows are not supported targets.

### `sqlite3.exe`

Gravity, group/client/list management, local DNS records and Teleporter store
their data in `gravity.db` through the `sqlite3` shell.

- With `sqlite3.exe` available, gravity builds the database and the group,
  client and list pages work.
- Without it, gravity falls back to a plain-text `blocklist` file and group,
  client and list management is unavailable.
- `zanhole install` looks for `sqlite3.exe` on `PATH`, next to the binaries and
  in the Zan-hole directories, and tries to install it with `winget`
  (`SQLite.SQLite`) when `winget` is present. Set `ZANHOLE_SQLITE` to point at a
  specific build.

## Recommended

| Item | Recommended |
| --- | --- |
| Operating system | Windows 11 x64, fully updated (or Windows 10 22H2) |
| Processor | x64, 4 cores or more |
| Memory | 2 GB or more system RAM; 4 GB+ when serving a busy network |
| Disk space | 2 GB free, more if you subscribe to large blocklists |
| Installation method | `Zan-hole-Setup.exe` (installs the service, shortcuts and paths) |
| Address | A static IPv4 address on the machine running Zan-hole |
| Upstream DNS | Two resolvers, for example `1.1.1.1` and `9.9.9.9` |
| Browser | Current Chrome, Edge or Firefox on the same LAN |
| HTTPS | Port `443s` with a certificate your devices trust |

Set an admin password (`webserver.api.password`) after installation. With no
password the dashboard and API are open to every device that can reach the
machine.

## Network and ports

| Port | Protocol | Purpose |
| --- | --- | --- |
| 53 | UDP and TCP | DNS service for clients (both transports are implemented) |
| 80 | TCP | Web interface and REST API, default `webserver.port` |
| 443 | TCP | Web interface and REST API when using a TLS port such as `443s` |

Outbound access is needed to:

- the configured upstream DNS servers (usually port 53, TCP fallback included);
- the blocklist URLs during a gravity run (HTTP/HTTPS);
- the Zan-hole release endpoints when checking for updates.

If other devices should use this machine as their DNS server, allow inbound
53/tcp and 53/udp through Windows Firewall and set `dns.listeningMode`
accordingly (the default `LOCAL` only answers the local subnet). Change the
DHCP settings on your router so clients receive this machine's address as their
DNS server; the DHCP server itself is not implemented by this port.

HTTPS on Windows terminates in `zanhole-FTL` through Schannel. A missing
certificate is generated as a password-less self-signed PFX for the computer
name (RSA 2048, 10 years), so HTTPS works immediately but browsers warn until
the certificate is trusted or replaced with a CA-issued PFX.

## Browser requirements

The embedded interface is the official Zan-hole v6 AdminLTE UI. It needs:

- `EventSource` for the live sidebar status stream;
- `BroadcastChannel` to share the blocking state between open tabs;
- `localStorage` for the settings level and the light/dark appearance;
- `:has()` and `color-mix()` CSS selectors used by the modern skin;
- current JavaScript syntax (optional chaining, nullish assignment).

That means Chrome/Edge 111 or newer, Firefox 121 or newer, or Safari 16.4 or
newer. Older browsers fail earlier in practice — some asset URLs are still
stamped and the login page renders, but the dashboard and settings pages may
not work correctly. Dark mode is available per browser (light, dark, or follow
the system) independently of `webserver.interface.theme`.

## Installing

1. Run `Zan-hole-Setup-<version>.exe` from an elevated account (it prompts for
   elevation) or unpack `Zan-hole-<version>-windows-x64.zip` and run
   `zanhole install` from an elevated prompt.
   Any existing Zan-hole installation is uninstalled first — the service, the
   binaries, the scheduled tasks, the configuration and the databases — so the
   result is always a complete, fresh installation.
2. The installer writes `zanhole.toml` and the data directories, copies the
   binaries to `%ProgramData%\Zan-hole\bin`, registers the `zanhole-FTL` service
   (Automatic start, LocalSystem), and creates the gravity, update and flush
   scheduled tasks.
3. Open `http://localhost/admin/` (or `https://localhost/admin/` with a TLS
   port), set a password, and point your router or clients at this machine.

### Checking and repairing an installation

`zanhole install --check` reports whether Zan-hole is installed and what is
missing, without changing anything or needing an elevated prompt. It exits 0
for a complete installation, 1 when Zan-hole is not installed and 2 when it is
installed but needs repair.

`zanhole install --upgrade` replaces the binaries and templates in place, and
`zanhole install --repair` (also `zanhole -r`) repairs an installation in place
after listing what it found missing or stopped. Both keep `zanhole.toml` and the
query history; `gravity.db` is rebuilt by the gravity run, which copies the
groups, clients, blocklist subscriptions and allow/deny entries into the new
database. A table gravity does not know is not carried over — it remains only in
`gravity_old.db` and the `gravity_backups` copies. Only a plain `zanhole install`
removes the previous installation first. The installer also registers the `zanhole-FTL`
service with Windows failure recovery, so a crashed daemon is restarted instead
of leaving the computer without DNS. An adapter that resolves through this
Zan-hole alone is repaired the same way: the backup resolver `zanhole dns --set`
installs is added behind it, so stopping or disabling the service no longer
leaves the machine without a resolver.

The control panel can also be installed on its own from
`Zan-hole-ControlPanel-Setup-<version>.exe`. It checks whether Zan-hole is
already installed, reports what it found and asks whether to continue, then
deploys only `zanhole-gui.exe` and its shortcuts; the service, the scheduled
tasks and the configuration are left alone, so it works both over an existing
installation and before the product itself is installed.

Installed paths:

| Purpose | Path |
| --- | --- |
| Configuration | `%ProgramData%\Zan-hole\etc` (`zanhole.toml`, `gravity.db`) |
| Logs | `%ProgramData%\Zan-hole\logs` |
| Binaries | `%ProgramData%\Zan-hole\bin` |
| Data | `%ProgramData%\Zan-hole` (`zanhole-FTL-queries.jsonl`) |

## Building from source

| Requirement | Detail |
| --- | --- |
| CMake | 3.16 or newer |
| C++ compiler | C++20: Visual Studio 2022 (MSVC) or MinGW-w64 (GCC 10+) |
| Build tool | Ninja (used by `build.sh`) or the Visual Studio generator |
| Windows SDK | Required for the resource compiler, icons and embedded web assets |
| Packaging | PowerShell 5.1+ (`cpp/packaging/package.ps1`), Git Bash for `build.sh` |
| Third-party libraries | None required; libcurl is used automatically when found, otherwise the `curl` command line tool is used |

```powershell
cmake -S cpp -B cpp/build -G "Visual Studio 17 2022"
cmake --build cpp/build --config Release
ctest --test-dir cpp/build -C Release --output-on-failure
```

or, from Git Bash:

```sh
cmake -S cpp -B cpp/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build
ctest --test-dir cpp/build --output-on-failure
```

`build.sh` (MinGW/Ninja, run from Git Bash) also runs the tests and packages
the ZIP and `Zan-hole-Setup-<version>.exe` into `dist/` through
`cpp/packaging/package.ps1`. With the Visual Studio generator, call the
packaging script yourself after building `Release`.

### Build footprint

Measured with the default Release build on Windows:

| Artifact | Size |
| --- | --- |
| `zanhole-FTL.exe` (includes the embedded web interface) | about 60 MB |
| `zanhole.exe` | about 4.5 MB |
| `zanhole-gui.exe` | about 3.4 MB |
| Packaged `Zan-hole-<version>-windows-x64.zip` | about 3.3 MB |

The executables link the C++ runtime statically, so the installed binaries do
not need MinGW or Visual C++ runtime DLLs.

## Testing requirements

- `ctest` runs three test targets: `core`, `ftl`, and `windows_service`.
- `windows_service` installs an isolated service under a temporary root and
  needs an elevated Windows shell; it reports "skipped" otherwise and has a
  240-second timeout.
- The upstream BATS suite (`test/run.sh --distro debian_12`) is unchanged and
  needs Docker with buildx and a bash shell. It tests the shell tree, not the
  C++ port.
- Shell code is linted with `shellcheck` in CI.
- Use Unix (LF) line endings.

## Not implemented

Do not plan a deployment around these upstream FTL features; the pages show
their empty or default state:

- DNSSEC validation (`dns.dnssec` is stored but answers are never validated or
  marked secure);
- IPv6 router advertisements (DHCPv6 itself is implemented and needs a router
  that sets the managed/other flags).

Long-term query storage in `zanhole-FTL.db` is implemented: queries are copied
into the file through the system SQLite (`winsqlite3.dll` on Windows), read back
with `GET /api/database/queries`, and pruned after `database.maxDBdays`.
`database.maxHistory` still sizes the JSONL sidecar used for the recent ring.

DHCPv6 uses `dhcp.ipv6` with the explicit `dhcp.ipv6Start`–`dhcp.ipv6End` pool
on UDP 547 (`dhcp.ipv6Port`) and keeps DUID/IAID leases in `dhcpv6.leases`.

App-password authentication is implemented through `webserver.api.app_pwhash`:
`/api/auth/app` proposes a password, logging in with it skips the TOTP code, and
the normal password still requires the second factor.

Every entry of a comma-separated `webserver.port` list is bound, so `80o,443os`
serves HTTP and HTTPS at the same time. The optional SNTP server answers LAN
clients when `ntp.ipv4.active` is `true`; it adds the `Zan-hole NTP` inbound UDP
rule to Windows Firewall on start and removes it when time serving is off. A port change requires restarting
`zanhole-FTL`.

The DHCPv4 server listens on UDP 67 when `dhcp.active` is `true`, leases
`dhcp.start`–`dhcp.end`, honours `dhcp.hosts`, and writes `dhcp.leases` in
dnsmasq's format. It adds the `Zan-hole DHCP` inbound UDP rule to Windows
Firewall (from any remote address, since clients have none yet), and disabling
it removes that rule again.
