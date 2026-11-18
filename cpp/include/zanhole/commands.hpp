// Command entry points for the Zan-hole CLI.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <vector>

namespace zanhole {

int cmd_help();
int cmd_version();
int cmd_query(const std::vector<std::string>& args);
int cmd_status(const std::vector<std::string>& args);
int cmd_allowdeny(const std::vector<std::string>& args);
int cmd_enable(bool enable, const std::vector<std::string>& args);
int cmd_logging(const std::vector<std::string>& args);
int cmd_logflush(const std::vector<std::string>& args);
int cmd_networkflush(const std::vector<std::string>& args);
int cmd_dns(const std::vector<std::string>& args);
int cmd_api(const std::vector<std::string>& args);
int cmd_gravity(const std::vector<std::string>& args);
int cmd_update(const std::vector<std::string>& args);
int cmd_updatecheck(const std::vector<std::string>& args);
int cmd_checkout(const std::vector<std::string>& args);
int cmd_debug(const std::vector<std::string>& args);
int cmd_uninstall(const std::vector<std::string>& args);
int cmd_setpassword(const std::vector<std::string>& args);
int cmd_tail(const std::vector<std::string>& args);
int cmd_tricorder();
// Everything a broken installation can be diagnosed from in one read-only pass:
// the `install --check` verdict, each shortcut's target, the service events of
// this boot, Defender's recent detections and the tail of FTL.log.
int cmd_doctor();
int cmd_reload(bool lists);
int cmd_truncate(const std::string& path);
int cmd_prestart();
int cmd_poststop();

// installer.cpp / uninstall.cpp
int installer_run(const std::vector<std::string>& args);
// The everyday, offline repair: restores the binaries gone from the bin
// directory (the Desktop and Start Menu shortcuts, and the service, are drawn
// from them) and rewrites the shortcuts. `install --repair` stays the full
// in-place rebuild.
int repair_run(const std::vector<std::string>& args);
int uninstall_run(const std::vector<std::string>& args);

// Removes an existing installation.  `farewell` prints the end-user messaging of
// a deliberate uninstall; `remove_self` also deletes the running binary, which
// the installer must keep because it is the copy being installed from.
int uninstall_remove(bool farewell, bool remove_self);

}  // namespace zanhole
