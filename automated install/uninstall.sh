#!/usr/bin/env bash
# Zan-hole: A black hole for Internet advertisements
# (c) 2017 Pi-hole, LLC (https://pi-hole.net)
# Network-wide ad blocking via your own hardware.
#
# Completely uninstalls Zan-hole
#
# This file is copyright under the latest version of the EUPL.
# Please see LICENSE file for your rights under this license.

# shellcheck source="./advanced/Scripts/COL_TABLE"
source "/opt/zanhole/COL_TABLE"
# shellcheck source="./advanced/Scripts/utils.sh"
source "/opt/zanhole/utils.sh"
# getFTLConfigValue() from utils.sh

while true; do
    read -rp "  ${QST} Are you sure you would like to remove ${COL_BOLD}Zan-hole${COL_NC}? [y/N] " answer
    case ${answer} in
        [Yy]* ) break;;
        * ) echo -e "${OVER}  ${COL_GREEN}Uninstall has been canceled${COL_NC}"; exit 0;;
    esac
done

# Must be root to uninstall
str="Root user check"
if [[ ${EUID} -eq 0 ]]; then
    echo -e "  ${TICK} ${str}"
else
    echo -e "  ${CROSS} ${str}
        Script called with non-root privileges
        The Zan-hole requires elevated privileges to uninstall"
    exit 1
fi

# Get paths for admin interface, log files and database files,
# to allow deletion where user has specified a non-default location
ADMIN_INTERFACE_DIR=$(getFTLConfigValue "webserver.paths.webroot")$(getFTLConfigValue "webserver.paths.webhome")
FTL_LOG=$(getFTLConfigValue "files.log.ftl")
DNSMASQ_LOG=$(getFTLConfigValue "files.log.dnsmasq")
WEBSERVER_LOG=$(getFTLConfigValue "files.log.webserver")
ZANHOLE_DB=$(getFTLConfigValue "files.database")
GRAVITY_DB=$(getFTLConfigValue "files.gravity")
MACVENDOR_DB=$(getFTLConfigValue "files.macvendor")

ZAN_HOLE_LOCAL_REPO="/etc/.zanhole"
# Setting SKIP_INSTALL="true" to source the installer functions without running them
SKIP_INSTALL="true"
# shellcheck source="./automated install/basic-install.sh"
source "${ZAN_HOLE_LOCAL_REPO}/automated install/basic-install.sh"
# Functions and Variables sources from basic-install:
# package_manager_detect(), disable_service(), stop_service(),
# restart service() and is_command()
# ZAN_HOLE_CONFIG_DIR ZAN_HOLE_INSTALL_DIR ZAN_HOLE_LOCAL_REPO

removeMetaPackage() {
    # Purge Zan-hole meta package
    echo ""
    echo -ne "  ${INFO} Removing Zan-hole meta package...";
    eval "${PKG_REMOVE}" "zanhole-meta" &> /dev/null;
    echo -e "${OVER}  ${INFO} Removed Zan-hole meta package";
}

removeWebInterface() {
    # Remove the web interface of Zan-hole
    echo -ne "  ${INFO} Removing Web Interface..."
    rm -rf "${ADMIN_INTERFACE_DIR:-/var/www/html/admin/}" &> /dev/null
    echo -e "${OVER}  ${TICK} Removed Web Interface"
}

removeFTL() {
    # Remove FTL and stop any running FTL service
    if is_command "zanhole-FTL"; then
        # service stop & disable from basic_install.sh
        stop_service zanhole-FTL
        disable_service zanhole-FTL

        echo -ne "  ${INFO} Removing zanhole-FTL..."
        rm -f /etc/systemd/system/zanhole-FTL.service &> /dev/null
        if [[ -d '/etc/systemd/system/zanhole-FTL.service.d' ]]; then
            read -rp "  ${QST} FTL service override directory /etc/systemd/system/zanhole-FTL.service.d detected. Do you wish to remove this from your system? [y/N] " answer
            case $answer in
                [yY]*)
                    echo -ne "  ${INFO} Removing /etc/systemd/system/zanhole-FTL.service.d..."
                    rm -R /etc/systemd/system/zanhole-FTL.service.d &> /dev/null
                    echo -e "${OVER}  ${INFO} Removed /etc/systemd/system/zanhole-FTL.service.d"
                ;;
                *) echo -e "  ${INFO} Leaving /etc/systemd/system/zanhole-FTL.service.d in place.";;
            esac
        fi
        rm -f /etc/init.d/zanhole-FTL &> /dev/null
        rm -f /usr/bin/zanhole-FTL &> /dev/null
        echo -e "${OVER}  ${TICK} Removed zanhole-FTL"

        # Force systemd reload after service files are removed
        if is_command "systemctl"; then
            echo -ne "  ${INFO} Restarting systemd..."
            systemctl daemon-reload
            echo -e "${OVER}  ${TICK} Restarted systemd..."
        fi
    fi
}

removeCronFiles() {
    # Attempt to preserve backwards compatibility with older versions
    # to guarantee no additional changes were made to /etc/crontab after
    # the installation of zanhole, /etc/crontab.zanhole should be permanently
    # preserved.
    if [[ -f /etc/crontab.orig ]]; then
        mv /etc/crontab /etc/crontab.zanhole
        mv /etc/crontab.orig /etc/crontab
        restart_service cron
        echo -e "  ${TICK} Restored the default system cron"
        echo -e "  ${INFO} A backup of the most recent crontab is saved at /etc/crontab.zanhole"
    fi

    # Attempt to preserve backwards compatibility with older versions
    if [[ -f /etc/cron.d/zanhole ]];then
        rm -f /etc/cron.d/zanhole &> /dev/null
        echo -e "  ${TICK} Removed /etc/cron.d/zanhole"
    fi
}

removeZanholeFiles() {
    # Remove databases (including user specified non-default paths)
    rm -f "${ZANHOLE_DB:-/etc/zanhole/zanhole-FTL.db}" &> /dev/null
    rm -f "${GRAVITY_DB:-/etc/zanhole/gravity.db}" &> /dev/null
    rm -f "${MACVENDOR_DB:-/etc/zanhole/macvendor.db}" &> /dev/null

    # Remove zanhole config, repo and local files
    rm -rf "${ZAN_HOLE_CONFIG_DIR:-/etc/zanhole}" &> /dev/null
    rm -rf "${ZAN_HOLE_LOCAL_REPO:-/etc/.zanhole}" &> /dev/null
    rm -rf "${ZAN_HOLE_INSTALL_DIR:-/opt/zanhole}" &> /dev/null

    # Remove log files (including user specified non-default paths)
    # and rotated logs
    # Explicitly escape spaces, in case of trailing space in path before wildcard
    rm -f "$(printf '%q' "${FTL_LOG:-/var/log/zanhole/FTL.log}")*" &> /dev/null
    rm -f "$(printf '%q' "${DNSMASQ_LOG:-/var/log/zanhole/zanhole.log}")*" &> /dev/null
    rm -f "$(printf '%q' "${WEBSERVER_LOG:-/var/log/zanhole/webserver.log}")*" &> /dev/null

    # remove any remnant log-files from old versions
    rm -rf /var/log/*zanhole* &> /dev/null

    # remove log directory
    rm -rf /var/log/zanhole &> /dev/null

    # remove the zanhole command
    rm -f /usr/local/bin/zanhole &> /dev/null

    # remove Zan-hole's bash completion
    rm -f /etc/bash_completion.d/zanhole &> /dev/null
    rm -f /etc/bash_completion.d/zanhole-FTL &> /dev/null

    # Remove zanhole from sudoers for compatibility with old versions
    rm -f /etc/sudoers.d/zanhole &> /dev/null

    # Remove the git safe.directory entries added for the "zanhole"-user updatechecker
    for repo in "${ZAN_HOLE_LOCAL_REPO:-/etc/.zanhole}" "${ADMIN_INTERFACE_DIR:-/var/www/html/admin}"; do
        git config --system --unset-all --fixed-value safe.directory "${repo}" &> /dev/null
    done

    # Remove logrotate configuration for Zan-hole
    rm -f /etc/logrotate.d/zanhole &> /dev/null

    # Remove remnants from older Zan-hole versions: the logrotate config used to
    # live in /etc/zanhole/, and logrotate state was tracked in a Zan-hole-specific
    # file instead of the system's default state file
    rm -f /etc/zanhole/logrotate &> /dev/null
    rm -f /var/lib/logrotate/zanhole &> /dev/null

    echo -e "  ${TICK} Removed config files"
}

removeManPage() {
    # If the zanhole manpage exists, then delete
    if [[ -f /usr/local/share/man/man8/zanhole.8 ]]; then
        rm -f /usr/local/share/man/man8/zanhole.8 /usr/local/share/man/man8/zanhole-FTL.8 /usr/local/share/man/man5/zanhole-FTL.conf.5
        # Rebuild man-db if present
        if is_command "mandb"; then
            mandb -q &>/dev/null
        fi
        echo -e "  ${TICK} Removed zanhole man page"
    fi
}

removeUser() {
    # If the zanhole user exists, then remove
    if id "zanhole" &> /dev/null; then
        if userdel -r zanhole 2> /dev/null; then
            echo -e "  ${TICK} Removed 'zanhole' user"
        else
            echo -e "  ${CROSS} Unable to remove 'zanhole' user"
        fi
    fi

    # If the zanhole group exists, then remove
    if getent group "zanhole" &> /dev/null; then
        if groupdel zanhole 2> /dev/null; then
            echo -e "  ${TICK} Removed 'zanhole' group"
        else
            echo -e "  ${CROSS} Unable to remove 'zanhole' group"
        fi
    fi
}

restoreResolved() {
    # Restore Resolved from saved configuration, if present
    if [[ -e /etc/systemd/resolved.conf.orig ]] || [[ -e /etc/systemd/resolved.conf.d/90-zan-hole-disable-stub-listener.conf ]]; then
        cp -p /etc/systemd/resolved.conf.orig /etc/systemd/resolved.conf &> /dev/null || true
        rm -f /etc/systemd/resolved.conf.d/90-zan-hole-disable-stub-listener.conf &> /dev/null
        systemctl reload-or-restart systemd-resolved
    fi
}

completionMessage() {
    echo -e "\\n   We're sorry to see you go, but thanks for checking out Zan-hole!
       If you need help, reach out to us on GitHub, Discourse, Reddit or Twitter
       Reinstall at any time: ${COL_BOLD}curl -sSL https://install.zanhole.com | bash${COL_NC}

      ${COL_RED}Please reset the DNS on your router/clients to restore internet connectivity${COL_NC}
      ${INFO} Zan-hole's meta package has been removed, use the 'autoremove' function from your package manager to remove unused dependencies${COL_NC}
      ${COL_GREEN}Uninstallation Complete! ${COL_NC}"
}

######### SCRIPT ###########
# The ordering here allows clean uninstallation with nothing
# removed before anything that depends upon it.
# eg removeFTL relies on scripts removed by removeZanholeFiles
# removeUser relies on commands removed by removeMetaPackage
package_manager_detect
removeWebInterface
removeCronFiles
restoreResolved
removeManPage
removeFTL
removeUser
removeMetaPackage
removeZanholeFiles
completionMessage
