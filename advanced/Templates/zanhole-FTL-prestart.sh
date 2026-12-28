#!/usr/bin/env sh

# The published pihole-FTL binary has /etc/pihole, /var/log/pihole and
# /run/pihole/FTL.sock compiled in. Link these to Zan-hole's paths so the
# binary and the scripts use the same files.
install -d -m 755 /etc/zanhole /var/log/zanhole
install -d -m 755 -o zanhole -g zanhole /run/zanhole
[ -e /etc/pihole ] || [ -L /etc/pihole ] || ln -s /etc/zanhole /etc/pihole
[ -e /var/log/pihole ] || [ -L /var/log/pihole ] || ln -s /var/log/zanhole /var/log/pihole
[ -e /run/pihole ] || [ -L /run/pihole ] || ln -s /run/zanhole /run/pihole

# Ensure that permissions are set so that zanhole-FTL can edit all necessary files
mkdir -p /var/log/zanhole
chown -R zanhole:zanhole /etc/zanhole/ /var/log/zanhole/

# Set permissions on everything below /etc/zanhole and /var/log/zanhole:
#   directories:           rwxr-xr-x (so zanhole can access subdirs)
#   files:                 rw-r----- (u+rw g+r)
#   TLS .pem/.crt files:   rw------- (u+rw *only*, they may contain private keys)
#
# The chown above made the zanhole user the owner of both trees, so zanhole can
# rearrange them freely. find only builds a list of paths and chmod acts on
# them afterwards, so if root ran these, zanhole could swap an entry for a symlink
# in between and root's chmod would follow it, changing the permissions of a file
# zanhole has no business touching (e.g. /etc/shadow). So drop privileges and let
# the zanhole user do it: it owns everything below these directories, and a
# symlink pointing anywhere else only results in a permission error.
# A failure here is deliberately non-fatal so it can never prevent FTL starting.
su -s /bin/sh zanhole -c '
    find /etc/zanhole/ /var/log/zanhole/ -type d -exec chmod 0755 {} +
    find /etc/zanhole/ /var/log/zanhole/ -type f ! \( -name "*.pem" -o -name "*.crt" \) -exec chmod 0640 {} +
    find /etc/zanhole/ -type f \( -name "*.pem" -o -name "*.crt" \) -exec chmod 0600 {} +
' || true

# Ensure the version and DHCP lease files exist and are readable by all local
# users (so that e.g. `zanhole -v` works). This has to come after the find
# commands above, which would reset the version file to 0640.
#
# /etc/zanhole is owned by the unprivileged "zanhole" user, who could plant a
# symlink at either path pointing at a file only root can write. If root then
# touched/chmod-ed the path it would follow the symlink and modify the target
# (GHSA-xch2-4qxw-g5vj). So drop privileges and let the zanhole user do it:
#   touch - creates the file if it is missing, otherwise leaves it as is
#   chmod - sets the mode to rw-r--r--
# Should the path be a symlink to something zanhole has no rights to, both
# commands simply fail with a permission error and the target is left untouched.
# A failure here is deliberately non-fatal so it can never prevent FTL starting.
# su is needed to change user; both files are handled in a single call.
su -s /bin/sh zanhole -c 'touch /etc/zanhole/versions /etc/zanhole/dhcp.leases && chmod 0644 /etc/zanhole/versions /etc/zanhole/dhcp.leases' || true

# Touch files to ensure they exist (create if non-existing, preserve if existing)
# Hardcoded PID path — see GHSA-6w8x-p785-6pm4
[ -f /run/zanhole-FTL.pid ] || install -D -m 644 -o zanhole -g zanhole /dev/null /run/zanhole-FTL.pid
[ -e /run/pihole-FTL.pid ] || [ -L /run/pihole-FTL.pid ] || ln -s /run/zanhole-FTL.pid /run/pihole-FTL.pid
