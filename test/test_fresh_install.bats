#!/usr/bin/env bats
# Full-install test — runs in a dedicated container so no teardown is needed.
# Verifies that all files written by the installer are readable by the zanhole user.

load 'libs/bats-support/load'
load 'libs/bats-assert/load'
load 'libs/bats-file/load'
load 'libs/bats-mock/stub'
load 'bats_helper.bash'

INFO="[i]"
FTL_BRANCH="development"

@test "fresh install: all necessary files are readable by zanhole user" {
    # bats-mock prepends $BATS_MOCK_BINDIR to PATH at load time but only
    # creates the directory on the first stub call.  We write scripts directly
    # so create it ourselves.
    mkdir -p "${BATS_MOCK_BINDIR}"

    # dialog — suppress any TUI calls; with a TTY allocated an uncaught dialog
    # invocation would block the test waiting for input
    printf '#!/bin/bash\nexit 0\n' > "${BATS_MOCK_BINDIR}/dialog"
    chmod +x "${BATS_MOCK_BINDIR}/dialog"

    # git — let every subcommand run for real except 'pull', which we suppress
    # so the test has no dependency on outbound network access
    local real_git
    real_git="$(type -P git)"
    cat > "${BATS_MOCK_BINDIR}/git" <<EOF
#!/bin/bash
case "\$1" in
    pull) exit 0 ;;
    *)                    exec "${real_git}" "\$@" ;;
esac
EOF
    chmod +x "${BATS_MOCK_BINDIR}/git"

    # systemctl / rc-service — accept any service-management call silently
    printf '#!/bin/bash\nexit 0\n' > "${BATS_MOCK_BINDIR}/systemctl"
    chmod +x "${BATS_MOCK_BINDIR}/systemctl"
    printf '#!/bin/bash\nexit 0\n' > "${BATS_MOCK_BINDIR}/rc-service"
    chmod +x "${BATS_MOCK_BINDIR}/rc-service"

    command -v apt-get > /dev/null && apt-get install -qq man || true
    command -v dnf > /dev/null && dnf install -y man || true
    command -v yum > /dev/null && yum install -y man || true
    command -v apk > /dev/null && apk add mandoc man-pages || true

    echo "${FTL_BRANCH}" > /etc/zanhole/ftlbranch

    run bash -c "
        export TERM=xterm
        export DEBIAN_FRONTEND=noninteractive
        umask 0027
        source /opt/zanhole/basic-install.sh > /dev/null
        runUnattended=true
        main
        /opt/zanhole/zanhole-FTL-prestart.sh
    "
    assert_success

    local maninstalled=true
    if [[ "${output}" == *"${INFO} man not installed"* ]] || [[ "${output}" == *"${INFO} man pages not installed"* ]]; then
        maninstalled=false
    fi

    # Verify files exist before checking user-level read permission.
    assert_dir_exists  /etc/zanhole
    assert_file_exists /etc/zanhole/dhcp.leases
    assert_file_exists /etc/zanhole/install.log
    assert_file_exists /etc/zanhole/versions
    assert_file_exists /etc/zanhole/macvendor.db
    assert_file_exists /etc/init.d/zanhole-FTL

    if [[ "${maninstalled}" == "true" ]]; then
        assert_dir_exists  /usr/local/share/man
        assert_dir_exists  /usr/local/share/man/man8
        assert_file_exists /usr/local/share/man/man8/zanhole.8
    fi

    assert_file_exists /etc/cron.d/zanhole

    # Verify the zanhole user can actually read the files (bats-file checks as
    # the current process user; _check_perm runs the test as the zanhole user).
    local zanholeuser="zanhole"
    _check_perm() { su -s /bin/bash -c "test -${1} ${2}" -p ${zanholeuser}; }

    run _check_perm r /etc/zanhole; assert_success
    run _check_perm x /etc/zanhole; assert_success
    run _check_perm r /etc/zanhole/dhcp.leases; assert_success
    run _check_perm r /etc/zanhole/install.log; assert_success
    run _check_perm r /etc/zanhole/versions; assert_success
    # zanhole -v reads the versions file as the calling user, so it has to be
    # readable by all users, not only by the zanhole user
    run su -s /bin/bash -c "test -r /etc/zanhole/versions" -p nobody; assert_success
    run _check_perm r /etc/zanhole/macvendor.db; assert_success
    run _check_perm x /etc/init.d/zanhole-FTL; assert_success
    run _check_perm r /etc/init.d/zanhole-FTL; assert_success

    if [[ "${maninstalled}" == "true" ]]; then
        run _check_perm x /usr/local/share/man; assert_success
        run _check_perm r /usr/local/share/man; assert_success
        run _check_perm x /usr/local/share/man/man8; assert_success
        run _check_perm r /usr/local/share/man/man8; assert_success
        run _check_perm r /usr/local/share/man/man8/zanhole.8; assert_success
    fi

    run _check_perm x /etc/cron.d/; assert_success
    run _check_perm r /etc/cron.d/; assert_success
    run _check_perm r /etc/cron.d/zanhole; assert_success

    local dirs
    dirs=$(find /etc/.zanhole/ -type d -not -path '*/.*' 2>/dev/null || true)
    while IFS= read -r dir; do
        [[ -z "${dir}" ]] && continue
        assert_dir_exists "${dir}"
        run _check_perm r "${dir}"; assert_success
        run _check_perm x "${dir}"; assert_success
        local files
        files=$(find "${dir}" -maxdepth 1 -type f -exec echo {} \; 2>/dev/null || true)
        while IFS= read -r file; do
            [[ -z "${file}" ]] && continue
            assert_file_exists "${file}"
            run _check_perm r "${file}"; assert_success
        done <<< "${files}"
    done <<< "${dirs}"
}

# The tests below build on the state left behind by the install test above.
require_installed() {
    [[ -x /opt/zanhole/updatecheck.sh && -x /usr/bin/zanhole-FTL ]] || skip "needs the fresh install from the first test"
}

@test "fresh install: the Default group is seeded with the installer's description" {
    require_installed
    assert_file_exists /etc/zanhole/gravity.db

    # The installer builds gravity.db from advanced/Templates/gravity.db.sql, so
    # this is the description a new installation shows for the Default group.
    run bash -c 'zanhole-FTL sqlite3 -ni /etc/zanhole/gravity.db "SELECT description FROM \"group\" WHERE id = 0;"'
    assert_success
    assert_output "The default group that is created when installed on this system"
}

@test "fresh install: git trusts the Core and Web repositories for the zanhole user" {
    require_installed

    run git config --system --get-all safe.directory
    assert_line "/etc/.zanhole"
    assert_line "/var/www/html/admin"
}

@test "fresh install: updatecheck.sh started as root writes the versions file as the zanhole user" {
    require_installed
    rm -f /etc/zanhole/versions

    run /opt/zanhole/updatecheck.sh
    assert_success

    run stat -c '%a %U' /etc/zanhole/versions
    assert_output "644 zanhole"
    run cat /etc/zanhole/versions
    assert_line --partial "FTL_VERSION="
    # The local Core version needs git to trust the (root-owned) repository for the zanhole user
    refute_line "CORE_VERSION=null"
}

@test "fresh install: updatecheck.sh started as root does its work as the zanhole user" {
    require_installed
    # Make /etc/zanhole writable by root only. If the script really hands over to
    # the zanhole user it cannot create its temporary file there and must fail
    # without writing anything; running as root it would succeed.
    rm -f /etc/zanhole/versions
    chown root:root /etc/zanhole

    run /opt/zanhole/updatecheck.sh
    chown zanhole:zanhole /etc/zanhole

    assert_failure
    assert [ ! -e /etc/zanhole/versions ]
}

@test "fresh install: updatecheck.sh replaces a symlink at the versions path instead of following it" {
    require_installed
    printf 'secret' > /root/ghsa-canary
    chmod 0600 /root/ghsa-canary
    rm -f /etc/zanhole/versions
    ln -s /root/ghsa-canary /etc/zanhole/versions

    run /opt/zanhole/updatecheck.sh
    assert_success

    run stat -c '%a %U' /root/ghsa-canary
    assert_output "600 root"
    run cat /root/ghsa-canary
    assert_output "secret"
    assert_file_exists /etc/zanhole/versions
    assert [ ! -L /etc/zanhole/versions ]
    rm -f /root/ghsa-canary
}

@test "fresh install: updatecheck.sh replaces a symlink to a directory at the versions path" {
    require_installed
    mkdir -p /root/ghsa-dir
    chown zanhole /root/ghsa-dir
    rm -f /etc/zanhole/versions
    ln -s /root/ghsa-dir /etc/zanhole/versions

    run /opt/zanhole/updatecheck.sh
    assert_success

    assert [ ! -L /etc/zanhole/versions ]
    assert [ -f /etc/zanhole/versions ]
    assert [ -z "$(ls -A /root/ghsa-dir)" ]
    rm -rf /root/ghsa-dir
}
