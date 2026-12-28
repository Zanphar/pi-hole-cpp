#!/usr/bin/env bats
# Core installer tests — package manager, cache, dependencies

load 'libs/bats-support/load'
load 'libs/bats-assert/load'
load 'libs/bats-mock/stub'
load 'bats_helper.bash'

TICK="[✓]"
CROSS="[✗]"
INFO="[i]"



@test "installer exits when no supported package manager found" {
    [[ -e /usr/bin/apt-get ]] && mv /usr/bin/apt-get /usr/bin/apt-get.disabled
    [[ -e /usr/bin/rpm ]]     && mv /usr/bin/rpm /usr/bin/rpm.disabled
    [[ -e /sbin/apk ]]        && mv /sbin/apk /sbin/apk.disabled

    run bash -c "
        source /opt/zanhole/basic-install.sh
        package_manager_detect
    "

    assert_output --partial "${CROSS} No supported package manager found"
    assert_failure

    # Restore package managers for other tests
    [[ -e /usr/bin/apt-get.disabled ]] && mv -f /usr/bin/apt-get.disabled /usr/bin/apt-get || true
    [[ -e /usr/bin/rpm.disabled ]]     && mv -f /usr/bin/rpm.disabled /usr/bin/rpm         || true
    [[ -e /sbin/apk.disabled ]]        && mv -f /sbin/apk.disabled /sbin/apk               || true
}

@test "installer continues when SELinux config file does not exist" {
    run bash -c "
        rm -f /etc/selinux/config
        source /opt/zanhole/basic-install.sh
        checkSelinux
    "
    assert_output --partial "${INFO} SELinux not detected"
    assert_success
}

@test "package cache update succeeds without errors" {
    run bash -c "
        source /opt/zanhole/basic-install.sh
        package_manager_detect
        update_package_cache
    "
    assert_output --partial "${TICK} Update local cache of available packages"
    refute_output --partial "error"
}

@test "package cache update reports failure correctly" {
    stub apt-get "update : return 1"

    run bash -c "
        source /opt/zanhole/basic-install.sh
        package_manager_detect
        update_package_cache
    "
    assert_output --partial "${CROSS} Update local cache of available packages"
    assert_output --partial "Error: Unable to update package cache."

    unstub apt-get 2>/dev/null || true
}

@test "OS can install required Zan-hole dependency packages" {
    run bash -c "
        source /opt/zanhole/basic-install.sh
        package_manager_detect
        update_package_cache
        build_dependency_package
        install_dependent_packages
    "
    refute_output --partial "No package"
    assert_success
}

@test "OS can install and uninstall the Zan-hole meta package" {
    run bash -c "
        export DEBIAN_FRONTEND=noninteractive
        source /opt/zanhole/basic-install.sh
        package_manager_detect
        update_package_cache
        build_dependency_package
        install_dependent_packages
    "
    assert_success

    run bash -c "
        export DEBIAN_FRONTEND=noninteractive
        source /opt/zanhole/basic-install.sh
        package_manager_detect
        eval \"\${PKG_REMOVE}\" zanhole-meta
    "
    assert_success
}

@test "installer treats a legacy zanhole.toml as an existing installation" {
    local config_dir="${BATS_TEST_TMPDIR}/etc"
    mkdir -p "${config_dir}"
    printf '[dns]\nupstreams = ["1.1.1.1"]\n' > "${config_dir}/zanhole.toml"

    run bash -c "
        source /opt/zanhole/basic-install.sh
        ZAN_HOLE_CONFIG_DIR='${config_dir}'
        ZAN_HOLE_V6_CONFIG=\"\${ZAN_HOLE_CONFIG_DIR}/pihole.toml\"
        ZAN_HOLE_LEGACY_CONFIG=\"\${ZAN_HOLE_CONFIG_DIR}/zanhole.toml\"
        check_fresh_install
        printf '%s\n' \"\${fresh_install}\"
    "
    assert_success
    assert_output "false"
}

@test "installer migrates zanhole.toml to pihole.toml on upgrade" {
    local config_dir="${BATS_TEST_TMPDIR}/etc"
    mkdir -p "${config_dir}"
    printf '[dns]\nupstreams = ["1.1.1.1"]\n' > "${config_dir}/zanhole.toml"

    run bash -c "
        source /opt/zanhole/basic-install.sh
        ZAN_HOLE_CONFIG_DIR='${config_dir}'
        ZAN_HOLE_V6_CONFIG=\"\${ZAN_HOLE_CONFIG_DIR}/pihole.toml\"
        ZAN_HOLE_LEGACY_CONFIG=\"\${ZAN_HOLE_CONFIG_DIR}/zanhole.toml\"
        migrate_legacy_ftl_config
    "
    assert_success
    run test -e "${config_dir}/zanhole.toml"
    assert_failure
    run grep -F 'upstreams = ["1.1.1.1"]' "${config_dir}/pihole.toml"
    assert_success
}

@test "installer keeps pihole.toml when legacy zanhole.toml also exists" {
    local config_dir="${BATS_TEST_TMPDIR}/etc"
    mkdir -p "${config_dir}"
    printf '[dns]\nupstreams = ["9.9.9.9"]\n' > "${config_dir}/zanhole.toml"
    printf '[dns]\nupstreams = ["1.1.1.1"]\n' > "${config_dir}/pihole.toml"

    run bash -c "
        source /opt/zanhole/basic-install.sh
        ZAN_HOLE_CONFIG_DIR='${config_dir}'
        ZAN_HOLE_V6_CONFIG=\"\${ZAN_HOLE_CONFIG_DIR}/pihole.toml\"
        ZAN_HOLE_LEGACY_CONFIG=\"\${ZAN_HOLE_CONFIG_DIR}/zanhole.toml\"
        migrate_legacy_ftl_config
    "
    assert_success
    run test -f "${config_dir}/zanhole.toml"
    assert_success
    run grep -F 'upstreams = ["1.1.1.1"]' "${config_dir}/pihole.toml"
    assert_success
}

@test "installLogrotate replaces the raw PID kill in an existing logrotate file" {
    mkdir -p /etc/logrotate.d
    printf '%s\n' '/var/log/zanhole/zanhole.log {' '    postrotate' \
        '        kill -USR2 $(cat /run/zanhole-FTL.pid 2>/dev/null) 2>/dev/null || true' \
        '    endscript' '}' > /etc/logrotate.d/zanhole

    run bash -c "
        source /opt/zanhole/basic-install.sh
        installLogrotate
    "
    assert_success
    run grep -F 'getFTLPID' /etc/logrotate.d/zanhole
    assert_output "$(grep -F -m1 'getFTLPID' /etc/.zanhole/advanced/Templates/logrotate)"
    run grep -F 'kill -USR2 $(cat' /etc/logrotate.d/zanhole
    assert_failure

    rm -f /etc/logrotate.d/zanhole
}

@test "installLogrotate replaces an unmodified v6.4.3 logrotate file with the current template" {
    mkdir -p /etc/logrotate.d
    awk '/^    cat > "\$\{rendered_643\}" << .EOF.$/ {f=1; next} /^EOF$/ {f=0} f' /opt/zanhole/basic-install.sh |
        sed "s/# su #/su $(stat -c '%U %G' /var/log)/" > /etc/logrotate.d/zanhole
    run grep -c -F 'kill -USR2 $(cat' /etc/logrotate.d/zanhole
    assert_output "1"

    run bash -c "
        source /opt/zanhole/basic-install.sh
        installLogrotate
    "
    assert_success
    assert_output --partial "Upgraded the unmodified v6.4.3 logrotate file"
    run grep -c -F 'getFTLPID' /etc/logrotate.d/zanhole
    assert_output "2"
    run grep -F 'kill -USR2 $(cat' /etc/logrotate.d/zanhole
    assert_failure

    rm -f /etc/logrotate.d/zanhole
}
