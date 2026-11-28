#!/usr/bin/env bats
# Tests for utils.sh

load 'libs/bats-support/load'
load 'libs/bats-assert/load'
load 'libs/bats-file/load'
load 'bats_helper.bash'

setup() {
    TEST_TEMP_DIR="$(temp_make)"
}

teardown() {
    temp_del "${TEST_TEMP_DIR}"
}


# ---------------------------------------------------------------------------

@test "addOrEditKeyValPair adds and replaces key-value pairs correctly" {
    local outfile="${TEST_TEMP_DIR}/testoutput"
    bash -c "
        source /opt/zanhole/utils.sh
        addOrEditKeyValPair '${outfile}' 'KEY_ONE' 'value1'
        addOrEditKeyValPair '${outfile}' 'KEY_TWO' 'value2'
        addOrEditKeyValPair '${outfile}' 'KEY_ONE' 'value3'
        addOrEditKeyValPair '${outfile}' 'KEY_FOUR' 'value4'
    "
    assert_file_exists "${outfile}"
    assert_file_contains "${outfile}" "KEY_ONE=value3"
    assert_file_contains "${outfile}" "KEY_TWO=value2"
    assert_file_contains "${outfile}" "KEY_FOUR=value4"
    assert_file_not_contains "${outfile}" "KEY_ONE=value1"
}

@test "getFTLPID returns -1 when FTL is not running" {
    run bash -c "
        source /opt/zanhole/utils.sh
        getFTLPID
    "
    assert_output "-1"
}

@test "getFTLPID rejects a PID file that is not a plain number" {
    printf '%s' '1+a[$(touch /tmp/getFTLPID-injection)]' > /run/zanhole-FTL.pid
    run bash -c "
        source /opt/zanhole/utils.sh
        getFTLPID
    "
    rm -f /run/zanhole-FTL.pid
    assert_output "-1"
}

@test "getFTLPID rejects a PID that does not belong to zanhole-FTL" {
    sleep 30 3>&- &
    local pid=$!
    printf '%s' "${pid}" > /run/zanhole-FTL.pid
    run bash -c "
        source /opt/zanhole/utils.sh
        getFTLPID
    "
    kill "${pid}"
    rm -f /run/zanhole-FTL.pid
    assert_output "-1"
}

@test "getFTLPID returns the PID of a running zanhole-FTL" {
    bash -c 'printf zanhole-FTL > /proc/$$/comm; sleep 30; :' 3>&- &
    local pid=$!
    for _ in $(seq 50); do
        [ "$(cat "/proc/${pid}/comm")" = "zanhole-FTL" ] && break
        sleep 0.1
    done
    printf '%s' "${pid}" > /run/zanhole-FTL.pid
    run bash -c "
        source /opt/zanhole/utils.sh
        getFTLPID
    "
    pkill -P "${pid}"
    kill "${pid}" 2>/dev/null || true
    rm -f /run/zanhole-FTL.pid
    assert_output "${pid}"
}

@test "zanhole reloaddns does not evaluate the PID file" {
    printf '%s' '1+a[$(touch /tmp/reloaddns-injection)]' > /run/zanhole-FTL.pid
    run bash -c "
        bash /opt/zanhole/zanhole reloaddns
    "
    rm -f /run/zanhole-FTL.pid
    assert_file_not_exists /tmp/reloaddns-injection
}

@test "setFTLConfigValue and getFTLConfigValue round-trip" {
    # FTL must be installed for this test
    bash -c "
        source /opt/zanhole/basic-install.sh
        create_zanhole_user
        funcOutput=\$(get_binary_name)
        echo 'development' > /etc/zanhole/ftlbranch
        binary=\"zanhole-FTL\${funcOutput##*zanhole-FTL}\"
        theRest=\"\${funcOutput%zanhole-FTL*}\"
        FTLdetect \"\${binary}\" \"\${theRest}\"
    "
    run bash -c "
        source /opt/zanhole/utils.sh
        setFTLConfigValue 'dns.upstreams' '[\"9.9.9.9\"]' > /dev/null
        getFTLConfigValue 'dns.upstreams'
    "
    assert_output --partial "[ 9.9.9.9 ]"
}
