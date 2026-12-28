#!/usr/bin/env bats
# Gravity tests

load 'libs/bats-support/load'
load 'libs/bats-assert/load'
load 'libs/bats-file/load'
load 'bats_helper.bash'

FTL_BRANCH="development"

TICK="[✓]"
CROSS="[✗]"
INFO="[i]"

# Depending on the curl version, a specific error messages can be returned in case of failure
curlVersion=$(curl --version | awk '{print $2;exit}')

# Compare dotted versions semantically
version_ge() {
    [ "$(printf '%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

if version_ge "${curlVersion}" "8.21.0"; then
    curl821=true
elif version_ge "${curlVersion}" "7.75.0"; then
    curl775=true
fi

# Really old curl versions miss a fix for using --etag-save and --etag-compare together (https://github.com/curl/curl/pull/5180)
# Fixed in curl 7.70.0 - April 29 2020
if version_ge "${curlVersion}" "7.70.0"; then
    curl_etag_support=true
fi

setup_file() {
    # Install required dependencies and create zanhole user
    run bash -c "
        source /opt/zanhole/basic-install.sh
        package_manager_detect
        update_package_cache
        build_dependency_package
        install_dependent_packages
        create_zanhole_user
    "
    assert_success

    # Install zanhole-FTL binary
    echo "${FTL_BRANCH}" > /etc/zanhole/ftlbranch
    run bash -c "
        source /opt/zanhole/basic-install.sh
        funcOutput=\$(get_binary_name)
        binary=\"pihole-FTL\${funcOutput##*pihole-FTL}\"
        theRest=\"\${funcOutput%pihole-FTL*}\"
        FTLdetect \"\${binary}\" \"\${theRest}\"
    "
    assert_success
}

teardown() {
    # Remove gravity database after each test
    rm -f /etc/zanhole/gravity.db
}

@test "Gravity creates new database on first run" {
    run bash -c "
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    assert_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Default adlist is successfully added to gravity database" {
    run bash -c '
        echo "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts" >/etc/zanhole/adlists.list
        zanhole -g
    '
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${TICK} Status: Retrieval successful"
    assert_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"

    refute_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --regexp "Number of gravity domains: [[:digit:]]+ \([[:digit:]]+ unique domains\)"
    assert_line --partial "${TICK} Done."
    refute_output --partial "${CROSS}"

    run bash -c "
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    refute_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    if [ "${curl_etag_support}" = true ]; then
        assert_line --partial "${TICK} Status: No changes detected"
    else
        assert_line --partial "${TICK} Status: Retrieval successful"
    fi
    assert_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"

    refute_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --regexp "Number of gravity domains: [[:digit:]]+ \([[:digit:]]+ unique domains\)"
    assert_line --partial "${TICK} Done."
    refute_output --partial "${CROSS}"

}

@test "Local adlist is successfully added to gravity database" {
    run bash -c "
        echo -e 'badsite.com\nadsite.com\n||subdomain.domain.tld^\nstrange..domain..com' > /etc/zanhole/localAdlist.txt
    "
    assert_success

    run bash -c "
        cat /etc/zanhole/localAdlist.txt
    "
    assert_line --partial "badsite.com"
    assert_line --partial "adsite.com"
    assert_line --partial "||subdomain.domain.tld^"
    assert_line --partial "strange..domain..com"
    run bash -c '
        echo "file:///etc/zanhole/localAdlist.txt" >/etc/zanhole/adlists.list
        zanhole -g
    '
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Using local file /etc/zanhole/localAdlist.txt"
    assert_line --partial "${TICK} Status: Retrieval successful"
    assert_line --partial "${TICK} Parsed 2 exact domains and 1 ABP-style domains (blocking, ignored 1 non-domain entries)"
    # FTL does not echo non-domain entries from local file:// lists
    refute_line --partial "Sample of non-domain entries:"

    assert_line --partial "${INFO} Number of gravity domains: 3 (3 unique domains)"
    assert_line --partial "${TICK} Done."
    refute_output --partial "${CROSS}"
}

@test "Gravity fails to download invalid protocol" {
    run bash -c '
        echo "dadfasdfsdafsf.com" >/etc/zanhole/adlists.list
        zanhole -g
    '
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${CROSS} Status: Invalid protocol specified. Ignoring list."
    assert_line --partial "Ensure your URL starts with a valid protocol like http:// , https:// or file:// ."
    assert_line --partial "${CROSS} Status: Invalid protocol specified. Ignoring list."
    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Gravity fails to download invalid target" {
    run bash -c "
        echo '<script>alert(0)</script>' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: <script>alert(0)</script>"
    assert_line --partial "${CROSS} Invalid Target"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Gravity fails to download non-resolvable host" {
    run bash -c "
        echo 'https://raw.githubusercontent.df' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: https://raw.githubusercontent.df"
    if [ "${curl775}" = true ] || [ "${curl821}" = true ]; then
        assert_line --partial "${CROSS} Status: Retrieval failed (exit_code=6 Msg: Could not resolve host: raw.githubusercontent.df"
    else
        assert_line --partial "${CROSS} Status: Retrieval failed (exit_code=6 Msg: No message available. Non supported curl version.)"
    fi

    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Gravity fails to download without host part in URL" {
    run bash -c "
        echo 'http://' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: http://"
    assert_line --partial "${CROSS} Status: Retrieval failed (exit_code=3 Msg:"
    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Gravity fails to connect to non-existing host (URL)" {
    run bash -c "
        echo 'http://localhost:81/list' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: http://localhost:81/list"
    if [ "${curl821}" = true ]; then
        assert_line --partial "${CROSS} Status: Retrieval failed (exit_code=7 Msg: Failed to connect to localhost:81"
    elif [ "${curl775}" = true ]; then
        assert_line --partial "${CROSS} Status: Retrieval failed (exit_code=7 Msg: Failed to connect to localhost port 81"
    else
        assert_line --partial "${CROSS} Status: Retrieval failed (exit_code=7 Msg: No message available. Non supported curl version.)"
    fi

    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Gravity fails to connect to non-existing host (IP)" {
    run bash -c "
        echo 'http://10.0.0.1/list' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: http://10.0.0.1/list"
    assert_line --partial "${CROSS} Status: Retrieval failed (exit_code=28 Msg:"
    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Gravity fails to connect to non-SSL host for HTTPS URL" {
    run bash -c "
        echo 'https://localhost/list' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: https://localhost/list"
    assert_line --partial "${CROSS} Status: Retrieval failed"
    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}


@test "Gravity fails to read file not accessible by zanhole user I" {
    assert_file_exists /etc/shadow

    run bash -c "
        echo 'file:///etc/shadow' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: file:///etc/shadow"
    assert_line --partial "${CROSS} Cannot read file (current user 'zanhole' lacks read permission)"
    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}


@test "Gravity fails to read file not accessible by zanhole user II" {
    assert_file_exists /etc/shadow

    run bash -c "
        echo 'file:/./etc/shadow' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Creating new gravity database"
    refute_line --partial "${INFO} No source list found, or it is empty"
    assert_line --partial "${INFO} Migrating content of /etc/zanhole/adlists.list into new database"

    assert_line --partial "${INFO} Target: file:/./etc/shadow"
    assert_line --partial "${CROSS} Cannot read file (current user 'zanhole' lacks read permission)"
    assert_line --partial "${CROSS} List download failed: no cached list available"

    refute_line --regexp "Parsed [[:digit:]]+ exact domains and [[:digit:]]+ ABP-style domains.*"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 0 (0 unique domains)"
    assert_line --partial "${TICK} Done."
}


@test "Gravity reads local file the zanhole user was checked against" {
    assert_file_exists /etc/shadow

    run bash -c "
        mkdir -p /lf/a/b /lf/etc
        ln -s /lf/a/b /lf/l
        echo 'decoy.example.com' >/lf/etc/shadow
        chmod 644 /lf/etc/shadow
        echo 'file:///lf/l/../../etc/shadow' >/etc/zanhole/adlists.list
        zanhole -g
    "
    assert_success
    assert_line --partial "${INFO} Using local file /lf/l/../../etc/shadow"
    assert_line --partial "${TICK} Status: Retrieval successful"
    assert_line --partial "${TICK} Parsed 1 exact domains and 0 ABP-style domains (blocking, ignored 0 non-domain entries)"
    refute_line --partial "Sample of non-domain entries:"
    assert_line --partial "${INFO} Number of gravity domains: 1 (1 unique domains)"
    assert_line --partial "${TICK} Done."
}

@test "Gravity retries a blocklist download that failed transiently" {
    # Gravity runs against a throwaway data directory, so this test needs no root
    # and never touches /etc/zanhole. curl's first blocklist download fails like a
    # transient DNS error; the retry serves a small list.
    local root="/tmp/zanhole-retry-$$"
    local bin="${root}/bin"
    rm -rf "${root}"
    mkdir -p "${bin}" "${root}/lists"
    # When the suite runs as root, gravity re-execs as the zanhole user
    chmod 777 "${root}" "${bin}" "${root}/lists"

    # Quoted heredocs keep the stubs literal; their paths come from the
    # environment, which is handed to gravity below
    cat > "${bin}/curl" <<'EOF'
#!/bin/bash
state="${ZANHOLE_RETRY_ROOT}/curl-calls"
download=false
for arg in "$@"; do [[ "${arg}" == "-w" ]] && download=true; done
if [[ "${download}" == false ]]; then exec "${ZANHOLE_RETRY_CURL}" "$@"; fi
count=$(( $(cat "${state}" 2>/dev/null || echo 0) + 1 ))
echo "${count}" > "${state}"
if [[ ${count} -eq 1 ]]; then
    printf '000;curl: (6) Could not resolve host: lists.example'
    exit 6
fi
target=""
previous=""
for arg in "$@"; do
    [[ "${previous}" == "-o" ]] && target="${arg}"
    previous="${arg}"
done
printf '0.0.0.0 retried.example\n0.0.0.0 alsoretry.example\n' > "${target}"
printf '200;'
exit 0
EOF
    chmod 755 "${bin}/curl"

    # Answer the config lookups from the throwaway tree and hand every database
    # and parser call to the real zanhole-FTL
    cat > "${bin}/zanhole-FTL" <<'EOF'
#!/bin/bash
if [[ "$1" == "--config" ]]; then
    case "${!#}" in
        files.gravity) echo "${ZANHOLE_RETRY_ROOT}/gravity.db" ;;
        files.gravity_tmp) echo "${ZANHOLE_RETRY_ROOT}/lists" ;;
        *) echo "null" ;;
    esac
    exit 0
fi
exec "${ZANHOLE_RETRY_FTL}" "$@"
EOF
    chmod 755 "${bin}/zanhole-FTL"

    # ZANHOLE_DATA_DIR is gravity's zanholeDir, so the legacy list lives here
    printf 'https://lists.example/list.txt\n' > "${root}/adlists.list"

    local -a env_command=(
        "PATH=${bin}:${PATH}"
        "ZANHOLE_DATA_DIR=${root}"
        "ZANHOLE_RETRY_ROOT=${root}"
        "ZANHOLE_RETRY_CURL=$(command -v curl)"
        "ZANHOLE_RETRY_FTL=$(command -v zanhole-FTL)"
    )
    if [[ ${EUID} -eq 0 ]]; then
        # gravity.sh refuses to run as root and re-execs as the zanhole user, so
        # run it under that user with the throwaway environment in place
        run sudo -u zanhole env "${env_command[@]}" bash /opt/zanhole/gravity.sh --force
    else
        run env "${env_command[@]}" bash /opt/zanhole/gravity.sh --force
    fi
    assert_success
    assert_line --partial "${INFO} Target: https://lists.example/list.txt"
    assert_line --partial "Retrying download (attempt 2 of 3)..."
    assert_line --partial "${TICK} Status: Retrieval successful"
    assert_line --partial "${TICK} Parsed 2 exact domains and 0 ABP-style domains (blocking, ignored 0 non-domain entries)"
    assert_line --partial "${INFO} Number of gravity domains: 2 (2 unique domains)"
    assert_line --partial "${TICK} Done."
    refute_line --partial "${CROSS} List download failed"

    # The retried list reached the throwaway database, not just the log
    run zanhole-FTL sqlite3 -ni "${root}/gravity.db" "SELECT COUNT(*) FROM gravity;"
    assert_success
    assert_output "2"
    rm -rf "${root}"
}
