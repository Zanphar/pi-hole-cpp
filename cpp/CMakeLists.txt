cmake_minimum_required(VERSION 3.16)
project(zanhole_cpp VERSION 6.156.24 LANGUAGES CXX)

if(MSVC)
  # Status glyphs are universal character names in narrow strings. Encode them
  # as UTF-8, not the build machine's code page, which turns them into '?'.
  add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/utf-8>)
endif()

if(WIN32)
  # Resource compiler for the multi-resolution icons embedded in the binaries.
  enable_language(RC)

  # Every Windows executable embeds its icon and a VERSIONINFO block naming the
  # publisher. Explorer and scanners then see a named Zan-hole product rather
  # than an anonymous program, which is also what keeps machine-learning
  # antivirus heuristics from scoring an unsigned, metadata-free executable as a
  # dropped payload. The asInvoker manifest comes from the linker.
  function(zanhole_embed_icon target icon_name file_description file_name)
    set(ZANHOLE_ICON_FILE "${CMAKE_CURRENT_SOURCE_DIR}/resources/icons/${icon_name}")
    if(NOT EXISTS "${ZANHOLE_ICON_FILE}")
      message(FATAL_ERROR "Missing application icon: ${ZANHOLE_ICON_FILE}")
    endif()
    set(ZANHOLE_FILE_DESCRIPTION "${file_description}")
    set(ZANHOLE_FILE_ORIGINAL_NAME "${file_name}")
    string(REGEX REPLACE "\\.[^.]*$" "" ZANHOLE_FILE_INTERNAL_NAME "${file_name}")
    set(ZANHOLE_VERSION_COMMA
        "${PROJECT_VERSION_MAJOR},${PROJECT_VERSION_MINOR},${PROJECT_VERSION_PATCH},0")
    set(ZANHOLE_ICON_RC "${CMAKE_CURRENT_BINARY_DIR}/${target}.icon.rc")
    configure_file("${CMAKE_CURRENT_SOURCE_DIR}/resources/icon.rc.in"
                   "${ZANHOLE_ICON_RC}" @ONLY)
    target_sources(${target} PRIVATE "${ZANHOLE_ICON_RC}")
    set_property(SOURCE "${ZANHOLE_ICON_RC}" PROPERTY OBJECT_DEPENDS "${ZANHOLE_ICON_FILE}")
  endfunction()

  # The upstream web interface is compiled into zanhole-FTL as RCDATA.  A
  # separate RC file keeps the 5 MiB asset tree out of the hand-written code.
  set(ZANHOLE_WEB_ASSETS_RC "${CMAKE_CURRENT_SOURCE_DIR}/resources/web_assets.rc")
  set(ZANHOLE_WEB_ASSETS_INC "${CMAKE_CURRENT_SOURCE_DIR}/include/zanhole/web_assets.inc")
  set(ZANHOLE_WEB_ASSET_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/web/admin")
  set(ZANHOLE_WEB_ASSET_GENERATOR "${CMAKE_CURRENT_SOURCE_DIR}/web/make_rc.py")

  # The .rc only names the assets, so a file added to or removed from web/admin
  # stayed invisible until the generator was run by hand.  Globbing with
  # CONFIGURE_DEPENDS makes the build re-run CMake when that file set changes,
  # and the rule below regenerates the .rc and .inc from it.
  # npm installs the web interface's dev dependencies into
  # web/admin/node_modules. They are not shipped, so the tree is walked one
  # top-level entry at a time and that directory is skipped: recursing into it
  # would embed tens of thousands of files and make every configure re-check
  # all of them.
  file(GLOB ZANHOLE_WEB_ASSET_ENTRIES CONFIGURE_DEPENDS
       "${ZANHOLE_WEB_ASSET_ROOT}/*")
  set(ZANHOLE_WEB_ASSET_GLOB "")
  foreach(ZANHOLE_WEB_ASSET_ENTRY IN LISTS ZANHOLE_WEB_ASSET_ENTRIES)
    if(IS_DIRECTORY "${ZANHOLE_WEB_ASSET_ENTRY}")
      if(ZANHOLE_WEB_ASSET_ENTRY MATCHES "/node_modules$")
        continue()
      endif()
      file(GLOB_RECURSE ZANHOLE_WEB_ASSET_TREE CONFIGURE_DEPENDS
           "${ZANHOLE_WEB_ASSET_ENTRY}/*")
      list(APPEND ZANHOLE_WEB_ASSET_GLOB ${ZANHOLE_WEB_ASSET_TREE})
    else()
      list(APPEND ZANHOLE_WEB_ASSET_GLOB "${ZANHOLE_WEB_ASSET_ENTRY}")
    endif()
  endforeach()
  set(ZANHOLE_WEB_ASSET_FILES "")
  foreach(ZANHOLE_WEB_ASSET_FILE IN LISTS ZANHOLE_WEB_ASSET_GLOB)
    if(NOT IS_DIRECTORY "${ZANHOLE_WEB_ASSET_FILE}")
      list(APPEND ZANHOLE_WEB_ASSET_FILES "${ZANHOLE_WEB_ASSET_FILE}")
    endif()
  endforeach()
  list(SORT ZANHOLE_WEB_ASSET_FILES)

  # Record the file set in a stamp that configure_file only rewrites when the
  # names change, so an addition or removal leaves the stamp newer than the
  # generated files and the generator runs again.
  set(ZANHOLE_WEB_ASSET_LIST "${CMAKE_CURRENT_BINARY_DIR}/web_assets.files")
  string(REPLACE ";" "\n" ZANHOLE_WEB_ASSET_LIST_CONTENT "${ZANHOLE_WEB_ASSET_FILES}")
  file(WRITE "${ZANHOLE_WEB_ASSET_LIST}.tmp" "${ZANHOLE_WEB_ASSET_LIST_CONTENT}\n")
  configure_file("${ZANHOLE_WEB_ASSET_LIST}.tmp" "${ZANHOLE_WEB_ASSET_LIST}" COPYONLY)

  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_Interpreter_FOUND)
    # make_rc.py resolves cpp/web/admin from the repository root.
    add_custom_command(
      OUTPUT "${ZANHOLE_WEB_ASSETS_RC}" "${ZANHOLE_WEB_ASSETS_INC}"
      COMMAND Python3::Interpreter "${ZANHOLE_WEB_ASSET_GENERATOR}"
      DEPENDS "${ZANHOLE_WEB_ASSET_LIST}" "${ZANHOLE_WEB_ASSET_GENERATOR}"
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/.."
      COMMENT "Regenerating web asset resources"
      VERBATIM)
    set_source_files_properties("${ZANHOLE_WEB_ASSETS_RC}" PROPERTIES GENERATED TRUE)
  endif()

  # Neither windres nor rc.exe reports the files an .rc file pulls in, so the
  # resource object would only rebuild when the .rc itself changed and edits to
  # an asset's contents stayed invisible.  Make the assets dependencies too.
  set_property(SOURCE "${ZANHOLE_WEB_ASSETS_RC}"
               PROPERTY OBJECT_DEPENDS "${ZANHOLE_WEB_ASSET_FILES}")
endif()

# Authenticode signing. Defender and SmartScreen treat an unsigned executable
# from an unknown publisher as a likely unwanted program, and this product puts
# itself in a bin directory and registers scheduled tasks -- the shape their
# machine-learning heuristics score highest. Signing is opt-in so a machine
# without a certificate still builds; see the Signing section of README.md.
set(ZANHOLE_SIGN_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/packaging/sign.ps1")
function(zanhole_sign target)
  if(NOT WIN32 OR NOT EXISTS "${ZANHOLE_SIGN_SCRIPT}")
    return()
  endif()
  if(ZANHOLE_SIGN_THUMBPRINT OR DEFINED ENV{ZANHOLE_SIGN_THUMBPRINT}
     OR DEFINED ENV{ZANHOLE_SIGN_PFX})
    set(sign_args -Path "$<TARGET_FILE:${target}>" -RequireSignature)
    if(ZANHOLE_SIGN_THUMBPRINT)
      list(APPEND sign_args -Thumbprint "${ZANHOLE_SIGN_THUMBPRINT}")
    endif()
    add_custom_command(TARGET ${target} POST_BUILD
      COMMAND powershell -NoProfile -ExecutionPolicy Bypass
              -File "${ZANHOLE_SIGN_SCRIPT}" ${sign_args}
      COMMENT "Signing ${target} (Authenticode)"
      VERBATIM)
  endif()
endfunction()

if(WIN32)
  if(ZANHOLE_SIGN_THUMBPRINT OR DEFINED ENV{ZANHOLE_SIGN_THUMBPRINT}
     OR DEFINED ENV{ZANHOLE_SIGN_PFX})
    message(STATUS "Zan-hole: executables are Authenticode-signed after each link")
  else()
    message(STATUS "Zan-hole: executables are unsigned (set -DZANHOLE_SIGN_THUMBPRINT=... or ZANHOLE_SIGN_PFX)")
  endif()
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Ship self-contained executables: link the C++ runtime statically so none of
# the Windows binaries need a MinGW or Visual C++ redistributable DLL.
if(WIN32)
  # Keep windows.h from defining min/max macros that break std::min/std::max.
  add_compile_definitions(NOMINMAX)
  if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  elseif(MINGW)
    add_link_options(-static -static-libgcc -static-libstdc++)
  endif()
endif()

find_package(Threads REQUIRED)

add_library(zanhole_core STATIC
  src/blocklist.cpp
  src/core.cpp
  # SHA-256 lives in the shared library, not the FTL one: the installer records
  # the digest of every file it puts in the bin directory.
  src/hash.cpp
  src/json.cpp
  src/net.cpp
  src/net_tools.cpp
  src/db.cpp
  src/config.cpp
  src/service_state.cpp
  src/windows_service.cpp
  src/image_swap.cpp
  src/ftl_log.cpp
  src/gravity_parse.cpp
  src/sqlite_install.cpp
  src/platform.cpp
  src/dns_monitor.cpp
  src/dns.cpp
  src/dns_config.cpp
)
target_include_directories(zanhole_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(zanhole_core PUBLIC Threads::Threads)
if(WIN32)
  target_link_libraries(zanhole_core PUBLIC ws2_32 advapi32 iphlpapi)
endif()

# Optional: use libcurl directly instead of invoking the curl binary.
find_package(CURL QUIET)
if(CURL_FOUND)
  target_compile_definitions(zanhole_core PRIVATE ZANHOLE_HAVE_CURL)
  target_link_libraries(zanhole_core PRIVATE CURL::libcurl)
  message(STATUS "Zan-hole: using libcurl for HTTP")
else()
  message(STATUS "Zan-hole: libcurl not found, using the curl command line tool")
endif()

add_executable(zanhole
  src/main.cpp
  src/api.cpp
  src/gravity_migrate.cpp
  src/cmd_gravity.cpp
  src/cmd_allowdeny.cpp
  src/cmd_query.cpp
  src/cmd_api.cpp
  src/cmd_system.cpp
  src/cmd_version.cpp
  src/cmd_logflush.cpp
  src/cmd_networkflush.cpp
  src/cmd_dns.cpp
  src/cmd_tail.cpp
  src/cmd_help.cpp
  src/cmd_services.cpp
  src/cmd_update.cpp
  src/cmd_checkout.cpp
  src/cmd_doctor.cpp
  src/cmd_debug.cpp
  src/installer.cpp
  src/uninstall.cpp
)
target_link_libraries(zanhole PRIVATE zanhole_core)
target_compile_definitions(zanhole PRIVATE
  ZANHOLE_DEFAULT_TEMPLATES="/opt/zanhole/templates")
if(WIN32)
  zanhole_embed_icon(zanhole "zanhole-cli.ico"
                     "Zan-hole command line interface" "zanhole.exe")
  zanhole_sign(zanhole)
endif()
if(MSVC)
  target_compile_options(zanhole PRIVATE /W4)
else()
  target_compile_options(zanhole PRIVATE -Wall -Wextra -Wno-unused-parameter)
  target_compile_options(zanhole_core PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

# Keep the templates next to the build-tree executable so an installer run
# from the build directory finds its schema and migrations. Every template is a
# dependency, not only the binary: a changed schema or copy script has to reach
# the build tree as well, or the installer run from there keeps shipping the
# previous one.
file(GLOB_RECURSE ZANHOLE_TEMPLATE_FILES CONFIGURE_DEPENDS
     ${CMAKE_CURRENT_SOURCE_DIR}/templates/*)
add_custom_target(zanhole_templates ALL
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          ${CMAKE_CURRENT_SOURCE_DIR}/templates
          $<TARGET_FILE_DIR:zanhole>/templates
  DEPENDS ${ZANHOLE_TEMPLATE_FILES}
  COMMENT "Copying templates next to the build-tree executable")

install(TARGETS zanhole RUNTIME DESTINATION bin)
install(DIRECTORY templates/ DESTINATION opt/zanhole/templates)

enable_testing()
add_executable(zanhole_tests tests/test_core.cpp)
target_link_libraries(zanhole_tests PRIVATE zanhole_core)
add_test(NAME core COMMAND zanhole_tests)
if(WIN32)
  # Fake sqlite3 binaries for the Windows installer copy test. The second one
  # behaves like a Chocolatey shim and fails when copied away from its folder.
  add_executable(fake_sqlite tests/fake_sqlite.cpp)
  add_executable(fake_choco_shim tests/fake_sqlite.cpp)
  target_compile_definitions(fake_choco_shim PRIVATE ZANHOLE_FAKE_CHOCO_SHIM=1)
  target_compile_definitions(zanhole_tests PRIVATE
    ZANHOLE_FAKE_SQLITE_EXE="$<TARGET_FILE:fake_sqlite>"
    ZANHOLE_FAKE_CHOCO_SHIM_EXE="$<TARGET_FILE:fake_choco_shim>")
  add_dependencies(zanhole_tests fake_sqlite fake_choco_shim)
endif()

# C++ FTL substitute: filtering DNS server and compatible local API.
add_library(zanhole_ftl_core STATIC
  src/ftl_engine.cpp
  src/firewall.cpp
  # The Hotspot page uses the panel's own config module, so both sides read and
  # write one hotspot.ini, one DPAPI form and one administrator-only folder.
  src/folder_security.cpp
  src/hotspot_common.cpp
  src/hotspot_config.cpp
  src/ftl_dhcp.cpp
  src/ftl_dhcpv6.cpp
  src/ftl_history.cpp
  src/ftl_sqlite.cpp
  src/query_store.cpp
  src/ftl_ntp.cpp
  src/totp.cpp
)
target_link_libraries(zanhole_ftl_core PUBLIC zanhole_core)
target_compile_definitions(zanhole_ftl_core PUBLIC ZANHOLE_FTL_VERSION="v6.156.24-cpp")

add_executable(zanhole-FTL
  src/ftl_main.cpp
  src/ftl_dns.cpp
  src/ftl_api.cpp
  src/web_admin.cpp
)
target_link_libraries(zanhole-FTL PRIVATE zanhole_ftl_core)
if(WIN32)
  # Windows Schannel for the HTTPS web interface (no external TLS library), and
  # the session query that finds the user the hotspot is applied for.
  target_link_libraries(zanhole-FTL PRIVATE secur32 crypt32 wtsapi32)
  zanhole_embed_icon(zanhole-FTL "zanhole-ftl.ico"
                     "Zan-hole DNS resolver and web interface" "zanhole-FTL.exe")
  target_sources(zanhole-FTL PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/resources/web_assets.rc)
  zanhole_sign(zanhole-FTL)
endif()

# Stand-in for the zanhole CLI used by the gravity stream test: it prints the
# lines an update would print, so the test never downloads blocklists.
add_executable(fake_zanhole tests/fake_zanhole.cpp)

add_executable(zanhole_ftl_tests tests/test_ftl.cpp src/web_admin.cpp src/ftl_api.cpp
  src/ftl_dns.cpp)
target_link_libraries(zanhole_ftl_tests PRIVATE zanhole_ftl_core)
if(WIN32)
  # The API serves its own HTTPS, so the test binary needs Schannel as well, and
  # the hotspot tests read the machine-scoped password blob.
  target_link_libraries(zanhole_ftl_tests PRIVATE secur32 crypt32 wtsapi32)
  target_sources(zanhole_ftl_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/resources/web_assets.rc)
endif()
# The config-lookup regression test runs the real binary, so give it the path
# and make sure the binary exists before the test executable is built.
target_compile_definitions(zanhole_ftl_tests PRIVATE
  ZANHOLE_FTL_EXE="$<TARGET_FILE:zanhole-FTL>"
  ZANHOLE_FAKE_ZANHOLE_EXE="$<TARGET_FILE:fake_zanhole>"
  ZANHOLE_CLI_EXE="$<TARGET_FILE:zanhole>"
  ZANHOLE_SOURCE_TEMPLATES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/templates"
  ZANHOLE_SOURCE_WEB_ADMIN_DIR="${CMAKE_CURRENT_SOURCE_DIR}/web/admin")
add_dependencies(zanhole_ftl_tests zanhole-FTL fake_zanhole zanhole)
add_test(NAME ftl COMMAND zanhole_ftl_tests)

# End-to-end service test: installs an isolated zanhole-FTL service under a
# temporary root, checks a blocked DNS answer, then stops and restarts it.
# Skipped (77) unless CTest runs from an elevated shell on Windows.
if(WIN32)
  # Leftovers from an interrupted run (a private service, a temporary root, a
  # test firewall rule) make the tests below fail in ways that look like product
  # bugs, so they are reported before anything runs. Read-only, no elevation.
  add_test(NAME preflight
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_preflight.ps1)
  set_tests_properties(preflight PROPERTIES TIMEOUT 120)

  add_test(NAME windows_service
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_windows_service.ps1
            -FtlExe $<TARGET_FILE:zanhole-FTL>)
  # The tests that change machine-wide state (services, adapters, firewall
  # rules, the real installation) share one lock, so `ctest -j` runs them one at
  # a time instead of interleaving them.
  # The test stops and starts the service twice, and waits up to 90 s for a stop;
  # its own budgets add up to more than the old 240 s timeout.
  set_tests_properties(windows_service PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 600
    RESOURCE_LOCK machine-state)

  # End-to-end check of what `zanhole status` reports about the DNS port: a
  # disposable FTL instance is started on free ports and the real CLI is asked
  # which protocol/family combinations serve its port.
  add_test(NAME status_ports
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_status_ports.ps1
            -CliExe $<TARGET_FILE:zanhole>
            -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(status_ports PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 180)

  # `zanhole install --check` reports the installation state without changing
  # anything. It runs against a temporary root and needs no elevation.
  # A repair must fail when gravity cannot build the blocklist, and must leave
  # the DNS service running instead of stopping it for good.
  add_test(NAME install_gravity_failure
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_install_gravity_failure.ps1
            -CliExe $<TARGET_FILE:zanhole> -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(install_gravity_failure PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 900
    RESOURCE_LOCK machine-state)

  # A repair must fail when the blocklist it built blocks nothing. The test
  # installation gets a DNS port of its own, so the probe reaches the private
  # service instead of the resolver of the machine running the suite.
  add_test(NAME install_blocking_failure
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_install_blocking_failure.ps1
            -CliExe $<TARGET_FILE:zanhole> -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(install_blocking_failure PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 900
    RESOURCE_LOCK machine-state)

  add_test(NAME install_check
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_install_check.ps1
            -CliExe $<TARGET_FILE:zanhole>
            -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(install_check PROPERTIES TIMEOUT 120)

  # `zanhole doctor` gathers the verdict and the logs in one pass. It only
  # reads, so it runs against a temporary root without elevation.
  add_test(NAME doctor
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_doctor.ps1
            -CliExe $<TARGET_FILE:zanhole>
            -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(doctor PROPERTIES TIMEOUT 180)

  # Signing is opt-in: without a certificate the build must still succeed, and
  # when one is demanded the signer must not silently produce an unsigned file.
  add_test(NAME signing
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_signing.ps1)
  # A warmer environment than a plain build is not needed, but signtool startup
  # on a cold SDK is slow enough to keep this well above the usual second.
  set_tests_properties(signing PROPERTIES TIMEOUT 180)

  # `repair` restores a binary gone from the bin directory from the package
  # beside the executable -- the state the Desktop shortcuts and the service
  # depend on. It writes into the bin directory, so it exits 77 unless elevated.
  add_test(NAME repair
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_repair.ps1
            -CliExe $<TARGET_FILE:zanhole>
            -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(repair PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 300
    RESOURCE_LOCK machine-state)

  # `install --check` must not report the SYSTEM scheduled tasks as missing when
  # it runs without administrator rights, and must still find them when elevated.
  # It creates real tasks under a private suffix and runs the check a second
  # time through a limited scheduled task; needs an elevated shell and a
  # logged-on user, otherwise it exits 77.
  add_test(NAME install_check_tasks
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_install_check_tasks.ps1
            -CliExe $<TARGET_FILE:zanhole>
            -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(install_check_tasks PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 300)

  # A running service that does not answer must be a repair case. The test
  # points an isolated ZANHOLE_CONFIG_DIR at a port nothing listens on and
  # requires the problem and exit 2, then checks the real configuration is
  # clean again. Needs a running installation, otherwise it exits 77.
  add_test(NAME install_check_answer
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_install_check_answer.ps1
            -CliExe $<TARGET_FILE:zanhole>)
  set_tests_properties(install_check_answer PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 300)

  # The existing-installation prompt: with a seeded isolated root, answering No
  # must exit 0, say nothing was changed and create no install log, and
  # answering Repair must enter the in-place install. The repair run is stopped
  # at its banner, so no install work happens. Needs an elevated shell.
  add_test(NAME install_prompt
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_install_prompt.ps1
            -CliExe $<TARGET_FILE:zanhole>)
  set_tests_properties(install_prompt PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 300)

  # Convergence: seed one fault at a time (missing task, stopped service,
  # missing firewall rule, adapter without a fallback), require the check to
  # report it, run the real repair, and require the next check to be clean.
  # Four repairs and a fresh DNS probe per check, so it takes several minutes.
  # Needs an elevated shell and a healthy installation, otherwise it exits 77.
  add_test(NAME install_convergence
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_install_convergence.ps1
            -CliExe $<TARGET_FILE:zanhole>)
  set_tests_properties(install_convergence PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 3600
    RESOURCE_LOCK machine-state)

  # Repair-path DNS fallback: strips the default-route adapter to Zan-hole
  # alone, runs the real `install --repair` over the existing installation, then
  # stops the service and asserts a fresh lookup still resolves through the
  # backup resolver.  Needs an elevated shell and an existing installation;
  # otherwise it exits 77 before changing anything.
  add_test(NAME dns_fallback
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_dns_fallback.ps1
            -CliExe $<TARGET_FILE:zanhole>)
  set_tests_properties(dns_fallback PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 1800
    RESOURCE_LOCK machine-state)

  # Creates, inspects and removes a temporary "Zan-hole firewall test ..." rule
  # through the real netsh command. Without elevation the test binary exits 77
  # before touching the firewall, which CTest reports as skipped.
  add_test(NAME firewall_real
    COMMAND zanhole_ftl_tests firewall-real)
  set_tests_properties(firewall_real PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 120)

  # End-to-end upgrade: seeds a previous installation (service, scheduled tasks,
  # configuration and a gravity database with sentinels), runs the real
  # installer over it, and checks that all of it was replaced.  The machine-wide
  # names carry a private suffix, so a real installation is never touched.
  add_test(NAME windows_upgrade
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_windows_upgrade.ps1
            -InstallerExe $<TARGET_FILE:zanhole>
            -FtlExe $<TARGET_FILE:zanhole-FTL>)
  set_tests_properties(windows_upgrade PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 900
    RESOURCE_LOCK machine-state)

  # The Hotspot panel's own save path.  The hotspot sources are not part of
  # zanhole_core, so this test target compiles the ones it needs directly: an
  # existing Hotspot folder that carries a wider list must be sealed to
  # administrators on every save, and the settings file must inherit that list.
  add_executable(zanhole_hotspot_tests
    tests/test_hotspot.cpp
    src/hotspot_config.cpp
    src/hotspot_common.cpp
    src/folder_security.cpp)
  target_link_libraries(zanhole_hotspot_tests PRIVATE zanhole_core crypt32 advapi32)
  add_test(NAME hotspot COMMAND zanhole_hotspot_tests)

  # Native control panel: blocking toggle, service start/stop, and the DNS
  # port/upstream settings.  It elevates itself at startup because it writes
  # zanhole.toml and controls the service.
  add_executable(zanhole-gui WIN32
    src/gui.cpp)
  target_link_libraries(zanhole-gui PRIVATE
    zanhole_core gdiplus dwmapi user32 gdi32 shell32)
  target_compile_definitions(zanhole-gui PRIVATE UNICODE _UNICODE)
  target_include_directories(zanhole-gui PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/resources)
  zanhole_embed_icon(zanhole-gui "zanhole-gui.ico"
                     "Zan-hole Control Panel" "zanhole-gui.exe")
  zanhole_sign(zanhole-gui)
  if(MINGW)
    target_link_options(zanhole-gui PRIVATE -municode)
  endif()
  install(TARGETS zanhole-gui RUNTIME DESTINATION bin)

  # The Hotspot panel and the sign-in watchdog.  It shares its config module
  # with the web interface, and relaunches itself elevated (like the control
  # panel) because changing the mobile hotspot needs administrator rights.
  add_executable(zanhole-hotspot WIN32
    src/hotspot_main.cpp
    src/hotspot_ui.cpp
    src/hotspot_engine.cpp
    src/hotspot_startup.cpp
    src/hotspot_watch.cpp
    src/hotspot_config.cpp
    src/hotspot_common.cpp
    src/folder_security.cpp)
  target_link_libraries(zanhole-hotspot PRIVATE
    zanhole_core gdiplus dwmapi comctl32 user32 gdi32 shell32 ole32
    secur32 ws2_32 iphlpapi advapi32 crypt32)
  target_compile_definitions(zanhole-hotspot PRIVATE UNICODE _UNICODE)
  target_include_directories(zanhole-hotspot PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/resources)
  zanhole_embed_icon(zanhole-hotspot "zanhole-gui.ico"
                     "Zan-hole Hotspot" "zanhole-hotspot.exe")
  zanhole_sign(zanhole-hotspot)
  if(MINGW)
    target_link_options(zanhole-hotspot PRIVATE -municode)
  endif()
  install(TARGETS zanhole-hotspot RUNTIME DESTINATION bin)

  # The web interface reports and applies through the executable beside it, so
  # the API tests only see the component when this target has been built.
  add_dependencies(zanhole_ftl_tests zanhole-hotspot)

  # Installer stub.  build.bat/build.sh append the payload ZIP and trailer to
  # create the final Zan-hole-Setup.exe.
  add_executable(zanhole-setup-stub src/setup.cpp)
  # zanhole_core supplies the shared web URL builder used after a successful
  # install, so custom ports, TLS and webhome are honoured.
  target_link_libraries(zanhole-setup-stub PRIVATE zanhole_core shell32 advapi32 user32 winhttp)
  target_compile_definitions(zanhole-setup-stub PRIVATE UNICODE _UNICODE)
  target_include_directories(zanhole-setup-stub PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/resources)
  zanhole_embed_icon(zanhole-setup-stub "zanhole-setup.ico"
                     "Zan-hole installer" "Zan-hole-Setup.exe")

  # Standalone Control Panel installer.  Its payload holds only zanhole-gui.exe,
  # and it asks before it deploys over (or before) a Zan-hole installation.
  # build.sh/release.sh append the payload ZIP and trailer, as for the main
  # installer.
  add_executable(zanhole-panel-setup-stub src/panel_setup.cpp)
  target_link_libraries(zanhole-panel-setup-stub PRIVATE
    zanhole_core shell32 advapi32 user32)
  target_compile_definitions(zanhole-panel-setup-stub PRIVATE UNICODE _UNICODE)
  target_include_directories(zanhole-panel-setup-stub PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/resources)
  zanhole_embed_icon(zanhole-panel-setup-stub "zanhole-setup.ico"
                     "Zan-hole Control Panel installer" "Zan-hole-ControlPanel-Setup.exe")

  # End-to-end check of the standalone panel installer: assembles a payload,
  # then runs it against a private root without and with a Zan-hole installation
  # and checks that the panel is deployed and the detection is reported.
  add_test(NAME windows_panel_installer
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_panel_installer.ps1
            -StubExe $<TARGET_FILE:zanhole-panel-setup-stub>
            -PanelExe $<TARGET_FILE:zanhole-gui>)
  set_tests_properties(windows_panel_installer PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 300)
endif()
