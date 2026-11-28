// Stand-in for the zanhole CLI in the gravity stream test.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// A real `zanhole -g` downloads blocklists, which no test should depend on. This
// stand-in prints the lines an update prints and then behaves as
// FAKE_GRAVITY_MODE asks, so the suite can check the streamed log, the exit
// codes and what happens when the page disconnects. Every line is also appended
// to FAKE_GRAVITY_LOG together with the child's pid, which is how the test
// finds the process the server is supposed to stop.
//
//   ok    (default) two lines, the "Done." marker the page waits for, exit 0
//   fail  one line, exit 3
//   hang  one line, then a heartbeat every 100 ms until the server kills it

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {

std::string env_value(const char* name) {
    const char* value = std::getenv(name);
    return value ? std::string(value) : std::string();
}

void log_line(const std::string& path, const std::string& text) {
    if (path.empty()) return;
    std::ofstream out(path, std::ios::app);
    out << text << '\n';
    out.flush();
}

void say(const std::string& path, const std::string& text) {
    std::printf("%s\n", text.c_str());
    std::fflush(stdout);
    log_line(path, text);
}

}  // namespace

int main(int argc, char** argv) {
    const std::string mode = env_value("FAKE_GRAVITY_MODE");
    const std::string path = env_value("FAKE_GRAVITY_LOG");
#if defined(_WIN32)
    const long long pid = static_cast<long long>(_getpid());
#else
    const long long pid = static_cast<long long>(::getpid());
#endif
    log_line(path, "pid " + std::to_string(pid));

    // The server starts the CLI as `zanhole -g`; anything else means the test
    // pointed ZANHOLE_BIN at the wrong binary and must not pass by accident.
    if (argc < 2 || std::string(argv[1]) != "-g") {
        say(path, "unexpected arguments");
        return 64;
    }

    if (mode == "fail") {
        say(path, "  [i] Downloading blocklist ...");
        return 3;
    }
    if (mode == "hang") {
        say(path, "  [i] Downloading blocklist ...");
        for (int i = 0;; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            say(path, "  [i] heartbeat " + std::to_string(i));
        }
    }

    say(path, "  [i] Neutrino emissions detected ...");
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    say(path, "  [ok] Done.");
    return 0;
}
