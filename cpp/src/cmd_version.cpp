// Version reporting and update checker (replaces version.sh/updatecheck.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/json.hpp"
#include "zanhole/net.hpp"
#include "zanhole/platform.hpp"

#include <cstdlib>
#include <iostream>
#include <regex>
#include <thread>

namespace zanhole {

namespace {

// The check runs from cron, from the dashboard and at the end of an install,
// where nothing can answer a prompt. A credential helper that waits for input
// keeps this process alive, and an install cannot replace the CLI image while
// it runs, so no prompt is allowed to wait.
void make_git_non_interactive() {
#if defined(_WIN32)
    _putenv_s("GIT_TERMINAL_PROMPT", "0");
#else
    setenv("GIT_TERMINAL_PROMPT", "0", 1);
#endif
}

// Bounds for the remote lookups: the check is best effort, so a slow or
// unreachable remote must not keep the caller waiting either.
constexpr int kGitTimeoutSeconds = 20;
constexpr int kHttpTimeoutSeconds = 10;

std::string git_value(const std::string& dir, const std::vector<std::string>& args) {
    if (!fsx::is_dir(dir)) return "null";
    std::vector<std::string> argv{"git", "-C", dir};
    argv.insert(argv.end(), args.begin(), args.end());
    Proc proc = run(argv);
    if (!proc.ok()) return "null";
    std::string value = trim(proc.out);
    return value.empty() ? "null" : value;
}

std::string local_version(const std::string& dir) {
    return git_value(dir, {"describe", "--tags", "--always"});
}

std::string local_branch(const std::string& dir) {
    return git_value(dir, {"rev-parse", "--abbrev-ref", "HEAD"});
}

std::string local_hash(const std::string& dir) { return git_value(dir, {"rev-parse", "--short=8", "HEAD"}); }

std::string remote_version(const std::string& repo, const std::string& branch) {
    if (branch != "master") return "null";
    HttpOptions options;
    options.headers.emplace_back("User-Agent", "Zan-hole updatechecker");
    options.connect_timeout = 5;
    options.timeout = kHttpTimeoutSeconds;
    HttpResponse response =
        http_request("https://api.github.com/repos/pi-hole/" + repo + "/releases/latest", options);
    if (!response.transport_ok() || response.status != 200) return "null";
    std::string error;
    Json data = Json::parse(response.body, &error);
    std::string tag = data["tag_name"].as_string("null");
    return tag.empty() ? "null" : tag;
}

std::string remote_hash(const std::string& repo, const std::string& branch) {
    // The remote is public, so no credential helper may run: an empty helper
    // resets the configured list, including the credential manager that once
    // waited for input and held the CLI open. The wait is bounded as well.
    Proc proc = run({"git", "-c", "credential.helper=", "ls-remote",
                     "https://github.com/pi-hole/" + repo, "--tags", branch},
                    "", false, kGitTimeoutSeconds);
    if (!proc.ok()) return "null";
    for (const auto& line : split(proc.out, '\n')) {
        std::string value = trim(line);
        if (!value.empty()) return value.substr(0, std::min<std::size_t>(8, value.size()));
    }
    return "null";
}

std::string ftl_query(const std::vector<std::string>& args) {
    if (!has_command(paths::ftl_binary())) return "null";
    std::vector<std::string> argv{paths::ftl_binary()};
    argv.insert(argv.end(), args.begin(), args.end());
    Proc proc = run(argv);
    std::string value = trim(proc.out);
    return proc.ok() && !value.empty() ? value : "null";
}

std::string web_interface_dir() { return cfg::webroot() + cfg::webhome(); }

bool valid_docker_tag(const std::string& tag) {
    static const std::regex release_regex(R"(^([0-9]+\.){1,2}(\*|[0-9]+)(-.*)?$)",
                                          std::regex::ECMAScript);
    static const std::regex nightly_regex(R"(^(nightly|dev.*)$)", std::regex::ECMAScript);
    return std::regex_match(tag, release_regex) || std::regex_match(tag, nightly_regex);
}

bool is_release_tag(const std::string& tag) {
    static const std::regex release_regex(R"(^([0-9]+\.){1,2}(\*|[0-9]+)(-.*)?$)",
                                          std::regex::ECMAScript);
    return std::regex_match(tag, release_regex);
}

}  // namespace

int cmd_version() {
    std::string file = paths::versions_file();
    Versions versions = load_versions(file);
    if (!fsx::exists(file)) {
        std::cout << "Could not find " << file << ". Running update now.\n";
        cmd_updatecheck({});
        versions = load_versions(file);
    }

    bool details = versions.get("CORE_BRANCH") != "master" ||
                   versions.get("WEB_BRANCH") != "master" ||
                   versions.get("FTL_BRANCH") != "master";

    if (details) {
        std::cout << "Core\n"
                  << "    Version is " << normalize_version(versions.get("CORE_VERSION"))
                  << " (Latest: " << normalize_version(versions.get("GITHUB_CORE_VERSION"))
                  << ")\n"
                  << "    Branch is " << normalize_version(versions.get("CORE_BRANCH")) << "\n"
                  << "    Hash is " << normalize_version(versions.get("CORE_HASH")) << " (Latest: "
                  << normalize_version(versions.get("GITHUB_CORE_HASH")) << ")\n";
        std::cout << "Web\n"
                  << "    Version is " << normalize_version(versions.get("WEB_VERSION"))
                  << " (Latest: " << normalize_version(versions.get("GITHUB_WEB_VERSION"))
                  << ")\n"
                  << "    Branch is " << normalize_version(versions.get("WEB_BRANCH")) << "\n"
                  << "    Hash is " << normalize_version(versions.get("WEB_HASH")) << " (Latest: "
                  << normalize_version(versions.get("GITHUB_WEB_HASH")) << ")\n";
        std::cout << "FTL\n"
                  << "    Version is " << normalize_version(versions.get("FTL_VERSION"))
                  << " (Latest: " << normalize_version(versions.get("GITHUB_FTL_VERSION"))
                  << ")\n"
                  << "    Branch is " << normalize_version(versions.get("FTL_BRANCH")) << "\n"
                  << "    Hash is " << normalize_version(versions.get("FTL_HASH")) << " (Latest: "
                  << normalize_version(versions.get("GITHUB_FTL_HASH")) << ")\n";
    } else {
        std::cout << "Core version is " << normalize_version(versions.get("CORE_VERSION"))
                  << " (Latest: " << normalize_version(versions.get("GITHUB_CORE_VERSION"))
                  << ")\n"
                  << "Web version is " << normalize_version(versions.get("WEB_VERSION"))
                  << " (Latest: " << normalize_version(versions.get("GITHUB_WEB_VERSION"))
                  << ")\n"
                  << "FTL version is " << normalize_version(versions.get("FTL_VERSION"))
                  << " (Latest: " << normalize_version(versions.get("GITHUB_FTL_VERSION"))
                  << ")\n";
    }
    return 0;
}

int cmd_updatecheck(const std::vector<std::string>& args) {
    make_git_non_interactive();
    const bool reboot = !args.empty() && args[0] == "reboot";

    if (is_root() && !platform::is_windows() && has_command("su")) {
        // Never write into /etc/zanhole as root: hand over to the zanhole user.
        std::string command = paths::zanhole_binary() + " updatechecker";
        if (reboot) command += " reboot";
        Proc proc = run({"su", "-s", "/bin/sh", "zanhole", "-c", command});
        return proc.status;
    }

    fsx::remove_file(paths::config_dir() + "/GitHubVersions");
    fsx::remove_file(paths::config_dir() + "/localbranches");
    fsx::remove_file(paths::config_dir() + "/localversions");

    std::string docker_tag;
    if (auto content = fsx::read_file(paths::env_or("ZANHOLE_DOCKER_TAG_FILE", "/zanhole.docker.tag")))
        docker_tag = trim(*content);
    if (!docker_tag.empty() && !valid_docker_tag(docker_tag)) docker_tag.clear();

    if (reboot) std::this_thread::sleep_for(std::chrono::seconds(30));

    Versions versions;
    const std::string core_dir = paths::repo_dir();
    const std::string web_dir = web_interface_dir();

    versions.set("CORE_VERSION", local_version(core_dir));
    versions.set("CORE_BRANCH", local_branch(core_dir));
    versions.set("CORE_HASH", local_hash(core_dir));
    versions.set("GITHUB_CORE_VERSION", remote_version("zan-hole", versions.get("CORE_BRANCH")));
    versions.set("GITHUB_CORE_HASH", remote_hash("zan-hole", versions.get("CORE_BRANCH")));

    versions.set("WEB_VERSION", local_version(web_dir));
    versions.set("WEB_BRANCH", local_branch(web_dir));
    versions.set("WEB_HASH", local_hash(web_dir));
    versions.set("GITHUB_WEB_VERSION", remote_version("web", versions.get("WEB_BRANCH")));
    versions.set("GITHUB_WEB_HASH", remote_hash("web", versions.get("WEB_BRANCH")));

    versions.set("FTL_VERSION", ftl_query({"version"}));
    versions.set("FTL_BRANCH", ftl_query({"branch"}));
    versions.set("FTL_HASH", ftl_query({"--hash"}));
    versions.set("GITHUB_FTL_VERSION", remote_version("FTL", versions.get("FTL_BRANCH")));
    versions.set("GITHUB_FTL_HASH", remote_hash("FTL", versions.get("FTL_BRANCH")));

    if (!docker_tag.empty()) {
        versions.set("DOCKER_VERSION", docker_tag);
        std::string docker_branch = is_release_tag(docker_tag) ? "master" : "";
        versions.set("GITHUB_DOCKER_VERSION", remote_version("docker-zan-hole", docker_branch));
    }

    std::string error;
    if (!write_versions_atomic(paths::versions_file(), versions, &error)) {
        std::cerr << "Unable to write " << paths::versions_file() << ": " << error << "\n";
        return 1;
    }
    return 0;
}

}  // namespace zanhole
