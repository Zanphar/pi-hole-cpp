// Live log tail (replaces tailFunc in the zanhole script).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"

#include <chrono>
#include <fstream>
#include <iostream>
#include <regex>
#include <thread>

namespace zanhole {

namespace {

class LinePrinter {
  public:
    explicit LinePrinter(std::string filter) : filter_(std::move(filter)) {
        if (!filter_.empty()) {
            try {
                regex_ = std::regex(filter_, std::regex::ECMAScript);
                have_regex_ = true;
            } catch (const std::regex_error&) {
                have_regex_ = false;
            }
        }
    }

    void print(const std::string& line) {
        if (!filter_.empty()) {
            bool match = have_regex_ ? std::regex_search(line, regex_)
                                     : contains(line, filter_);
            if (!match) return;
        }

        static const std::regex date_prefix(R"(^[A-Z][a-z]{2} [ 0-9][0-9] )");
        static const std::regex dnsmasq_tag(R"( ?dnsmasq\[[0-9]+\])");
        std::string cleaned = std::regex_replace(line, date_prefix, "");
        cleaned = std::regex_replace(cleaned, dnsmasq_tag, "");

        if (contains(cleaned, "denied ") || contains(cleaned, "gravity blocked ")) {
            std::cout << col::red() << cleaned << col::nc() << "\n";
        } else if (contains(cleaned, "query[A") || contains(cleaned, "DHCP")) {
            std::cout << col::nc() << cleaned << col::nc() << "\n";
        } else {
            std::cout << col::gray() << cleaned << col::nc() << "\n";
        }
        std::cout.flush();
    }

  private:
    std::string filter_;
    std::regex regex_;
    bool have_regex_ = false;
};

}  // namespace

int cmd_tail(const std::vector<std::string>& args) {
    if (!cfg::query_logging()) std::cout << "  " << col::cross() << " Warning: Query logging is disabled\n";
    std::cout << "  " << col::info() << " Press Ctrl-C to exit\n";

    const std::string logfile = cfg::dnsmasq_log();
    LinePrinter printer(args.empty() ? "" : args[0]);

    auto content = fsx::read_file(logfile);
    if (!content) {
        std::cout << "  " << col::cross() << " Unable to read " << logfile << "\n";
        return 1;
    }

    std::vector<std::string> lines = split(*content, '\n');
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    std::size_t start = lines.size() > 10 ? lines.size() - 10 : 0;
    for (std::size_t i = start; i < lines.size(); ++i) printer.print(lines[i]);

    std::uintmax_t offset = content->size();
    std::string partial;

    while (true) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        std::error_code ec;
        std::uintmax_t size = std::filesystem::file_size(logfile, ec);
        if (ec) continue;
        if (size < offset) {
            offset = 0;
            partial.clear();
        }
        if (size <= offset) continue;

        std::ifstream in(logfile, std::ios::binary);
        if (!in) continue;
        in.seekg(static_cast<std::streamoff>(offset));
        std::string chunk(static_cast<std::size_t>(size - offset), '\0');
        in.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        chunk.resize(static_cast<std::size_t>(in.gcount()));
        offset = size;

        partial += chunk;
        std::size_t newline = 0;
        while ((newline = partial.find('\n')) != std::string::npos) {
            std::string line = partial.substr(0, newline);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            printer.print(line);
            partial.erase(0, newline + 1);
        }
    }
}

}  // namespace zanhole
