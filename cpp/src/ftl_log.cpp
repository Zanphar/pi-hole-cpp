// Mirroring the daemon's own messages into FTL.log.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/ftl_log.hpp"

#include "zanhole/core.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <streambuf>

namespace zanhole {
namespace ftllog {

namespace {

// A log that never shrinks is a log nobody keeps: start over rather than refuse
// to write or let an unattended service fill the disk.
constexpr std::uintmax_t kMaxLogBytes = 5 * 1024 * 1024;

// The file is shared by both streams and guarded, so a line from the DNS thread
// cannot land inside one from the web thread.
struct Sink {
    std::ofstream file;
    std::mutex mutex;
};

// Forwards every write to the console buffer it replaced and to the log file.
class TeeBuffer : public std::streambuf {
  public:
    TeeBuffer(std::streambuf* console, Sink& sink) : console_(console), sink_(sink) {}

  protected:
    int_type overflow(int_type ch) override {
        if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
        const char text = traits_type::to_char_type(ch);
        return write(&text, 1) ? ch : traits_type::eof();
    }

    std::streamsize xsputn(const char* text, std::streamsize count) override {
        if (count <= 0) return 0;
        if (!write(text, static_cast<std::size_t>(count))) return 0;
        return count;
    }

    int sync() override {
        std::lock_guard<std::mutex> lock(sink_.mutex);
        sink_.file.flush();
        if (console_ != nullptr) console_->pubsync();
        return 0;
    }

  private:
    bool write(const char* text, std::size_t count) {
        std::lock_guard<std::mutex> lock(sink_.mutex);
        sink_.file.write(text, static_cast<std::streamsize>(count));
        if (console_ != nullptr) console_->sputn(text, static_cast<std::streamsize>(count));
        return static_cast<bool>(sink_.file);
    }

    std::streambuf* console_;
    Sink& sink_;
};

std::unique_ptr<Sink> g_sink;
std::unique_ptr<TeeBuffer> g_out;
std::unique_ptr<TeeBuffer> g_err;
std::streambuf* g_console_out = nullptr;
std::streambuf* g_console_err = nullptr;

}  // namespace

bool attach(const std::string& path) {
    if (path.empty()) return false;
    if (g_sink) return true;  // already attached

    const std::filesystem::path target(path);
    if (target.has_parent_path()) fsx::mkdir_p(target.parent_path(), 0755);
    if (fsx::file_size(target) > kMaxLogBytes) fsx::remove_file(target);

    auto sink = std::make_unique<Sink>();
    sink->file.open(target, std::ios::out | std::ios::app | std::ios::binary);
    if (!sink->file) return false;

    g_sink = std::move(sink);
    g_console_out = std::cout.rdbuf();
    g_console_err = std::cerr.rdbuf();
    g_out = std::make_unique<TeeBuffer>(g_console_out, *g_sink);
    g_err = std::make_unique<TeeBuffer>(g_console_err, *g_sink);
    std::cout.rdbuf(g_out.get());
    std::cerr.rdbuf(g_err.get());

    // Only startup and failure messages go through these streams (queries are
    // written to the DNS log directly), so flushing every line costs nothing and
    // keeps the file truthful when the process is killed rather than stopped.
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;
    return true;
}

void detach() {
    if (!g_sink) return;

    std::cout.flush();
    std::cerr.flush();
    std::cout << std::nounitbuf;
    std::cerr << std::nounitbuf;
    std::cout.rdbuf(g_console_out);
    std::cerr.rdbuf(g_console_err);

    g_out.reset();
    g_err.reset();
    g_sink.reset();
    g_console_out = nullptr;
    g_console_err = nullptr;
}

}  // namespace ftllog
}  // namespace zanhole
