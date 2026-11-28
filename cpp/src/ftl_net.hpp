// Cross-platform socket helpers for the C++ FTL clone.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>

#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace zanhole {
namespace ftlnet {

#if defined(_WIN32)
using socket_t = SOCKET;
inline constexpr socket_t kInvalidSocket = INVALID_SOCKET;
#else
using socket_t = int;
inline constexpr socket_t kInvalidSocket = -1;
#endif

// WSAStartup is reference counted by the OS; run it once per process.
inline bool ensure_sockets() {
#if defined(_WIN32)
    static const bool started = [] {
        WSADATA data;
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return started;
#else
    return true;
#endif
}

inline void close_socket(socket_t socket_fd) {
    if (socket_fd == kInvalidSocket) return;
#if defined(_WIN32)
    closesocket(socket_fd);
#else
    ::close(socket_fd);
#endif
}

inline int last_error() {
#if defined(_WIN32)
    return WSAGetLastError();
#else
    return errno;
#endif
}

// Makes accept() report EWOULDBLOCK instead of waiting for the next client.
inline bool set_nonblocking(socket_t socket_fd) {
#if defined(_WIN32)
    u_long enabled = 1;
    return ioctlsocket(socket_fd, FIONBIO, &enabled) == 0;
#else
    const int flags = fcntl(socket_fd, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(socket_fd, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

// Restores blocking reads on an accepted socket: Winsock lets a connection
// inherit the listener's non-blocking mode.
inline bool set_blocking(socket_t socket_fd) {
#if defined(_WIN32)
    u_long disabled = 0;
    return ioctlsocket(socket_fd, FIONBIO, &disabled) == 0;
#else
    const int flags = fcntl(socket_fd, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(socket_fd, F_SETFL, flags & ~O_NONBLOCK) == 0;
#endif
}

// accept() failures caused by the pending client going away, not by a broken
// listener.
inline bool transient_accept_error(int error) {
#if defined(_WIN32)
    return error == WSAEWOULDBLOCK || error == WSAECONNRESET || error == WSAECONNABORTED ||
           error == WSAEINTR || error == WSAEINPROGRESS;
#else
    return error == EAGAIN || error == EWOULDBLOCK || error == ECONNRESET ||
           error == ECONNABORTED || error == EINTR || error == EPROTO;
#endif
}

inline void set_timeout(socket_t socket_fd, int milliseconds) {
#if defined(_WIN32)
    DWORD value = static_cast<DWORD>(milliseconds);
    setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&value),
               sizeof(value));
    setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&value),
               sizeof(value));
#else
    timeval value{};
    value.tv_sec = milliseconds / 1000;
    value.tv_usec = (milliseconds % 1000) * 1000;
    setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, &value, sizeof(value));
    setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO, &value, sizeof(value));
#endif
}

inline std::string address_string(const sockaddr_storage& storage) {
    char host[NI_MAXHOST] = {0};
    socklen_t length =
        storage.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (getnameinfo(reinterpret_cast<const sockaddr*>(&storage), length, host, sizeof(host),
                    nullptr, 0, NI_NUMERICHOST) == 0)
        return host;
    return "unknown";
}

inline bool send_all(socket_t socket_fd, const void* data, std::size_t length) {
    const auto* cursor = static_cast<const char*>(data);
    std::size_t sent = 0;
    while (sent < length) {
#if defined(_WIN32)
        int chunk = send(socket_fd, cursor + sent, static_cast<int>(length - sent), 0);
#else
        ssize_t chunk = send(socket_fd, cursor + sent, length - sent, MSG_NOSIGNAL);
#endif
        if (chunk <= 0) return false;
        sent += static_cast<std::size_t>(chunk);
    }
    return true;
}

inline bool recv_all(socket_t socket_fd, void* data, std::size_t length) {
    auto* cursor = static_cast<char*>(data);
    std::size_t received = 0;
    while (received < length) {
#if defined(_WIN32)
        int chunk = recv(socket_fd, cursor + received, static_cast<int>(length - received), 0);
#else
        ssize_t chunk = recv(socket_fd, cursor + received, length - received, 0);
#endif
        if (chunk <= 0) return false;
        received += static_cast<std::size_t>(chunk);
    }
    return true;
}

}  // namespace ftlnet
}  // namespace zanhole
