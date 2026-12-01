#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <security.h>
#include <schannel.h>
#include <shellapi.h>
#include <iphlpapi.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

using Bytes = std::vector<BYTE>;
using Token = std::array<BYTE, 32>;

struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE handle = nullptr) : value(handle) {}
    ~Handle() { if (valid()) CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
};

struct Socket {
    SOCKET value = INVALID_SOCKET;
    explicit Socket(SOCKET socket = INVALID_SOCKET) : value(socket) {}
    ~Socket() { if (valid()) closesocket(value); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    bool valid() const { return value != INVALID_SOCKET; }
    SOCKET release() { return std::exchange(value, INVALID_SOCKET); }
};

struct Lock {
    SRWLOCK& lock;
    explicit Lock(SRWLOCK& value) : lock(value) { AcquireSRWLockExclusive(&lock); }
    ~Lock() { ReleaseSRWLockExclusive(&lock); }
};

inline void ensure(bool ok, const char* error) {
    if (!ok) throw std::runtime_error(error);
}

inline std::wstring wide(std::string_view value) {
    if (value.empty()) return {};
    const auto size = static_cast<int>(value.size());
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), size, nullptr, 0);
    ensure(length > 0, "Invalid UTF-8.");
    std::wstring result(length, L'\0');
    ensure(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), size, result.data(), length) == length,
           "Invalid UTF-8.");
    return result;
}

inline void print(std::string_view text) {
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!output || output == INVALID_HANDLE_VALUE) {
        AttachConsole(ATTACH_PARENT_PROCESS);
        output = GetStdHandle(STD_OUTPUT_HANDLE);
    }
    if (!output || output == INVALID_HANDLE_VALUE) return;
    DWORD count = 0, mode = 0;
    if (GetConsoleMode(output, &mode)) {
        const auto message = wide(text);
        WriteConsoleW(output, message.data(), static_cast<DWORD>(message.size()), &count, nullptr);
    } else {
        WriteFile(output, text.data(), static_cast<DWORD>(text.size()), &count, nullptr);
    }
}

inline void randomBytes(void* target, ULONG length) {
    ensure(BCryptGenRandom(nullptr, static_cast<PUCHAR>(target), length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0,
           "Windows random number generator failed.");
}

inline bool equalSecret(const BYTE* left, const BYTE* right, size_t size) {
    volatile unsigned difference = 0;
    for (size_t index = 0; index < size; ++index)
        difference = difference | (left[index] ^ right[index]);
    return difference == 0;
}

inline bool exists(const std::wstring& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

inline void directory(const std::wstring& path) {
    if (CreateDirectoryW(path.c_str(), nullptr)) return;
    const auto info = GetFileAttributesW(path.c_str());
    ensure(info != INVALID_FILE_ATTRIBUTES && (info & FILE_ATTRIBUTE_DIRECTORY) && !(info & FILE_ATTRIBUTE_REPARSE_POINT),
           "Could not open the FlashClip directory.");
}

