#include "Files.h"
#include <shlobj.h>
#include <cwctype>

namespace {
constexpr size_t chunkSize = 64 * 1024;
constexpr uint64_t pngLimit = 16 * 1024 * 1024;
constexpr uint64_t dayTicks = 86400ULL * 10000000ULL;

struct Find {
    HANDLE value;
    ~Find() { if (value != INVALID_HANDLE_VALUE) FindClose(value); }
};

struct Global {
    HGLOBAL value;
    explicit Global(size_t size) : value(size ? GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, size) : nullptr) {}
    ~Global() { if (value) GlobalFree(value); }
    bool set(UINT format) {
        if (!format || !value || !SetClipboardData(format, value)) return false;
        value = nullptr;
        return true;
    }
};

struct OpenClipboardScope { ~OpenClipboardScope() { CloseClipboard(); } };

bool startsWithPath(const std::wstring& path, const std::wstring& prefix) {
    return path.size() >= prefix.size() &&
        CompareStringOrdinal(path.c_str(), static_cast<int>(prefix.size()), prefix.c_str(),
            static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL;
}

bool equalName(const std::wstring& left, const std::wstring& right) {
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}

void deleteBatch(const std::wstring& folder) {
    const auto attributes = GetFileAttributesW(folder.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)
        || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return;
    WIN32_FIND_DATAW entry{};
    Find find{FindFirstFileW((folder + L"\\*").c_str(), &entry)};
    if (find.value != INVALID_HANDLE_VALUE) {
        do {
            if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                DeleteFileW((folder + L"\\" + entry.cFileName).c_str());
        } while (FindNextFileW(find.value, &entry));
    }
    RemoveDirectoryW(folder.c_str());
}

struct Batch {
    std::wstring path;
    bool committed = false;
    ~Batch() { if (!committed && !path.empty()) deleteBatch(path); }
};

std::wstring stagingName(const std::wstring& root) {
    std::array<BYTE, 16> data{};
    randomBytes(data.data(), static_cast<ULONG>(data.size()));
    constexpr std::wstring_view hex = L"0123456789abcdef";
    std::wstring result = root + L"\\";
    for (const auto byte : data) {
        result += hex[byte >> 4];
        result += hex[byte & 15];
    }
    return result;
}

void validateName(const std::wstring& name) {
    ensure(!name.empty() && name.size() <= 160 && name.back() != L'.'
        && !iswspace(name.front()) && !iswspace(name.back()), "A file name is invalid.");
    ensure(std::none_of(name.begin(), name.end(), [](wchar_t c) {
        return c < L' ' || std::wstring_view(L"<>:\"/\\|?*").find(c) != std::wstring_view::npos;
    }), "A file name is invalid.");
    auto stem = name.substr(0, name.find(L'.'));
    while (!stem.empty() && stem.back() == L' ') stem.pop_back();
    constexpr const wchar_t* reserved[]{L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$"};
    for (auto item : reserved) ensure(!equalName(stem, item), "A file name is reserved by Windows.");
    if (stem.size() == 4 && std::wstring_view(L"123456789\u00b9\u00b2\u00b3").find(stem[3]) != std::wstring_view::npos) {
        stem.pop_back();
        ensure(!equalName(stem, L"COM") && !equalName(stem, L"LPT"), "A file name is reserved by Windows.");
    }
}

void writeFile(HANDLE file, const void* data, DWORD size) {
    DWORD written = 0;
    ensure(WriteFile(file, data, size, &written, nullptr) && written == size, "Windows could not save the shared file.");
}

void markAttachment(const std::wstring& destination) {
    Handle zone(CreateFileW((destination + L":Zone.Identifier").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    ensure(zone.valid(), "Windows could not mark the shared file as an attachment.");
    constexpr char marker[] = "[ZoneTransfer]\r\nZoneId=3\r\n";
    writeFile(zone.value, marker, sizeof(marker) - 1);
}

std::wstring normalized(std::wstring path) {
    if (startsWithPath(path, L"\\\\?\\UNC\\")) return L"\\\\" + path.substr(8);
    if (startsWithPath(path, L"\\\\?\\")) return path.substr(4);
    return path;
}

bool readClipboardPaths(std::vector<std::wstring>& paths) {
    if (!IsClipboardFormatAvailable(CF_HDROP)) return true;
    const auto drop = static_cast<HDROP>(GetClipboardData(CF_HDROP));
    if (!drop) return false;
    const auto count = DragQueryFileW(drop, 0xffffffff, nullptr, 0);
    if (count > 100000) return false;
    for (UINT index = 0; index < count; ++index) {
        const auto size = DragQueryFileW(drop, index, nullptr, 0);
        if (!size || size > 32767) return false;
        std::wstring path(size + 1, L'\0');
        if (DragQueryFileW(drop, index, path.data(), size + 1) != size) return false;
        path.resize(size);
        paths.push_back(normalized(std::move(path)));
    }
    return true;
}
}

bool Clipboard::publish(const std::vector<std::wstring>& files, bool png, const std::function<bool()>& allowed) {
    size_t chars = 1;
    for (const auto& path : files) chars += path.size() + 1;
    Global drop(sizeof(DROPFILES) + chars * sizeof(wchar_t));
    auto payload = drop.value ? static_cast<DROPFILES*>(GlobalLock(drop.value)) : nullptr;
    if (!payload) return false;
    payload->pFiles = sizeof(DROPFILES);
    payload->fWide = TRUE;
    auto cursor = reinterpret_cast<wchar_t*>(payload + 1);
    for (const auto& path : files) {
        std::memcpy(cursor, path.c_str(), (path.size() + 1) * sizeof(wchar_t));
        cursor += path.size() + 1;
    }
    GlobalUnlock(drop.value);

    Global history(sizeof(DWORD)), cloud(sizeof(DWORD)), effect(sizeof(DWORD));
    const auto effectValue = effect.value ? static_cast<DWORD*>(GlobalLock(effect.value)) : nullptr;
    if (!effectValue) return false;
    *effectValue = DROPEFFECT_COPY;
    GlobalUnlock(effect.value);

    Global image(0);
    if (png) {
        Handle file(CreateFileW(files.front().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        LARGE_INTEGER size{};
        if (file.valid() && GetFileSizeEx(file.value, &size) && size.QuadPart >= 8
            && static_cast<uint64_t>(size.QuadPart) <= pngLimit) {
            if (image.value) GlobalFree(image.value);
            image.value = GlobalAlloc(GMEM_MOVEABLE, static_cast<size_t>(size.QuadPart));
            auto buffer = image.value ? static_cast<BYTE*>(GlobalLock(image.value)) : nullptr;
            if (buffer) {
                DWORD read = 0;
                constexpr BYTE signature[]{0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a};
                const bool valid = ReadFile(file.value, buffer, static_cast<DWORD>(size.QuadPart), &read, nullptr)
                    && read == size.QuadPart && std::memcmp(buffer, signature, sizeof(signature)) == 0;
                GlobalUnlock(image.value);
                if (!valid) { GlobalFree(image.value); image.value = nullptr; }
            } else if (image.value) {
                GlobalFree(image.value);
                image.value = nullptr;
            }
        }
    }
    const UINT noHistory = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    const UINT noCloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    const UINT preferred = RegisterClipboardFormatW(L"Preferred DropEffect");
    for (int attempt = 0; attempt < 16; ++attempt) {
        if (!allowed()) return false;
        if (OpenClipboard(owner)) {
            OpenClipboardScope scope;
            if (!allowed() || !EmptyClipboard() || !history.set(noHistory) || !cloud.set(noCloud)
                || !drop.set(CF_HDROP)) return false;
            effect.set(preferred);
            if (image.value) image.set(RegisterClipboardFormatW(L"PNG"));
            return true;
        }
        Sleep(attempt < 4 ? 8 : 35);
    }
    return false;
}

void Clipboard::sweep(const std::wstring& incoming) {
    FILETIME time{};
    GetSystemTimeAsFileTime(&time);
    const auto now = (uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    WIN32_FIND_DATAW entry{};
    Find find{FindFirstFileW((incoming + L"\\*").c_str(), &entry)};
    if (find.value == INVALID_HANDLE_VALUE) return;
    std::vector<std::wstring> candidates;
    do {
        const std::wstring_view name(entry.cFileName);
        const auto modified = (uint64_t(entry.ftLastWriteTime.dwHighDateTime) << 32) | entry.ftLastWriteTime.dwLowDateTime;
        const auto id = name.starts_with(L"retired-") ? name.substr(8) : name;
        if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            || id.size() != 32 || id.find_first_not_of(L"0123456789abcdef") != std::wstring_view::npos
            || (!name.starts_with(L"retired-") && (modified > now || now - modified < dayTicks))) continue;
        candidates.push_back(incoming + L"\\" + std::wstring(name));
    } while (candidates.size() < 32 && FindNextFileW(find.value, &entry));
    if (candidates.empty() || !OpenClipboard(owner)) return;

    std::vector<std::wstring> retired;
    {
        OpenClipboardScope scope;
        std::vector<std::wstring> references;
        if (!readClipboardPaths(references)) return;
        for (const auto& path : candidates) {
            const auto prefix = normalized(path) + L"\\";
            if (std::any_of(references.begin(), references.end(), [&](const auto& item) {
                return startsWithPath(item, prefix);
            })) continue;
            const auto name = path.substr(incoming.size() + 1);
            if (name.starts_with(L"retired-")) {
                retired.push_back(path);
            } else {
                auto target = incoming + L"\\retired-" + name;
                if (MoveFileW(path.c_str(), target.c_str())) retired.push_back(std::move(target));
            }
        }
    }
    for (const auto& path : retired) deleteBatch(path);
}

void receiveFiles(Tls& link, State& state, Clipboard& clipboard, const Token& token,
                  const std::function<bool()>& current) {
    struct Entry { std::wstring name; uint64_t size; bool png; };
    constexpr auto streamSize = UINT64_MAX;
    const auto started = GetTickCount64();
    const auto count = link.number(2);
    ensure(count >= 1 && count <= 128, "Choose up to 128 files.");
    const auto config = state.settings();
    const auto limit = uint64_t(config.limitMiB) * 1024 * 1024;
    const auto samePhone = [&](const Config& check) {
        return check.paired && equalSecret(token.data(), check.token.data(), token.size());
    };
    const auto limitMessage = "The batch exceeds the Windows file-size limit or contains an invalid chunk.";
    std::vector<Entry> entries;
    entries.reserve(static_cast<size_t>(count));
    uint64_t knownTotal = 0;
    for (uint64_t index = 0; index < count; ++index) {
        auto name = wide(link.text(640));
        validateName(name);
        const auto mime = link.text(128);
        const auto size = link.number(8);
        if (size != streamSize) {
            ensure(size <= limit && knownTotal <= limit - size, limitMessage);
            knownTotal += size;
        }
        const auto extensionAt = name.find_last_of(L'.');
        const auto extension = extensionAt == std::wstring::npos ? L"" : name.substr(extensionAt);
        const auto stem = name.substr(0, extensionAt);
        auto candidate = name;
        for (int suffix = 2; std::any_of(entries.begin(), entries.end(), [&](const auto& entry) {
            return equalName(entry.name, candidate);
        }); ++suffix) {
            candidate = stem + L" (" + std::to_wstring(suffix) + L")" + extension;
        }
        entries.push_back({std::move(candidate), size, mime == "image/png" || equalName(extension, L".png")});
    }
    if (!config.enabled || !samePhone(config) || !current()) {
        link.reply(false, "File transfers are paused or the phone was disconnected.");
        return;
    }

    Batch batch{stagingName(state.incoming)};
    directory(batch.path);
    link.reply(true);
    std::vector<std::wstring> paths;
    paths.reserve(entries.size());
    Bytes buffer(chunkSize);
    uint64_t total = 0;
    for (const auto& entry : entries) {
        auto destination = batch.path + L"\\" + entry.name;
        {
            Handle file(CreateFileW(destination.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
            ensure(file.valid(), "Windows could not create the shared file.");
            uint64_t remaining = entry.size;
            const bool streamed = remaining == streamSize;
            while (remaining > 0) {
                ensure(GetTickCount64() - started < 3600000 && current(), "The file transfer expired or was interrupted.");
                const auto length = streamed ? link.number(4) : std::min<uint64_t>(remaining, chunkSize);
                if (length == 0) break;
                ensure(length <= chunkSize && length <= limit - total, limitMessage);
                link.read(buffer.data(), static_cast<size_t>(length));
                writeFile(file.value, buffer.data(), static_cast<DWORD>(length));
                total += length;
                if (!streamed) remaining -= length;
            }
        }
        markAttachment(destination);
        paths.push_back(std::move(destination));
    }
    ensure(link.number(1) == 0xa5, "The file transfer did not finish correctly.");
    {
        Handle folder(CreateFileW(batch.path.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        FILETIME time{};
        GetSystemTimeAsFileTime(&time);
        ensure(folder.valid() && SetFileTime(folder.value, nullptr, nullptr, &time),
            "Could not mark the staging folder as ready.");
    }
    const auto updated = state.settings();
    ensure(updated.enabled && samePhone(updated) && total <= uint64_t(updated.limitMiB) * 1024 * 1024,
        "File transfers are paused, revoked, or the size limit changed.");
    ensure(clipboard.publish(paths, entries.size() == 1 && entries.front().png, current),
           "Windows could not open the clipboard.");
    batch.committed = true;
    link.reply(true);
}

