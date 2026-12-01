#include "Phrase.h"

namespace {
constexpr std::string_view words[]{
    "original", "baby", "parent", "set", "zombies", "graySON", "SONitor", "SONny", "SONcrates",
    "SONeybun", "SONgus", "goku", "henSON", "SONglasses", "khan", "kinsperSON", "timmy", "clowns",
    "chum", "brainrot", "matey", "shon", "la", "woodrow", "jackSON", "boss", "tucker", "playsta",
    "sahur", "toliver", "biSON", "daughter", "harley", "steel", "SONch", "dySON", "SONopoly",
    "SONton", "SONflower", "SONtario", "one"
};

char consoleKey(HANDLE input) {
    DWORD mode = 0;
    if (GetConsoleMode(input, &mode)) {
        if (WaitForSingleObject(input, 0) != WAIT_OBJECT_0) return 0;
        INPUT_RECORD record{};
        DWORD count = 0;
        if (ReadConsoleInputW(input, &record, 1, &count) && count && record.EventType == KEY_EVENT
            && record.Event.KeyEvent.bKeyDown) {
            const auto value = record.Event.KeyEvent.uChar.UnicodeChar;
            return value < 128 ? static_cast<char>(value) : 0;
        }
    } else {
        DWORD pending = 0, count = 0;
        char value = 0;
        if (PeekNamedPipe(input, nullptr, 0, nullptr, &pending, nullptr) && pending
            && ReadFile(input, &value, 1, &count, nullptr) && count) return value;
    }
    return 0;
}
}

Token phraseHash(const char* label, const Token& pin, const Token& first, const Token* second) {
    const auto length = std::strlen(label);
    Bytes message;
    message.reserve(length + 96);
    message.insert(message.end(), label, label + length);
    message.insert(message.end(), pin.begin(), pin.end());
    message.insert(message.end(), first.begin(), first.end());
    if (second) message.insert(message.end(), second->begin(), second->end());
    Token hash{};
    DWORD size = static_cast<DWORD>(hash.size());
    ensure(CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, message.data(),
        static_cast<DWORD>(message.size()), hash.data(), &size) && size == hash.size(), "Pairing hash failed.");
    return hash;
}

Phrase phraseWords(const Token& pin, const Token& server, const Token& phone) {
    auto hash = phraseHash("FlashClip/words/v2", pin, server, &phone);
    Phrase result{};
    size_t count = 0;
    for (;;) {
        for (const BYTE value : hash) {
            if (value >= 246) continue;
            const BYTE index = value % std::size(words);
            if (std::find(result.begin(), result.begin() + count, index) != result.begin() + count) continue;
            result[count++] = index;
            if (count == result.size()) return result;
        }
        hash = phraseHash("FlashClip/more-words/v2", pin, hash);
    }
}

PairConsole::PairConsole(const std::wstring& prefix, bool create) {
    const auto name = prefix + L".PairingWords";
    if (create) {
        mapping.value = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(Shared), name.c_str());
        const auto error = GetLastError();
        ensure(mapping.valid() && error != ERROR_ALREADY_EXISTS, "A pairing window is already open. Close it before retrying.");
    } else {
        mapping.value = OpenFileMappingW(FILE_MAP_WRITE, FALSE, name.c_str());
        if (!mapping.valid()) return;
    }
    data = static_cast<Shared*>(MapViewOfFile(mapping.value, FILE_MAP_WRITE, 0, 0, sizeof(Shared)));
    if (create) {
        ensure(data != nullptr, "Could not open the pairing window.");
        data->process = GetCurrentProcessId();
        data->expires = GetTickCount64() + 120000;
        InterlockedExchange(&data->stage, PairWaiting);
    } else if (data && step() != 0) {
        process.value = OpenProcess(SYNCHRONIZE, FALSE, data->process);
        if (!process.valid()) { UnmapViewOfFile(data); data = nullptr; }
    } else if (data) {
        UnmapViewOfFile(data);
        data = nullptr;
    }
}

PairConsole::~PairConsole() { if (data) UnmapViewOfFile(data); }
bool PairConsole::valid() const {
    return data && GetTickCount64() < data->expires &&
        (!process.valid() || WaitForSingleObject(process.value, 0) == WAIT_TIMEOUT);
}
LONG PairConsole::step() const { return data ? InterlockedCompareExchange(&data->stage, 0, 0) : 0; }
bool PairConsole::advance(LONG from, LONG to) const {
    return data && InterlockedCompareExchange(&data->stage, to, from) == from;
}
void PairConsole::show(const Phrase& phrase) const { data->words = phrase; }

std::wstring PairConsole::display() const {
    std::string result;
    for (const auto index : data->words) {
        if (index >= std::size(words)) return {};
        if (!result.empty()) result += "   ";
        result += words[index];
    }
    return wide(result);
}

void PairConsole::interact() const {
    print("On Android, open FlashClip and tap Find Windows. Keep this window open.\r\n");
    bool displayed = false, prompted = false;
    auto input = GetStdHandle(STD_INPUT_HANDLE);
    if (!input || input == INVALID_HANDLE_VALUE) {
        AttachConsole(ATTACH_PARENT_PROCESS);
        input = GetStdHandle(STD_INPUT_HANDLE);
    }
    while (valid() || step() == PairFinishing) {
        const auto stage = step();
        if (stage == PairDone) { print("Phone paired.\r\n"); return; }
        if (stage == PairClosed) break;
        if (stage >= PairWords && !displayed) {
            print("Type these three words on Android, one per box:\r\n\r\n");
            for (auto index : data->words) print(std::string(words[index]) + "  ");
            print("\r\n\r\n");
            displayed = true;
        }
        if (stage == PairPhoneReady && !prompted) {
            print("Press Y only if your Android screen says the words matched. Press N to cancel.\r\n");
            prompted = true;
        }
        const auto key = consoleKey(input);
        if (stage == PairPhoneReady && (key == 'y' || key == 'Y'))
            advance(PairPhoneReady, PairApproved);
        if (stage < PairApproved && (key == 'n' || key == 'N' || key == 27)) break;
        Sleep(40);
    }
    const auto stage = step();
    if (stage == PairDone) { print("Phone paired.\r\n"); return; }
    if (stage < PairFinishing) advance(stage, PairClosed);
    print("Pairing ended. Open FlashClip Pair Phone again to retry.\r\n");
}
