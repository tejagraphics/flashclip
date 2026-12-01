#pragma once
#include "Common.h"

using Phrase = std::array<BYTE, 3>;
Token phraseHash(const char* label, const Token& pin, const Token& first, const Token* second = nullptr);
Phrase phraseWords(const Token& pin, const Token& server, const Token& phone);

enum PairStep : LONG { PairWaiting = 1, PairClaimed, PairWords, PairPhoneReady, PairApproved, PairFinishing, PairDone, PairClosed };

class PairConsole {
public:
    PairConsole(const std::wstring& prefix, bool create);
    ~PairConsole();
    bool valid() const;
    LONG step() const;
    bool advance(LONG from, LONG to) const;
    void show(const Phrase& words) const;
    void interact() const;
    std::wstring display() const;

private:
    struct Shared { ULONGLONG expires; DWORD process; volatile LONG stage; Phrase words; };
    Handle mapping;
    Handle process;
    Shared* data = nullptr;
};
