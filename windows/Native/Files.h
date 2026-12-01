#pragma once
#include "State.h"
#include "Tls.h"
#include <functional>

struct Clipboard {
    HWND owner;
    explicit Clipboard(HWND window) : owner(window) {}
    bool publish(const std::vector<std::wstring>& files, bool png, const std::function<bool()>& allowed);
    void sweep(const std::wstring& incoming);
};

void receiveFiles(Tls& link, State& state, Clipboard& clipboard, const Token& token,
                  const std::function<bool()>& current);

