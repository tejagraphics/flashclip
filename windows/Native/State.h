#pragma once
#include "Common.h"

struct Config {
    bool enabled = true;
    uint32_t limitMiB = 64;
    bool paired = false;
    Token token{};
    std::string name;
};

struct Invitation {
    uint64_t expires = 0;
    std::array<BYTE, 16> secret{};
};

class State {
public:
    const std::wstring root;
    const std::wstring incoming;
    const std::wstring objectPrefix;
    const bool test;
    Token fingerprint{};

    State(std::wstring path, bool testMode);
    ~State();
    State(const State&) = delete;
    State& operator=(const State&) = delete;

    Config settings() const;
    void configure(bool enabled, uint32_t limit, bool changeLimit);
    void revoke();
    std::string invite();
    Invitation invitation() const;
    Token claim(const Invitation& expected, const std::string& name);
    Token claimWords(const std::string& name);
    PCCERT_CONTEXT certificate() const { return cert; }

private:
    Handle gate;
    HCERTSTORE store = nullptr;
    PCCERT_CONTEXT cert = nullptr;
    Config readConfig() const;
    void writeConfig(const Config& value) const;
    Token savePair(Config& config, const std::string& name) const;
    void loadIdentity();
};

Token proof(const Invitation& invitation, bool server, const std::array<BYTE, 16>& client,
            const std::array<BYTE, 16>& nonce, const Token& fingerprint);

