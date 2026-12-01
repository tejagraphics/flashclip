#pragma once
#include "Common.h"

class Credential {
public:
    explicit Credential(PCCERT_CONTEXT certificate);
    ~Credential();
    Credential(const Credential&) = delete;
    CredHandle value{};
};

class Tls {
public:
    Tls(SOCKET socket, Credential& credential, HANDLE cancelled);
    ~Tls();
    Tls(const Tls&) = delete;

    void timeout(DWORD milliseconds);
    void read(void* destination, size_t remaining);
    void write(const void* data, size_t size);
    uint64_t number(unsigned length);
    std::string text(unsigned maximum);
    void reply(bool success, std::string_view message = {});

private:
    SOCKET socket;
    HANDLE cancelled;
    Handle activity;
    DWORD waitTime = 7000;
    CtxtHandle context{};
    SecPkgContext_StreamSizes sizes{};
    Bytes incoming;
    Bytes outgoing;
    size_t consumed = 0;
    const BYTE* plain = nullptr;
    size_t plainSize = 0;
    void receive(size_t limit);
    void send(const BYTE* data, size_t size);
    void decrypt();
    void wait(ULONGLONG deadline);
};

