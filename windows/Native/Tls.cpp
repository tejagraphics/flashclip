#include "Tls.h"

namespace {
constexpr DWORD contextFlags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
    ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;
struct ContextToken {
    SecBuffer buffer{0, SECBUFFER_TOKEN, nullptr};
    ~ContextToken() { if (buffer.pvBuffer) FreeContextBuffer(buffer.pvBuffer); }
};
}

Credential::Credential(PCCERT_CONTEXT certificate) {
    SCHANNEL_CRED options{};
    options.dwVersion = SCHANNEL_CRED_VERSION;
    options.cCreds = 1;
    options.paCred = &certificate;
    options.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    options.dwFlags = SCH_USE_STRONG_CRYPTO;
    TimeStamp expiry{};
    ensure(AcquireCredentialsHandleW(nullptr, const_cast<wchar_t*>(UNISP_NAME_W), SECPKG_CRED_INBOUND,
        nullptr, &options, nullptr, nullptr, &value, &expiry) == SEC_E_OK,
        "Could not initialize Windows TLS credentials.");
}

Credential::~Credential() { FreeCredentialsHandle(&value); }

Tls::Tls(SOCKET connection, Credential& credential, HANDLE cancellation)
    : socket(connection), cancelled(cancellation), activity(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {
    ensure(activity.valid() && WSAEventSelect(socket, activity.value, FD_READ | FD_WRITE | FD_CLOSE) == 0,
        "Could not watch the encrypted connection.");
    SecInvalidateHandle(&context);
    timeout(7000);
    const auto deadline = GetTickCount64() + 7000;
    try {
        for (;;) {
            ensure(GetTickCount64() < deadline, "TLS handshake timed out.");
            if (incoming.empty()) receive(128 * 1024);
            SecBuffer buffers[] = {
                {static_cast<ULONG>(incoming.size()), SECBUFFER_TOKEN, incoming.data()},
                {0, SECBUFFER_EMPTY, nullptr}
            };
            SecBufferDesc input{SECBUFFER_VERSION, 2, buffers};
            ContextToken token;
            SecBufferDesc output{SECBUFFER_VERSION, 1, &token.buffer};
            DWORD granted = 0;
            TimeStamp expiry{};
            const auto status = AcceptSecurityContext(&credential.value, SecIsValidHandle(&context) ? &context : nullptr,
                &input, contextFlags, SECURITY_NATIVE_DREP, &context, &output, &granted, &expiry);
            if (token.buffer.cbBuffer != 0)
                send(static_cast<const BYTE*>(token.buffer.pvBuffer), token.buffer.cbBuffer);
            if (status == SEC_E_INCOMPLETE_MESSAGE) {
                receive(128 * 1024);
                continue;
            }
            ensure(status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED, "TLS handshake failed.");
            const size_t extra = buffers[1].BufferType == SECBUFFER_EXTRA ? buffers[1].cbBuffer : 0;
            ensure(extra <= incoming.size(), "Invalid Windows TLS state.");
            consumed = incoming.size() - extra;
            if (status == SEC_E_OK) break;
            incoming.erase(incoming.begin(), incoming.begin() + consumed);
            consumed = 0;
        }
        ensure(QueryContextAttributesW(&context, SECPKG_ATTR_STREAM_SIZES, &sizes) == SEC_E_OK
            && sizes.cbMaximumMessage && sizes.cbMaximumMessage <= 16384
            && sizes.cbHeader + sizes.cbTrailer <= 2048, "Invalid Windows TLS record sizes.");
        // Discard any extra handshake capacity and keep one small TLS record per direction.
        incoming.erase(incoming.begin(), incoming.begin() + consumed);
        incoming.shrink_to_fit();
        incoming.reserve(18 * 1024);
        consumed = 0;
        outgoing.resize(sizes.cbHeader + sizes.cbMaximumMessage + sizes.cbTrailer);
    } catch (...) {
        if (SecIsValidHandle(&context)) DeleteSecurityContext(&context);
        throw;
    }
}

Tls::~Tls() { DeleteSecurityContext(&context); }

void Tls::timeout(DWORD milliseconds) {
    waitTime = milliseconds;
}

void Tls::wait(ULONGLONG deadline) {
    const auto now = GetTickCount64();
    ensure(now < deadline, "The connection timed out.");
    const HANDLE events[]{cancelled, activity.value};
    const auto result = WaitForMultipleObjects(2, events, FALSE, static_cast<DWORD>(deadline - now));
    ensure(result == WAIT_OBJECT_0 + 1, "The connection closed or timed out.");
    WSANETWORKEVENTS changes{};
    ensure(WSAEnumNetworkEvents(socket, activity.value, &changes) == 0, "The connection closed.");
}

void Tls::send(const BYTE* data, size_t size) {
    const auto deadline = GetTickCount64() + waitTime;
    while (size) {
        ensure(WaitForSingleObject(cancelled, 0) == WAIT_TIMEOUT, "The connection closed.");
        const int result = ::send(socket, reinterpret_cast<const char*>(data), static_cast<int>(size), 0);
        if (result == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            wait(deadline);
            continue;
        }
        ensure(result > 0, "The phone disconnected.");
        data += result;
        size -= result;
    }
}

void Tls::receive(size_t limit) {
    const auto used = incoming.size();
    ensure(used < limit, "TLS record too large.");
    const auto count = std::min<size_t>(limit - used, 18 * 1024);
    incoming.resize(used + count);
    const auto deadline = GetTickCount64() + waitTime;
    int result;
    for (;;) {
        ensure(WaitForSingleObject(cancelled, 0) == WAIT_TIMEOUT, "The connection closed.");
        result = recv(socket, reinterpret_cast<char*>(incoming.data() + used), static_cast<int>(count), 0);
        if (result != SOCKET_ERROR || WSAGetLastError() != WSAEWOULDBLOCK) break;
        wait(deadline);
    }
    ensure(result > 0, "The phone disconnected.");
    incoming.resize(used + result);
}

void Tls::decrypt() {
    incoming.erase(incoming.begin(), incoming.begin() + consumed);
    consumed = 0;
    for (;;) {
        if (incoming.empty()) receive(18 * 1024);
        SecBuffer buffers[] = {
            {static_cast<ULONG>(incoming.size()), SECBUFFER_DATA, incoming.data()},
            {0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}
        };
        SecBufferDesc record{SECBUFFER_VERSION, 4, buffers};
        const auto status = DecryptMessage(&context, &record, 0, nullptr);
        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            receive(18 * 1024);
            continue;
        }
        ensure(status == SEC_E_OK, "The encrypted connection closed.");
        consumed = incoming.size();
        plainSize = 0;
        for (const auto& buffer : buffers) {
            if (buffer.BufferType == SECBUFFER_EXTRA) {
                ensure(buffer.cbBuffer <= consumed, "Invalid Windows TLS record.");
                consumed -= buffer.cbBuffer;
            }
            if (buffer.BufferType == SECBUFFER_DATA) {
                plain = static_cast<const BYTE*>(buffer.pvBuffer);
                plainSize = buffer.cbBuffer;
            }
        }
        if (plainSize) return;
        incoming.erase(incoming.begin(), incoming.begin() + consumed);
        consumed = 0;
    }
}

void Tls::read(void* destination, size_t remaining) {
    auto output = static_cast<BYTE*>(destination);
    while (remaining) {
        if (plainSize == 0) decrypt();
        const auto count = std::min(remaining, plainSize);
        std::memcpy(output, plain, count);
        output += count;
        plain += count;
        remaining -= count;
        plainSize -= count;
    }
}

void Tls::write(const void* data, size_t size) {
    auto source = static_cast<const BYTE*>(data);
    while (size) {
        const auto count = static_cast<ULONG>(std::min<size_t>(size, sizes.cbMaximumMessage));
        std::memcpy(outgoing.data() + sizes.cbHeader, source, count);
        SecBuffer buffers[] = {
            {sizes.cbHeader, SECBUFFER_STREAM_HEADER, outgoing.data()},
            {count, SECBUFFER_DATA, outgoing.data() + sizes.cbHeader},
            {sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, outgoing.data() + sizes.cbHeader + count},
            {0, SECBUFFER_EMPTY, nullptr}
        };
        SecBufferDesc record{SECBUFFER_VERSION, 4, buffers};
        ensure(EncryptMessage(&context, 0, &record, 0) == SEC_E_OK, "Could not encrypt the FlashClip response.");
        // Schannel can report a shorter trailer than the allocated capacity.
        send(outgoing.data(), buffers[0].cbBuffer + buffers[1].cbBuffer + buffers[2].cbBuffer);
        source += count;
        size -= count;
    }
}

uint64_t Tls::number(unsigned length) {
    BYTE data[8]{};
    read(data, length);
    uint64_t number = 0;
    for (unsigned index = 0; index < length; ++index) number = (number << 8) | data[index];
    return number;
}

std::string Tls::text(unsigned maximum) {
    const auto size = static_cast<size_t>(number(2));
    ensure(size <= maximum, "File or device metadata is too long.");
    std::string result(size, '\0');
    read(result.data(), size);
    return result;
}

void Tls::reply(bool success, std::string_view message) {
    BYTE response[512]{};
    ensure(message.size() <= sizeof(response) - 3, "FlashClip response is too large.");
    response[0] = success ? 0 : 1;
    response[1] = static_cast<BYTE>(message.size() >> 8);
    response[2] = static_cast<BYTE>(message.size());
    if (!message.empty()) std::memcpy(response + 3, message.data(), message.size());
    write(response, 3 + message.size());
}

