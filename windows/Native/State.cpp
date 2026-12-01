#include "State.h"

namespace {
struct MutexGuard {
    HANDLE mutex;
    explicit MutexGuard(HANDLE handle) : mutex(handle) {
        const auto status = WaitForSingleObject(mutex, 5000);
        ensure(status == WAIT_OBJECT_0 || status == WAIT_ABANDONED, "FlashClip settings are busy.");
    }
    ~MutexGuard() { ReleaseMutex(mutex); }
};

uint64_t now() {
    FILETIME time{};
    GetSystemTimeAsFileTime(&time);
    return (uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

std::wstring suffix(const std::wstring& root, bool test) {
    if (!test) return L"";
    size_t hash = 5381;
    for (wchar_t c : root) hash = hash * 33 + c;
    return L"." + std::to_wstring(hash);
}

Bytes readProtected(const std::wstring& path) {
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    ensure(file.valid(), "Could not read FlashClip settings.");
    LARGE_INTEGER size{};
    ensure(GetFileSizeEx(file.value, &size) && size.QuadPart > 0 && size.QuadPart <= 65536,
           "Invalid FlashClip settings size.");
    Bytes encrypted(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    ensure(ReadFile(file.value, encrypted.data(), static_cast<DWORD>(encrypted.size()), &read, nullptr)
        && read == encrypted.size(), "Could not read FlashClip settings.");
    DATA_BLOB input{read, encrypted.data()}, output{};
    ensure(CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output),
           "Windows could not unlock FlashClip settings.");
    Bytes result(output.pbData, output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

void writeProtected(const std::wstring& path, const void* value, DWORD size) {
    DATA_BLOB input{size, reinterpret_cast<BYTE*>(const_cast<void*>(value))}, output{};
    ensure(CryptProtectData(&input, L"FlashClip", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output),
           "Windows could not protect FlashClip settings.");
    const auto temporary = path + L".new";
    bool saved = false;
    {
        Handle file(CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        DWORD written = 0;
        saved = file.valid() && WriteFile(file.value, output.pbData, output.cbData, &written, nullptr)
            && written == output.cbData && FlushFileBuffers(file.value);
    }
    LocalFree(output.pbData);
    if (saved) saved = MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!saved) DeleteFileW(temporary.c_str());
    ensure(saved, "Could not save FlashClip settings.");
}

Bytes decode64(const std::string& value) {
    DWORD size = 0;
    ensure(CryptStringToBinaryA(value.c_str(), static_cast<DWORD>(value.size()), CRYPT_STRING_BASE64, nullptr, &size,
        nullptr, nullptr), "Invalid pairing settings.");
    Bytes data(size);
    ensure(CryptStringToBinaryA(value.c_str(), static_cast<DWORD>(value.size()), CRYPT_STRING_BASE64, data.data(), &size,
        nullptr, nullptr), "Invalid pairing settings.");
    return data;
}

std::string encode64(const BYTE* data, DWORD size) {
    DWORD length = 0;
    ensure(CryptBinaryToStringA(data, size, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &length),
           "Could not encode pairing code.");
    std::string value(length, '\0');
    ensure(CryptBinaryToStringA(data, size, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, value.data(), &length),
           "Could not encode pairing code.");
    const auto padding = value.find_first_of("=\0", 0, 2);
    if (padding != std::string::npos) value.resize(padding);
    for (auto& c : value) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    return value;
}

struct Key {
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0;
    ~Key() {
        if (key && NCryptDeleteKey(key, 0) != ERROR_SUCCESS) NCryptFreeObject(key);
        if (provider) NCryptFreeObject(provider);
    }
};

Bytes makeIdentity() {
    Key key;
    std::array<BYTE, 12> random{};
    randomBytes(random.data(), static_cast<ULONG>(random.size()));
    const auto keyName = L"FlashClip-" + wide(encode64(random.data(), static_cast<DWORD>(random.size())));
    ensure(NCryptOpenStorageProvider(&key.provider, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS &&
           NCryptCreatePersistedKey(key.provider, &key.key, NCRYPT_ECDSA_P256_ALGORITHM, keyName.c_str(), 0, 0)
               == ERROR_SUCCESS, "Could not create a FlashClip identity key.");
    DWORD policy = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    ensure(NCryptSetProperty(key.key, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&policy),
        sizeof(policy), NCRYPT_PERSIST_FLAG) == ERROR_SUCCESS &&
        NCryptFinalizeKey(key.key, 0) == ERROR_SUCCESS, "Could not initialize the FlashClip identity key.");

    BYTE name[128]{};
    DWORD length = sizeof(name);
    ensure(CertStrToNameW(X509_ASN_ENCODING, L"CN=FlashClip", CERT_X500_NAME_STR, nullptr, name, &length, nullptr),
           "Could not create the FlashClip certificate name.");
    CERT_NAME_BLOB subject{length, name};
    CRYPT_KEY_PROV_INFO info{};
    info.pwszContainerName = const_cast<wchar_t*>(keyName.c_str());
    info.pwszProvName = const_cast<wchar_t*>(MS_KEY_STORAGE_PROVIDER);
    info.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
    CRYPT_ALGORITHM_IDENTIFIER signature{};
    signature.pszObjId = const_cast<char*>(szOID_ECDSA_SHA256);
    SYSTEMTIME start{}, end{};
    GetSystemTime(&start);
    --start.wYear;
    end = start;
    end.wYear += 11;
    // Avoid an invalid February 29 when deriving certificates across years.
    if (start.wMonth == 2 && start.wDay == 29) start.wDay = end.wDay = 28;

    const auto cert = CertCreateSelfSignCertificate(key.key, &subject, 0, &info, &signature, &start, &end, nullptr);
    ensure(cert != nullptr, "Could not create the FlashClip certificate.");
    auto memory = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    const bool added = memory && CertAddCertificateContextToStore(memory, cert, CERT_STORE_ADD_ALWAYS, nullptr);
    CRYPT_DATA_BLOB blob{};
    constexpr DWORD flags = EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY | REPORT_NO_PRIVATE_KEY;
    bool exported = added && PFXExportCertStoreEx(memory, &blob, L"", nullptr, flags);
    Bytes result(exported ? blob.cbData : 0);
    if (exported) {
        blob.pbData = result.data();
        exported = PFXExportCertStoreEx(memory, &blob, L"", nullptr, flags);
    }
    if (memory) CertCloseStore(memory, 0);
    CertFreeCertificateContext(cert);
    ensure(exported, "Could not export the FlashClip certificate.");
    return result;
}

bool hash256(const BYTE* data, DWORD size, Token& output) {
    DWORD length = static_cast<DWORD>(output.size());
    return CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, data, size, output.data(), &length)
        && length == output.size();
}
}

State::State(std::wstring path, bool testMode)
    : root(std::move(path)), incoming(root + L"\\Incoming"), objectPrefix(L"Local\\FlashClip.Native" + suffix(root, testMode)),
      test(testMode), gate(CreateMutexW(nullptr, FALSE, (objectPrefix + L".Config").c_str())) {
    ensure(gate.valid(), "Could not open FlashClip settings lock.");
    directory(root);
    directory(incoming);
    MutexGuard lock(gate.value);
    loadIdentity();
}

State::~State() {
    if (cert) CertFreeCertificateContext(cert);
    if (store) CertCloseStore(store, 0);
}

void State::loadIdentity() {
    // The store keeps Schannel's usable private key available across receiver restarts.
    const auto identity = root + L"\\identity.bin";
    const auto pinPath = root + L"\\native-pin.bin";
    store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER,
                         test ? L"FlashClipTest" : L"FlashClip");
    ensure(store != nullptr, "Could not open the FlashClip certificate store.");
    if (exists(pinPath)) {
        const auto pin = readProtected(pinPath);
        ensure(pin.size() == fingerprint.size(), "Invalid FlashClip identity.");
        PCCERT_CONTEXT candidate = nullptr;
        while ((candidate = CertEnumCertificatesInStore(store, candidate)) != nullptr) {
            if (hash256(candidate->pbCertEncoded, candidate->cbCertEncoded, fingerprint)
                && equalSecret(fingerprint.data(), pin.data(), pin.size())) {
                cert = candidate;
                return;
            }
        }
    }
    if (!exists(identity)) {
        auto pfx = makeIdentity();
        writeProtected(identity, pfx.data(), static_cast<DWORD>(pfx.size()));
        SecureZeroMemory(pfx.data(), pfx.size());
    }
    auto data = readProtected(identity);
    CRYPT_DATA_BLOB blob{static_cast<DWORD>(data.size()), data.data()};
    auto imported = PFXImportCertStore(&blob, L"", CRYPT_USER_KEYSET | PKCS12_PREFER_CNG_KSP);
    SecureZeroMemory(data.data(), data.size());
    ensure(imported != nullptr, "Windows could not import the FlashClip certificate.");
    auto candidate = CertEnumCertificatesInStore(imported, nullptr);
    const auto added = candidate && CertAddCertificateContextToStore(store, candidate, CERT_STORE_ADD_REPLACE_EXISTING, &cert);
    if (candidate) CertFreeCertificateContext(candidate);
    CertCloseStore(imported, 0);
    ensure(added && hash256(cert->pbCertEncoded, cert->cbCertEncoded, fingerprint), "Could not pin the FlashClip certificate.");
    writeProtected(pinPath, fingerprint.data(), static_cast<DWORD>(fingerprint.size()));
}

Config State::readConfig() const {
    Config config;
    const auto path = root + L"\\native-settings.bin";
    if (exists(path)) {
        const auto data = readProtected(path);
        ensure(data.size() >= 38 && data.size() <= 166 && data[0] == 1, "Invalid FlashClip settings.");
        config.enabled = (data[1] & 1) != 0;
        config.paired = (data[1] & 2) != 0;
        std::memcpy(&config.limitMiB, data.data() + 2, sizeof(config.limitMiB));
        ensure(config.limitMiB >= 1 && config.limitMiB <= 2048, "Invalid FlashClip file-size limit.");
        std::copy_n(data.begin() + 6, config.token.size(), config.token.begin());
        config.name.assign(data.begin() + 38, data.end());
        return config;
    }

    const auto original = root + L"\\settings.bin";
    if (!exists(original)) return config;
    const auto data = readProtected(original);
    // The v1 receiver wrote this fixed JSON schema with System.Text.Json.
    const std::string json(data.begin(), data.end());
    config.enabled = json.find("\"Enabled\":false") == std::string::npos;
    const auto limit = json.find("\"LimitMiB\":");
    if (limit != std::string::npos) {
        const auto parsed = std::strtoul(json.c_str() + limit + 11, nullptr, 10);
        if (parsed >= 1 && parsed <= 2048) config.limitMiB = static_cast<uint32_t>(parsed);
    }
    constexpr std::string_view tokenField = "\"Token\":\"";
    const auto token = json.find(tokenField);
    if (token != std::string::npos) {
        const auto begin = token + tokenField.size();
        const auto end = json.find('"', begin);
        ensure(end != std::string::npos, "Invalid legacy pairing settings.");
        const auto decoded = decode64(json.substr(begin, end - begin));
        ensure(decoded.size() == config.token.size(), "Invalid legacy pairing token.");
        std::copy(decoded.begin(), decoded.end(), config.token.begin());
        config.paired = true;
        config.name = "Previously paired phone";
    }
    writeConfig(config);
    // Remove the migrated credential so revocation cannot be bypassed by starting v1 again.
    if (!DeleteFileW(original.c_str())) {
        const auto migrated = root + L"\\settings-v1-migrated.bin";
        MoveFileExW(original.c_str(), migrated.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    }
    return config;
}

void State::writeConfig(const Config& value) const {
    Bytes data(38 + value.name.size());
    data[0] = 1;
    data[1] = static_cast<BYTE>((value.enabled ? 1 : 0) | (value.paired ? 2 : 0));
    std::memcpy(data.data() + 2, &value.limitMiB, sizeof(value.limitMiB));
    std::copy(value.token.begin(), value.token.end(), data.begin() + 6);
    std::copy(value.name.begin(), value.name.end(), data.begin() + 38);
    writeProtected(root + L"\\native-settings.bin", data.data(), static_cast<DWORD>(data.size()));
}

Config State::settings() const {
    MutexGuard lock(gate.value);
    return readConfig();
}

void State::configure(bool enabled, uint32_t limit, bool changeLimit) {
    MutexGuard lock(gate.value);
    auto config = readConfig();
    if (changeLimit) config.limitMiB = limit;
    else config.enabled = enabled;
    writeConfig(config);
}

void State::revoke() {
    MutexGuard lock(gate.value);
    auto config = readConfig();
    config.paired = false;
    config.name.clear();
    config.token.fill(0);
    writeConfig(config);
    DeleteFileW((root + L"\\native-invite.bin").c_str());
}

std::string State::invite() {
    MutexGuard lock(gate.value);
    ensure(!readConfig().paired, "A phone is already paired. Use revoke to remove its access.");
    Invitation invitation{};
    invitation.expires = now() + 300ULL * 10000000ULL;
    randomBytes(invitation.secret.data(), static_cast<ULONG>(invitation.secret.size()));
    writeProtected(root + L"\\native-invite.bin", &invitation, sizeof(invitation));
    BYTE code[20]{};
    std::copy_n(fingerprint.begin(), 4, code);
    std::copy(invitation.secret.begin(), invitation.secret.end(), code + 4);
    return encode64(code, sizeof(code));
}

Invitation State::invitation() const {
    const auto path = root + L"\\native-invite.bin";
    if (!exists(path)) return {};
    try {
        const auto data = readProtected(path);
        Invitation result{};
        if (data.size() == sizeof(result)) std::memcpy(&result, data.data(), sizeof(result));
        return result.expires > now() ? result : Invitation{};
    } catch (const std::runtime_error&) { return {}; }
}

Token State::claim(const Invitation& expected, const std::string& name) {
    MutexGuard lock(gate.value);
    auto config = readConfig();
    const auto current = invitation();
    ensure(!config.paired && current.expires && current.expires == expected.expires
        && equalSecret(current.secret.data(), expected.secret.data(), current.secret.size()),
        "Pairing code expired or was already used.");
    return savePair(config, name);
}

Token State::claimWords(const std::string& name) {
    MutexGuard lock(gate.value);
    auto config = readConfig();
    ensure(!config.paired, "A phone is already paired.");
    return savePair(config, name);
}

Token State::savePair(Config& config, const std::string& name) const {
    randomBytes(config.token.data(), static_cast<ULONG>(config.token.size()));
    config.paired = true;
    config.name = name;
    writeConfig(config);
    DeleteFileW((root + L"\\native-invite.bin").c_str());
    return config.token;
}

Token proof(const Invitation& invitation, bool server, const std::array<BYTE, 16>& client,
            const std::array<BYTE, 16>& nonce, const Token& fingerprint) {
    BYTE data[69]{'F', 'C', 'L', '1', server ? BYTE(1) : BYTE(2)};
    std::copy(client.begin(), client.end(), data + 5);
    std::copy(nonce.begin(), nonce.end(), data + 21);
    std::copy(fingerprint.begin(), fingerprint.end(), data + 37);
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    ensure(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0,
           "Windows HMAC is unavailable.");
    Token result{};
    const auto status = BCryptHash(algorithm, const_cast<PUCHAR>(invitation.secret.data()),
        static_cast<ULONG>(invitation.secret.size()), data, sizeof(data), result.data(), static_cast<ULONG>(result.size()));
    BCryptCloseAlgorithmProvider(algorithm, 0);
    ensure(status == 0, "Windows HMAC failed.");
    return result;
}

