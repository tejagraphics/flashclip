#include "Files.h"
#include "Phrase.h"
#include "State.h"
#include "Tls.h"
#include <process.h>
#include <memory>

namespace {
constexpr unsigned tcpPort = 45881, discoveryPort = 45882;
constexpr int socketLimit = 4;

std::wstring installationRoot() {
    const auto length = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    ensure(length > 0 && length < 32768, "LOCALAPPDATA is unavailable.");
    std::wstring path(length, L'\0');
    const auto actual = GetEnvironmentVariableW(L"LOCALAPPDATA", path.data(), length);
    ensure(actual > 0 && actual < length, "LOCALAPPDATA is unavailable.");
    path.resize(actual);
    return path + L"\\FlashClip";
}

std::string hostName() {
    wchar_t name[64]{};
    DWORD length = static_cast<DWORD>(std::size(name));
    char utf8[256]{};
    if (!GetComputerNameW(name, &length)) return "Windows";
    const auto count = WideCharToMultiByte(CP_UTF8, 0, name, static_cast<int>(length),
        utf8, sizeof(utf8), nullptr, nullptr);
    return count > 0 ? std::string(utf8, count) : "Windows";
}

bool onLink(const sockaddr_in& remote, const sockaddr_in* local, bool test) {
    const auto address = ntohl(remote.sin_addr.s_addr);
    if (test) return address == INADDR_LOOPBACK;
    if (address < 0x01000000 || (address >> 24) == 127 || address >= 0xe0000000) return false;
    ULONG size = 16 * 1024;
    Bytes storage(size);
    constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER |
        GAA_FLAG_SKIP_FRIENDLY_NAME;
    auto adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(storage.data());
    auto result = GetAdaptersAddresses(AF_INET, flags, nullptr, adapter, &size);
    if (result == ERROR_BUFFER_OVERFLOW && size <= 256 * 1024) {
        storage.resize(size);
        adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(storage.data());
        result = GetAdaptersAddresses(AF_INET, flags, nullptr, adapter, &size);
    }
    if (result != NO_ERROR) return false;
    for (; adapter; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp ||
            (adapter->IfType != IF_TYPE_ETHERNET_CSMACD && adapter->IfType != IF_TYPE_IEEE80211)) continue;
        for (auto unicast = adapter->FirstUnicastAddress; unicast; unicast = unicast->Next) {
            const auto& candidate = unicast->Address;
            if (!candidate.lpSockaddr || candidate.lpSockaddr->sa_family != AF_INET ||
                candidate.iSockaddrLength < sizeof(sockaddr_in) ||
                !unicast->OnLinkPrefixLength || unicast->OnLinkPrefixLength > 32) continue;
            const auto* interface = reinterpret_cast<const sockaddr_in*>(candidate.lpSockaddr);
            if (local && local->sin_addr.s_addr != interface->sin_addr.s_addr) continue;
            const auto mask = UINT32_MAX << (32 - unicast->OnLinkPrefixLength);
            if ((ntohl(interface->sin_addr.s_addr) & mask) == (address & mask)) return true;
        }
    }
    return false;
}

struct Wsa {
    Wsa() {
        WSADATA data{};
        ensure(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Windows networking is unavailable.");
    }
    ~Wsa() { WSACleanup(); }
};

struct WsaEvent {
    WSAEVENT value = WSACreateEvent();
    ~WsaEvent() { if (value != WSA_INVALID_EVENT) WSACloseEvent(value); }
};

void openPort(const Socket& socket, unsigned port, bool test) {
    BOOL exclusive = TRUE;
    ensure(socket.valid() && setsockopt(socket.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
        reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) == 0, "Could not open a FlashClip socket.");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<u_short>(port));
    address.sin_addr.s_addr = htonl(test ? INADDR_LOOPBACK : INADDR_ANY);
    ensure(bind(socket.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
           "FlashClip's network port is busy. Exit the old receiver and try again.");
}

u_short boundPort(SOCKET socket) {
    sockaddr_in address{};
    int size = sizeof(address);
    ensure(getsockname(socket, reinterpret_cast<sockaddr*>(&address), &size) == 0, "Could not read the local port.");
    return ntohs(address.sin_port);
}

class Receiver {
public:
    Receiver(State& state, HWND owner) : state(state), clipboard(owner), credential(state.certificate()), name(hostName()) {
        clients.fill(INVALID_SOCKET);
    }
    void run(HANDLE stop, HANDLE changed);

private:
    struct Job { Receiver* app; size_t slot; SOCKET socket; HANDLE cancelled; };
    State& state;
    Clipboard clipboard;
    Credential credential;
    std::string name;
    SRWLOCK guard = SRWLOCK_INIT;
    std::array<SOCKET, socketLimit> clients;
    std::array<HANDLE, socketLimit> cancellations{};
    SOCKET active = INVALID_SOCKET;
    Token activeToken{};
    std::atomic_bool stopping = false;

    void respond(SOCKET udp, unsigned port);
    void acceptClient(SOCKET tcp);
    static unsigned __stdcall worker(void* data);
    void session(SOCKET socket, HANDLE cancelled);
    void pair(Tls& link);
    void pairWords(Tls& link);
    void stopClients();
    void interrupt(SOCKET socket);
};

void Receiver::respond(SOCKET udp, unsigned port) {
    BYTE data[64]{};
    sockaddr_in remote{};
    int size = sizeof(remote);
    const auto count = recvfrom(udp, reinterpret_cast<char*>(data), sizeof(data), 0,
        reinterpret_cast<sockaddr*>(&remote), &size);
    const bool pairing = count == 21 && std::memcmp(data, "FCLQ2", 5) == 0;
    const bool knownPeer = count == 25 && std::memcmp(data, "FCLQ1", 5) == 0 &&
        std::memcmp(data + 21, state.fingerprint.data(), 4) == 0;
    if ((!pairing && !knownPeer) || !onLink(remote, nullptr, state.test)) return;
    if (pairing) {
        PairConsole console(state.objectPrefix, false);
        if (!console.valid() || console.step() != PairWaiting) return;
    }
    BYTE response[280]{};
    std::memcpy(response, pairing ? "FCLR2" : "FCLR1", 5);
    std::memcpy(response + 5, data + 5, 16);
    response[21] = static_cast<BYTE>(port >> 8);
    response[22] = static_cast<BYTE>(port);
    std::memcpy(response + 23, name.data(), name.size());
    sendto(udp, reinterpret_cast<const char*>(response), static_cast<int>(23 + name.size()), 0,
        reinterpret_cast<const sockaddr*>(&remote), size);
}

void Receiver::acceptClient(SOCKET tcp) {
    sockaddr_in remote{}, local{};
    int size = sizeof(remote);
    Socket socket(accept(tcp, reinterpret_cast<sockaddr*>(&remote), &size));
    if (!socket.valid()) return;
    size = sizeof(local);
    if (getsockname(socket.value, reinterpret_cast<sockaddr*>(&local), &size) != 0 ||
        !onLink(remote, &local, state.test)) return;

    // Remove the inherited listener event before this worker installs its own.
    if (WSAEventSelect(socket.value, nullptr, 0) != 0) return;
    BOOL enabled = TRUE;
    setsockopt(socket.value, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&enabled), sizeof(enabled));
    setsockopt(socket.value, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&enabled), sizeof(enabled));
    Lock lock(guard);
    const auto position = std::find(clients.begin(), clients.end(), INVALID_SOCKET);
    if (position == clients.end()) return;
    const auto cancelled = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!cancelled) return;
    auto data = new Job{this, static_cast<size_t>(position - clients.begin()), socket.value, cancelled};
    const auto thread = reinterpret_cast<HANDLE>(_beginthreadex(nullptr, 0, worker, data, 0, nullptr));
    if (!thread) { CloseHandle(cancelled); delete data; return; }
    cancellations[position - clients.begin()] = cancelled;
    *position = socket.release();
    CloseHandle(thread);
}

unsigned __stdcall Receiver::worker(void* argument) {
    const auto job = *static_cast<Job*>(argument);
    delete static_cast<Job*>(argument);
    try { job.app->session(job.socket, job.cancelled); }
    catch (const std::exception&) { }
    Lock lock(job.app->guard);
    if (job.app->active == job.socket) job.app->active = INVALID_SOCKET;
    closesocket(job.socket);
    CloseHandle(job.cancelled);
    job.app->cancellations[job.slot] = nullptr;
    job.app->clients[job.slot] = INVALID_SOCKET;
    return 0;
}

void Receiver::pair(Tls& link) {
    const auto invited = state.invitation();
    if (!invited.expires) {
        link.reply(false, "Run FlashClip.cmd pair on Windows first.");
        return;
    }
    std::array<BYTE, 16> client{}, nonce{};
    link.read(client.data(), client.size());
    randomBytes(nonce.data(), static_cast<ULONG>(nonce.size()));
    const auto serverProof = proof(invited, true, client, nonce, state.fingerprint);
    BYTE response[51]{};
    std::copy(nonce.begin(), nonce.end(), response + 3);
    std::copy(serverProof.begin(), serverProof.end(), response + 19);
    link.write(response, sizeof(response));
    Token supplied{};
    link.read(supplied.data(), supplied.size());
    const auto clientProof = proof(invited, false, client, nonce, state.fingerprint);
    if (!equalSecret(supplied.data(), clientProof.data(), supplied.size())) {
        link.reply(false, "Pairing code did not match.");
        return;
    }
    const auto phone = link.text(128);
    const auto printable = wide(phone);
    ensure(!printable.empty() && std::none_of(printable.begin(), printable.end(), [](wchar_t c) {
        return c < 32 || (c >= 127 && c <= 159);
    }), "Invalid phone name.");
    try {
        const auto token = state.claim(invited, phone);
        link.reply(true, name);
        link.write(token.data(), token.size());
    } catch (const std::runtime_error& error) {
        link.reply(false, error.what());
    }
}

void Receiver::session(SOCKET connection, HANDLE cancelled) {
    Tls link(connection, credential, cancelled);
    char hello[4]{};
    link.read(hello, sizeof(hello));
    if (std::memcmp(hello, "FCL1", 4) != 0) return;
    const auto mode = link.number(1);
    if (mode == 1) {
        if (state.test) pair(link);
        else link.reply(false, "Update FlashClip on Android to pair using words.");
        return;
    }
    if (mode == 4) { pairWords(link); return; }
    if (mode != 2) return;
    Token token{};
    link.read(token.data(), token.size());
    const auto config = state.settings();
    if (!config.paired || !equalSecret(config.token.data(), token.data(), token.size())) {
        link.reply(false, "Pairing was revoked or is invalid. Pair again.");
        return;
    }
    {
        Lock lock(guard);
        if (stopping) return;
        if (active != INVALID_SOCKET) interrupt(active);
        active = connection;
        activeToken = token;
    }
    const auto current = [&] {
        Lock lock(guard);
        return !stopping && active == connection;
    };
    link.reply(true, name);
    while (current()) {
        link.timeout(75000);
        switch (link.number(1)) {
        case 1:
            link.reply(true);
            break;
        case 2:
            link.timeout(30000);
            try { receiveFiles(link, state, clipboard, token, current); }
            catch (const std::runtime_error& error) { link.reply(false, error.what()); return; }
            break;
        case 3:
            link.number(4);
            break;
        default:
            return;
        }
    }
}

void Receiver::pairWords(Tls& link) {
    PairConsole console(state.objectPrefix, false);
    if (!console.valid() || !console.advance(PairWaiting, PairClaimed)) {
        link.reply(false, "Open a fresh FlashClip Pair Phone window on Windows.");
        return;
    }
    try {
        link.timeout(7000);
        Token server{}, phone{}, phoneCommit{};
        randomBytes(server.data(), static_cast<ULONG>(server.size()));
        const auto commitment = phraseHash("FlashClip/server/v2", state.fingerprint, server);
        link.reply(true);
        link.write(commitment.data(), commitment.size());
        link.read(phoneCommit.data(), phoneCommit.size());
        link.write(server.data(), server.size());
        link.read(phone.data(), phone.size());
        const auto expected = phraseHash("FlashClip/phone/v2", state.fingerprint, phone, &commitment);
        ensure(equalSecret(phoneCommit.data(), expected.data(), expected.size()), "Could not verify this pairing request.");
        console.show(phraseWords(state.fingerprint, server, phone));
        ensure(console.valid() && console.advance(PairClaimed, PairWords), "This pairing window has closed.");
        link.reply(true);

        for (;;) {
            // Android sends a keepalive while the user types. Each read is bounded.
            ensure(console.valid() && console.step() == PairWords && !stopping, "This pairing window has closed.");
            const auto message = link.number(1);
            if (message == 1) break;
            ensure(message == 0, "This pairing request was cancelled.");
        }
        const auto phoneName = link.text(128);
        const auto printable = wide(phoneName);
        ensure(!printable.empty() && std::none_of(printable.begin(), printable.end(), [](wchar_t c) {
            return c < 32 || (c >= 127 && c <= 159);
        }), "Invalid phone name.");
        ensure(console.valid() && console.advance(PairWords, PairPhoneReady), "This pairing window has closed.");
        while (console.valid() && console.step() == PairPhoneReady && !stopping) Sleep(45);
        ensure(console.valid() && !stopping && console.advance(PairApproved, PairFinishing), "This pairing was not approved on Windows.");
        const auto token = state.claimWords(phoneName);
        console.advance(PairFinishing, PairDone);
        link.reply(true, name);
        link.write(token.data(), token.size());
    } catch (const std::runtime_error& error) {
        const auto stage = console.step();
        if (stage != PairDone) console.advance(stage, PairClosed);
        link.reply(false, error.what());
    }
}

void Receiver::interrupt(SOCKET socket) {
    const auto position = std::find(clients.begin(), clients.end(), socket);
    if (position != clients.end()) SetEvent(cancellations[position - clients.begin()]);
}

void Receiver::stopClients() {
    stopping = true;
    {
        Lock lock(guard);
        active = INVALID_SOCKET;
        for (auto socket : clients) if (socket != INVALID_SOCKET) interrupt(socket);
    }
    for (;;) {
        {
            Lock lock(guard);
            if (std::all_of(clients.begin(), clients.end(), [](SOCKET socket) {
                return socket == INVALID_SOCKET;
            })) break;
        }
        // Keep the window responsive while a worker finishes a clipboard operation.
        MSG message{};
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        Sleep(10);
    }
}

void Receiver::run(HANDLE stop, HANDLE changed) {
    Socket tcp(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)), udp(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    openPort(tcp, state.test ? 0 : tcpPort, state.test);
    openPort(udp, state.test ? 0 : discoveryPort, state.test);
    ensure(listen(tcp.value, 8) == 0, "Could not start the FlashClip TCP listener.");
    WsaEvent tcpReady, udpReady;
    ensure(tcpReady.value != WSA_INVALID_EVENT && udpReady.value != WSA_INVALID_EVENT &&
        WSAEventSelect(tcp.value, tcpReady.value, FD_ACCEPT) == 0 &&
        WSAEventSelect(udp.value, udpReady.value, FD_READ) == 0, "Could not watch FlashClip sockets.");
    const unsigned port = boundPort(tcp.value);
    if (state.test) {
        const auto path = state.root + L"\\ports.txt";
        Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        const auto numbers = std::to_string(port) + "\n" + std::to_string(boundPort(udp.value)) + "\n";
        DWORD written = 0;
        ensure(file.valid() && WriteFile(file.value, numbers.data(), static_cast<DWORD>(numbers.size()), &written, nullptr),
               "Could not write test ports.");
    }

    const HANDLE events[]{ stop, changed, tcpReady.value, udpReady.value };
    auto sweepAt = GetTickCount64() + 3600000;
    clipboard.sweep(state.incoming);
    try {
        for (;;) {
            const auto delay = static_cast<DWORD>(std::clamp<int64_t>(static_cast<int64_t>(sweepAt - GetTickCount64()), 0, 3600000));
            const auto ready = MsgWaitForMultipleObjects(static_cast<DWORD>(std::size(events)), events, FALSE, delay, QS_ALLINPUT);
            if (ready == WAIT_OBJECT_0) break;
            if (ready == WAIT_OBJECT_0 + 1) {
                const auto config = state.settings();
                Lock lock(guard);
                if (active != INVALID_SOCKET &&
                    (!config.paired || !equalSecret(config.token.data(), activeToken.data(), activeToken.size()))) {
                    interrupt(active);
                    active = INVALID_SOCKET;
                }
            } else if (ready == WAIT_OBJECT_0 + 2) {
                WSANETWORKEVENTS info{};
                if (WSAEnumNetworkEvents(tcp.value, tcpReady.value, &info) == 0 && (info.lNetworkEvents & FD_ACCEPT))
                    acceptClient(tcp.value);
            } else if (ready == WAIT_OBJECT_0 + 3) {
                WSANETWORKEVENTS info{};
                if (WSAEnumNetworkEvents(udp.value, udpReady.value, &info) == 0 && (info.lNetworkEvents & FD_READ))
                    respond(udp.value, port);
            } else if (ready == WAIT_OBJECT_0 + 4) {
                MSG message{};
                while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
            } else {
                ensure(ready == WAIT_TIMEOUT, "FlashClip's event loop failed.");
            }
            if (GetTickCount64() >= sweepAt) {
                clipboard.sweep(state.incoming);
                sweepAt = GetTickCount64() + 3600000;
            }
        }
    } catch (...) {
        stopClients();
        throw;
    }
    stopClients();
}

std::wstring prefixFor(const std::wstring& root, bool test) {
    if (!test) return L"Local\\FlashClip.Native";
    size_t hash = 5381;
    for (wchar_t character : root) hash = hash * 33 + character;
    return L"Local\\FlashClip.Native." + std::to_wstring(hash);
}

bool receiverRunning(const std::wstring& prefix) {
    Handle receiver(OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, (prefix + L".Run").c_str()));
    if (!receiver.valid()) return false;
    const auto wait = WaitForSingleObject(receiver.value, 0);
    if (wait == WAIT_TIMEOUT) return true;
    if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) ReleaseMutex(receiver.value);
    return false;
}

int run(const std::wstring& root, bool test) {
    const auto prefix = prefixFor(root, test);
    Handle mutex(CreateMutexW(nullptr, FALSE, (prefix + L".Run").c_str()));
    ensure(mutex.valid(), "Could not reserve the FlashClip receiver.");
    const auto ownership = WaitForSingleObject(mutex.value, 0);
    if (ownership == WAIT_TIMEOUT) return 0;
    ensure(ownership == WAIT_OBJECT_0 || ownership == WAIT_ABANDONED, "Could not lock the FlashClip receiver.");
    Handle stop(CreateEventW(nullptr, TRUE, FALSE, (prefix + L".Stop").c_str()));
    Handle changed(CreateEventW(nullptr, FALSE, FALSE, (prefix + L".Changed").c_str()));
    ensure(stop.valid() && changed.valid(), "Could not initialize FlashClip controls.");
    ResetEvent(stop.value);
    State state(root, test);
    Wsa wsa;
    const auto owner = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
    ensure(owner != nullptr, "Could not create the Windows clipboard owner.");
    try {
        Receiver receiver(state, owner);
        receiver.run(stop.value, changed.value);
    } catch (...) {
        DestroyWindow(owner);
        throw;
    }
    DestroyWindow(owner);
    return 0;
}

void launchReceiver(const std::wstring& root, bool test) {
    wchar_t executable[32768]{};
    ensure(GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable))) > 0,
        "Could not locate FlashClip.exe.");
    auto command = L"\"" + std::wstring(executable) + (test ? L"\" --test \"" + root + L"\" run" : L"\" run");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    ensure(CreateProcessW(executable, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
        &startup, &process), "Could not start the background receiver.");
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
}

class SetupWindow {
public:
    explicit SetupWindow(State& state) : state(state) {}
    int open() {
        Handle instance(CreateMutexW(nullptr, FALSE, (state.objectPrefix + L".Setup").c_str()));
        const auto alreadyOpen = GetLastError() == ERROR_ALREADY_EXISTS;
        ensure(instance.valid(), "Could not reserve the setup window.");
        if (alreadyOpen) {
            if (const auto existing = FindWindowW(L"FlashClipSetup", nullptr)) {
                ShowWindow(existing, SW_RESTORE);
                SetForegroundWindow(existing);
            }
            return 0;
        }
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        WNDCLASSW cls{};
        cls.lpfnWndProc = procedure;
        cls.hInstance = GetModuleHandleW(nullptr);
        cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        cls.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        cls.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        cls.lpszClassName = L"FlashClipSetup";
        ensure(RegisterClassW(&cls), "Could not register the setup window.");
        const auto dpi = GetDpiForSystem();
        RECT size{0, 0, MulDiv(456, dpi, 96), MulDiv(324, dpi, 96)};
        constexpr DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        AdjustWindowRectExForDpi(&size, style, FALSE, 0, dpi);
        window = CreateWindowExW(0, cls.lpszClassName, L"FlashClip Setup", style,
            CW_USEDEFAULT, CW_USEDEFAULT, size.right-size.left, size.bottom-size.top, nullptr, nullptr, cls.hInstance, this);
        ensure(window != nullptr, "Could not open FlashClip Setup.");
        device = control(L"STATIC", L"", 20, 17, 416, 22, 9, SS_ENDELLIPSIS);
        receiverStatus = control(L"STATIC", L"", 20, 44, 416, 22, 10);
        status = control(L"STATIC", L"", 20, 80, 416, 48, 11);
        phrase = control(L"EDIT", L"", 20, 130, 416, 28, 8, ES_READONLY | ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP);
        start = control(L"BUTTON", L"&Generate pairing words", 20, 171, 170, 31, 1, WS_TABSTOP);
        approve = control(L"BUTTON", L"&Approve phone", 198, 171, 117, 31, 2, WS_TABSTOP);
        remove = control(L"BUTTON", L"&Remove phone", 323, 171, 113, 31, 3, WS_TABSTOP);
        cancel = control(L"BUTTON", L"&Cancel pairing", 20, 210, 170, 29, 4, WS_TABSTOP);
        toggleReceiver = control(L"BUTTON", L"", 20, 270, 170, 30, 5, WS_TABSTOP);
        toggleReceive = control(L"BUTTON", L"", 198, 270, 155, 30, 6, WS_TABSTOP);
        refresh(true);
        ensure(SetTimer(window, 1, 200, nullptr) != 0, "Could not start the setup window timer.");
        ShowWindow(window, SW_SHOWNORMAL);
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            if (message.message == WM_KEYDOWN && message.wParam == 'Y' && pairing &&
                pairing->valid() && pairing->step() == PairPhoneReady) {
                SendMessageW(window, WM_COMMAND, 2, 0);
                continue;
            }
            if (!IsDialogMessageW(window, &message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        return 0;
    }
private:
    State& state;
    HWND window{}, device{}, receiverStatus{}, status{}, phrase{}, start{}, approve{}, remove{}, cancel{};
    HWND toggleReceiver{}, toggleReceive{};
    std::unique_ptr<PairConsole> pairing;
    Config config;
    std::wstring notice;
    std::wstring deviceText, statusText, receiverText;
    ULONGLONG nextPoll = 0;
    bool running = false;
    LONG shown = 0;

    HWND control(const wchar_t* kind, const wchar_t* label, int x, int y, int w, int h, int id, DWORD style = 0) {
        const auto dpi = GetDpiForWindow(window);
        const auto scale = [dpi](int n) { return MulDiv(n, dpi, 96); };
        auto item = CreateWindowExW(0, kind, label, WS_CHILD | WS_VISIBLE | style, scale(x), scale(y), scale(w), scale(h),
            window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
        ensure(item != nullptr, "Could not create a setup control.");
        SendMessageW(item, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
        return item;
    }
    void closePairing() {
        if (!pairing) return;
        const auto step = pairing->step();
        if (step < PairFinishing) pairing->advance(step, PairClosed);
        pairing.reset();
        shown = 0;
        SetWindowTextW(phrase, L"");
    }
    void refresh(bool force = false) {
        if (force || GetTickCount64() >= nextPoll) {
            nextPoll = GetTickCount64() + 1000;
            config = state.settings();
            running = receiverRunning(state.objectPrefix);
            const auto text = config.paired ? L"Paired phone: " + wide(config.name) : L"No phone paired";
            if (text != deviceText) SetWindowTextW(device, (deviceText = text).c_str());
            const auto label = std::wstring(running ? L"Receiver running" : L"Receiver stopped") +
                (config.enabled ? L"  |  Transfers enabled" : L"  |  Transfers paused");
            if (label != receiverText) {
                SetWindowTextW(receiverStatus, (receiverText = label).c_str());
                SetWindowTextW(toggleReceiver, running ? L"&Stop receiver" : L"&Start receiver");
                SetWindowTextW(toggleReceive, config.enabled ? L"&Pause transfers" : L"Resume &transfers");
            }
        }
        const auto step = pairing ? pairing->step() : 0;
        if (pairing && (step == PairDone || step == PairClosed || (!pairing->valid() && step != PairFinishing))) {
            notice = step == PairDone ? L"Phone paired. You can close this window." :
                L"Pairing ended. Click Generate pairing words to try again.";
            closePairing();
        }
        const auto current = pairing ? pairing->step() : 0;
        if (current != shown) {
            shown = current;
            if (current >= PairWords && current <= PairFinishing)
                SetWindowTextW(phrase, pairing->display().c_str());
        }
        const wchar_t* instruction = current == PairPhoneReady ? L"Click Approve phone only after Android says the words match." :
            current >= PairApproved ? L"Finishing pairing…" :
            current >= PairWords ? L"Type these three words into FlashClip on Android, one per box." :
            current ? L"On Android, open FlashClip and tap Find Windows. The words will appear here." :
            config.paired ? L"Your phone can share files with this PC." : L"Click Generate pairing words to add a phone.";
        const auto message = !pairing && !notice.empty() ? notice : std::wstring(instruction);
        if (message != statusText) SetWindowTextW(status, (statusText = message).c_str());
        EnableWindow(start, !pairing && !config.paired);
        EnableWindow(approve, current == PairPhoneReady);
        EnableWindow(remove, config.paired && !pairing);
        EnableWindow(cancel, pairing && current < PairFinishing);
        EnableWindow(toggleReceiver, !pairing);
    }
    void command(int id) {
        notice.clear();
        if (id == 1 && !pairing && !state.settings().paired) {
            pairing = std::make_unique<PairConsole>(state.objectPrefix, true);
            if (!receiverRunning(state.objectPrefix)) launchReceiver(state.root, state.test);
        } else if (id == 2 && pairing && pairing->valid()) {
            pairing->advance(PairPhoneReady, PairApproved);
        } else if (id == 3 && state.settings().paired && MessageBoxW(window,
            L"Remove the paired phone? It will need to pair again to send files.", L"FlashClip",
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES) {
            state.revoke();
            Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, (state.objectPrefix + L".Changed").c_str()));
            if (event.valid()) SetEvent(event.value);
            notice = L"Phone removed.";
        } else if (id == 4) {
            closePairing();
            notice = L"Pairing cancelled.";
        } else if (id == 5 && !pairing) {
            Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, (state.objectPrefix + L".Stop").c_str()));
            if (event.valid() && receiverRunning(state.objectPrefix)) {
                ensure(SetEvent(event.value), "Could not stop the receiver.");
                notice = L"Stop requested.";
            } else {
                launchReceiver(state.root, state.test);
                notice = L"Start requested.";
            }
        } else if (id == 6) {
            state.configure(!state.settings().enabled, 0, false);
        }
        refresh(true);
    }
    static LRESULT CALLBACK procedure(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
        if (message == WM_NCCREATE) SetWindowLongPtrW(hwnd, GWLP_USERDATA,
            reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams));
        auto self = reinterpret_cast<SetupWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (self) {
            try {
                if (message == WM_COMMAND && HIWORD(wp) == BN_CLICKED) { self->command(LOWORD(wp)); return 0; }
                if (message == WM_TIMER) { self->refresh(); return 0; }
                if (message == WM_DESTROY) { self->closePairing(); PostQuitMessage(0); return 0; }
            } catch (const std::exception& error) {
                KillTimer(hwnd, 1);
                self->closePairing();
                MessageBoxW(hwnd, wide(error.what()).c_str(), L"FlashClip", MB_OK | MB_ICONERROR);
                DestroyWindow(hwnd);
                return 0;
            }
        }
        return DefWindowProcW(hwnd, message, wp, lp);
    }
};

int commandLine(int count, wchar_t** args) {
    const bool test = count >= 3 && std::wstring_view(args[1]) == L"--test";
    const auto root = test ? std::wstring(args[2]) : installationRoot();
    const int index = test ? 3 : 1;
    const std::wstring_view command = count > index ? args[index] : L"setup";
    const auto prefix = prefixFor(root, test);
    if (command == L"run") return run(root, test);
    if (command == L"stop") {
        Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, (prefix + L".Stop").c_str()));
        if (event.valid()) SetEvent(event.value);
        print("FlashClip stop requested if it was running.\r\n");
        return 0;
    }
    if (command == L"help") {
        print("FlashClip commands: setup, pair, status, start, stop, pause, resume, limit <MiB>, revoke.\r\n");
        return 0;
    }
    const bool running = receiverRunning(prefix);
    if (command == L"start") {
        if (!running) launchReceiver(root, test);
        print("FlashClip background start requested.\r\n");
        return 0;
    }
    State state(root, test);
    if (command == L"setup") return SetupWindow(state).open();
    if (command == L"pair") {
        ensure(!state.settings().paired, "A phone is already paired. Use revoke to remove its access.");
        PairConsole console(state.objectPrefix, true);
        if (!running) launchReceiver(root, test);
        console.interact();
    } else if (command == L"legacy-pair" && test) {
        const auto code = state.invite();
        if (!running) launchReceiver(root, test);
        print("Enter this one-time code in FlashClip on Android within five minutes:\r\n" + code + "\r\n");
    } else if (command == L"status") {
        const auto config = state.settings();
        print(std::string(running ? "Receiver running" : "Receiver stopped") +
            (config.enabled ? "\r\nFile transfers enabled" : "\r\nFile transfers paused") +
            "\r\nBatch limit: " + std::to_string(config.limitMiB) + " MiB\r\n" +
            (config.paired ? "Paired: " + config.name : "No phone paired") + "\r\n");
    } else if (command == L"revoke") {
        state.revoke();
        Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, (prefix + L".Changed").c_str()));
        if (event.valid()) SetEvent(event.value);
        print("Phone access revoked.\r\n");
    } else if (command == L"resume" || command == L"pause") {
        state.configure(command == L"resume", 0, false);
        print(command == L"resume" ? "File transfers resumed.\r\n" : "File transfers paused.\r\n");
    } else if (command == L"limit") {
        ensure(count == index + 2, "Use limit followed by a value between 1 and 2048 MiB.");
        wchar_t* end = nullptr;
        const auto amount = std::wcstoul(args[index + 1], &end, 10);
        ensure(*end == 0 && amount >= 1 && amount <= 2048, "The limit must be from 1 to 2048 MiB.");
        state.configure(true, static_cast<uint32_t>(amount), true);
        print("File limit saved.\r\n");
    } else {
        throw std::runtime_error("Unknown FlashClip command. Use help.");
    }
    return 0;
}
}

int wmain(int argc, wchar_t** argv) {
    try { return commandLine(argc, argv); }
    catch (const std::exception& error) {
        try {
            if (argc == 1 || std::wstring_view(argv[argc - 1]) == L"setup")
                MessageBoxW(nullptr, wide(error.what()).c_str(), L"FlashClip", MB_OK | MB_ICONERROR);
            else print(std::string("FlashClip: ") + error.what() + "\r\n");
        }
        catch (...) { }
        return 1;
    }
}

