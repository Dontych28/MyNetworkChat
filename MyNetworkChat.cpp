// MyNetworkChat: учебный одноранговый чат для Windows, протокол ITTOP/1.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <atomic>
#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using std::string;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr unsigned short Port = 49500;
constexpr size_t MaxFrame = 32768;
constexpr auto IoTimeout = 2s;

// На проводе всегда UTF-8. Терминал Windows получает UTF-16, трубы получают UTF-8.
string utf8(const std::wstring& w) {
    int n = int(w.size());
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), n, nullptr, 0, nullptr, nullptr);
    string s(size, '\0');
    if (size) WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), n, s.data(), size, nullptr, nullptr);
    return s;
}
std::wstring wide(const string& s) {
    int n = int(s.size()), size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), n, nullptr, 0);
    std::wstring w(size, L'\0');
    if (size) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), n, w.data(), size);
    return w;
}
class Console {
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    std::mutex output;
public:
    void print(const string& line) {
        std::lock_guard lock(output);
        DWORD mode{}, count{};
        if (GetConsoleMode(out, &mode)) {
            auto w = wide(line + "\r\n");
            WriteConsoleW(out, w.data(), DWORD(w.size()), &count, nullptr);
        } else std::cout << line << '\n' << std::flush;
    }
    bool read(string& result) {
        DWORD mode{}, count{};
        if (!GetConsoleMode(in, &mode)) {
            if (!std::getline(std::cin, result)) return false;
            if (result.ends_with('\r')) result.pop_back();
            return true;
        }
        // Ввод и редактирование ведёт сама консоль: байты UTF-8 не используются как ширина строки.
        std::wstring line;
        wchar_t buf[512];
        do {
            if (!ReadConsoleW(in, buf, DWORD(std::size(buf)), &count, nullptr) || !count) return false;
            if (line.size() <= MaxFrame) line.append(buf, count);
        } while (buf[count - 1] != L'\n');
        if (line.starts_with(L"\x1a")) return false;
        while (!line.empty() && (line.back() == L'\r' || line.back() == L'\n')) line.pop_back();
        result = utf8(line);
        return true;
    }
};

struct Packet { string type, id, nick, text; };
bool digits(const string& s) { return !s.empty() && s.find_first_not_of("0123456789") == string::npos; }
bool valid_id(const string& id) {
    if (id.size() < 4 || id.size() > 32 || !digits(id.substr(0, 4))) return false;
    return id.size() == 4 || (id[4] == '_' && digits(id.substr(5)));
}
bool printable(const string& s) {
    return !s.empty() && !wide(s).empty() && std::none_of(s.begin(), s.end(),
        [](unsigned char c) { return c < 32 || c == 127; });
}
bool valid_nick(const string& s) { return s.size() <= 128 && printable(s) && s.find('|') == string::npos; }
string encode(const Packet& p, bool tcp) {
    return "ITTOP|1|" + p.type + "|" + p.id + "|" + p.nick + "|" + p.text + (tcp ? "\n" : "");
}
std::optional<Packet> decode(string data, bool tcp) {
    if (data.size() > MaxFrame || !data.starts_with("ITTOP|1|")) return {};
    if (tcp) {
        if (data.back() != '\n') return {};
        data.pop_back();
    }
    size_t pos = 8;
    Packet p;
    for (string* field : {&p.type, &p.id, &p.nick}) {
        auto sep = data.find('|', pos);
        if (sep == string::npos) return {};
        *field = data.substr(pos, sep - pos);
        pos = sep + 1;
    }
    p.text = data.substr(pos);
    if (!valid_id(p.id) || !valid_nick(p.nick)) return {};
    if (!tcp && (p.type == "HELLO" || p.type == "BYE") && p.text.empty()) return p;
    if (tcp && ((p.type == "ACK" && p.text.empty()) || (p.type == "MSG" && printable(p.text)))) return p;
    return {};
}

using Ip = ULONG; // IPv4 хранится в сетевом порядке байтов.
Ip parse_ip(const string& s) {
    IN_ADDR addr{};
    if (InetPtonA(AF_INET, s.c_str(), &addr) != 1) throw std::runtime_error("Некорректный IPv4: " + s);
    return addr.S_un.S_addr;
}
string format_ip(Ip ip) {
    char text[INET_ADDRSTRLEN]{};
    IN_ADDR addr{}; addr.S_un.S_addr = ip;
    InetNtopA(AF_INET, &addr, text, sizeof(text));
    return text;
}
sockaddr_in endpoint(Ip ip, unsigned short port = Port) {
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = ip; a.sin_port = htons(port);
    return a;
}
void require(bool ok, const char* action) {
    if (!ok) throw std::runtime_error(string(action) + ": WinSock " + std::to_string(WSAGetLastError()));
}
class Winsock {
public:
    Winsock() {
        WSADATA data{};
        int error = WSAStartup(MAKEWORD(2, 2), &data);
        if (error) throw std::runtime_error("WSAStartup: " + std::to_string(error));
    }
    ~Winsock() { WSACleanup(); }
    Winsock(const Winsock&) = delete;
};
class Socket {
    SOCKET s;
public:
    explicit Socket(SOCKET handle) : s(handle) { require(s != INVALID_SOCKET, "socket"); }
    explicit Socket(int type) : Socket(::socket(AF_INET, type, 0)) {}
    ~Socket() { closesocket(s); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    SOCKET get() const { return s; }
    void nonblock() { u_long yes = 1; require(ioctlsocket(s, FIONBIO, &yes) == 0, "FIONBIO"); }
    void option(int key) {
        BOOL yes = TRUE;
        require(setsockopt(s, SOL_SOCKET, key, reinterpret_cast<const char*>(&yes), sizeof yes) == 0, "setsockopt");
    }
    void bind_to(Ip ip, unsigned short port) {
        auto a = endpoint(ip, port);
        require(bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0, "bind");
    }
    bool ready(bool writing, Clock::time_point deadline) const {
        auto us = std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now()).count();
        if (us <= 0) return false;
        timeval wait{long(us / 1000000), long(us % 1000000)};
        fd_set io{}, bad{}; FD_SET(s, &io); FD_SET(s, &bad);
        int n = select(0, writing ? nullptr : &io, writing ? &io : nullptr, &bad, &wait);
        require(n != SOCKET_ERROR, "select");
        return n > 0;
    }
};

struct Settings {
    Ip local = INADDR_ANY;
    std::vector<Ip> destinations;
};
Settings settings(int argc, char** argv) {
    Settings cfg;
    bool loopback = false, bound = false;
    for (int i = 1; i < argc; ++i) {
        string arg = argv[i];
        if (arg == "--local") loopback = true;
        else if (arg == "--bind" && i + 1 < argc) { cfg.local = parse_ip(argv[++i]); bound = true; }
        else if (arg == "--broadcast" && i + 1 < argc) cfg.destinations.push_back(parse_ip(argv[++i]));
        else throw std::runtime_error("Параметры: [--local] [--bind IPv4] [--broadcast IPv4]");
    }
    if (loopback && !bound) cfg.local = parse_ip("127.0.0.1");
    if (loopback && cfg.destinations.empty()) cfg.destinations.push_back(cfg.local);
    if (!cfg.destinations.empty()) return cfg;
    // Ограниченный broadcast из задания + адреса активных подсетей (включая ПК с несколькими адаптерами).
    cfg.destinations.push_back(INADDR_BROADCAST);
    ULONG size = 16384, status = ERROR_BUFFER_OVERFLOW;
    std::vector<unsigned char> buffer;
    constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for (int attempt = 0; attempt < 3 && status == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(size);
        status = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
    }
    if (status != NO_ERROR) return cfg;
    for (auto a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            const auto ip = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr)->sin_addr.s_addr;
            const auto bits = u->OnLinkPrefixLength;
            if (bits == 0 || bits > 30 || (bound && cfg.local != INADDR_ANY && cfg.local != ip)) continue;
            Ip broadcast = ip | htonl(0xffffffffUL >> bits);
            if (std::find(cfg.destinations.begin(), cfg.destinations.end(), broadcast) == cfg.destinations.end())
                cfg.destinations.push_back(broadcast);
        }
    }
    return cfg;
}

class UdpSocket {
    Socket sock{SOCK_DGRAM};
public:
    explicit UdpSocket(Ip local) {
        sock.option(SO_EXCLUSIVEADDRUSE); sock.option(SO_BROADCAST);
        sock.bind_to(local, Port); sock.nonblock();
    }
    bool announce(const string& data, const std::vector<Ip>& targets) const {
        bool sent = false;
        for (Ip ip : targets) {
            auto a = endpoint(ip);
            int n = sendto(sock.get(), data.data(), int(data.size()), 0, reinterpret_cast<sockaddr*>(&a), sizeof a);
            if (n == int(data.size())) sent = true;
        }
        return sent;
    }
    std::optional<std::pair<Packet,Ip>> receive() const {
        if (!sock.ready(false, Clock::now() + 100ms)) return {};
        char data[2048]; sockaddr_in from{}; int size = sizeof from;
        int n = recvfrom(sock.get(), data, sizeof data, 0, reinterpret_cast<sockaddr*>(&from), &size);
        if (n <= 0) return {};
        if (auto p = decode(string(data, n), false)) return std::pair{*p, from.sin_addr.s_addr};
        return {};
    }
};

// TCP — поток байтов: обе стороны передают полные строки, а не считают recv() сообщением.
class TcpStream {
public:
    static void write(const Socket& sock, const string& data, Clock::time_point end) {
        size_t pos = 0;
        while (pos < data.size()) {
            if (!sock.ready(true, end)) throw std::runtime_error("Время отправки истекло.");
            int n = send(sock.get(), data.data() + pos, int(data.size() - pos), 0);
            if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
            require(n > 0, "send"); pos += n;
        }
    }
    static std::optional<Packet> read(const Socket& sock, Clock::time_point end) {
        string data; char buf[2048];
        while (data.size() < MaxFrame && sock.ready(false, end)) {
            int n = recv(sock.get(), buf, sizeof buf, 0);
            if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
            if (n <= 0) return {};
            data.append(buf, n);
            if (data.find('\n') != string::npos) return decode(std::move(data), true);
        }
        return {};
    }
};
class TcpClient {
    Ip local;
public:
    explicit TcpClient(Ip ip) : local(ip) {}
    void deliver(Ip ip, const string& expected, const Packet& msg) const {
        Socket sock{SOCK_STREAM}; sock.nonblock();
        if (local != INADDR_ANY) sock.bind_to(local, 0);
        auto a = endpoint(ip);
        auto end = Clock::now() + IoTimeout;
        if (connect(sock.get(), reinterpret_cast<sockaddr*>(&a), sizeof a) == SOCKET_ERROR) {
            require(WSAGetLastError() == WSAEWOULDBLOCK, "connect");
            if (!sock.ready(true, end)) throw std::runtime_error("Нет соединения: время ожидания истекло.");
            int err = 0, len = sizeof err;
            require(getsockopt(sock.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0, "SO_ERROR");
            if (err) throw std::runtime_error("Соединение: WinSock " + std::to_string(err));
        }
        auto data = encode(msg, true);
        if (data.size() > MaxFrame) throw std::runtime_error("Сообщение слишком длинное.");
        TcpStream::write(sock, data, end);
        auto reply = TcpStream::read(sock, end);
        if (!reply || reply->type != "ACK" || reply->id != expected) throw std::runtime_error("Нет корректного ACK.");
    }
};
class TcpServer {
    Socket listener{SOCK_STREAM};
public:
    explicit TcpServer(Ip ip) {
        listener.option(SO_EXCLUSIVEADDRUSE); listener.bind_to(ip, Port); listener.nonblock();
        require(listen(listener.get(), SOMAXCONN) == 0, "listen");
    }
    void run(std::stop_token stop, const string& ack, Console& console) const {
        while (!stop.stop_requested()) {
            if (!listener.ready(false, Clock::now() + 100ms)) continue;
            SOCKET client = accept(listener.get(), nullptr, nullptr);
            if (client == INVALID_SOCKET) continue;
            try {
                Socket sock{client}; sock.nonblock();
                auto end = Clock::now() + IoTimeout;
                auto p = TcpStream::read(sock, end);
                if (!p || p->type != "MSG") continue;
                console.print("[" + p->id + " " + p->nick + "] " + p->text);
                TcpStream::write(sock, ack, end);
            } catch (const std::exception& e) { console.print(e.what()); }
        }
    }
};

struct Peer { string nick; Ip ip; Clock::time_point seen; };
class PeerTable {
    std::mutex guard;
    std::map<string, Peer> table;
    void expire(Clock::time_point now) {
        std::erase_if(table, [&](const auto& entry) { return now - entry.second.seen > 10s; });
    }
public:
    void update(const Packet& p, Ip from) {
        std::lock_guard lock(guard);
        if (p.type == "HELLO") table[p.id] = {p.nick, from, Clock::now()};
        else if (auto it = table.find(p.id); it != table.end() && it->second.ip == from) table.erase(it);
    }
    void cleanup() { std::lock_guard lock(guard); expire(Clock::now()); }
    std::map<string, Peer> snapshot() {
        std::lock_guard lock(guard);
        expire(Clock::now()); return table;
    }
    std::optional<Ip> address(const string& id) {
        std::lock_guard lock(guard);
        expire(Clock::now());
        auto it = table.find(id);
        if (it == table.end()) return {};
        return it->second.ip;
    }
};

struct Identity { string id, nick; };
Identity identify(Console& io) {
    Identity me;
    for (;;) {
        io.print("ID (4 цифры, например 1205):");
        if (!io.read(me.id)) throw std::runtime_error("Ввод завершён.");
        if (valid_id(me.id)) break;
        io.print("Неверный ID: допустимы четыре цифры и необязательный суффикс _1, _2...");
    }
    for (;;) {
        io.print("Имя:");
        if (!io.read(me.nick)) throw std::runtime_error("Ввод завершён.");
        if (valid_nick(me.nick)) return me;
        io.print("Введите непустое имя без |, до 128 байт UTF-8.");
    }
}
void list_peers(Console& io, PeerTable& peers) {
    auto list = peers.snapshot(); // Не держим mutex во время вывода в консоль.
    string output = "В сети: " + std::to_string(list.size());
    for (auto& [id, peer] : list) output += "\n" + id + "  " + peer.nick + "  " + format_ip(peer.ip);
    io.print(output);
}
void commands(Console& io, PeerTable& peers, const Identity& me, const TcpClient& client) {
    const string help = "Команды: /list   /msg ID текст   /exit";
    io.print(help);
    string line;
    while (io.read(line)) {
        if (line == "/exit") break;
        if (line == "/list") { list_peers(io, peers); continue; }
        std::istringstream input(line);
        string cmd, id, text;
        input >> cmd >> id;
        std::getline(input >> std::ws, text);
        if (cmd != "/msg" || !valid_id(id) || !printable(text)) { io.print(help); continue; }
        auto ip = peers.address(id);
        if (!ip) { io.print("Пользователь не найден: " + id); continue; }
        try {
            client.deliver(*ip, id, {"MSG", me.id, me.nick, text});
            io.print("ACK " + id + " | Доставлено");
        } catch (const std::exception& e) { io.print(e.what()); }
    }
}

int chat(Console& io, const Settings& cfg) {
    // Здесь создаются сокеты. При ошибке bind приложение не притворяется запущенным.
    UdpSocket udp(cfg.local);
    TcpServer server(cfg.local);
    TcpClient client(cfg.local);
    PeerTable peers;
    io.print("MyNetworkChat | UDP + TCP 49500");
    auto me = identify(io);
    const auto hello = encode({"HELLO", me.id, me.nick, ""}, false);
    const auto bye = encode({"BYE", me.id, me.nick, ""}, false);
    const auto ack = encode({"ACK", me.id, me.nick, ""}, true);
    std::atomic<bool> failed{false};
    auto worker = [&](auto work) {
        return std::jthread([&, work](std::stop_token stop) {
            try { work(stop); }
            catch (const std::exception& e) { failed = true; io.print(string("Сетевая ошибка: ") + e.what()); }
        });
    };
    auto tcp_thread = worker([&](std::stop_token stop) { server.run(stop, ack, io); });
    auto listener = worker([&](std::stop_token stop) {
        while (!stop.stop_requested()) {
            auto incoming = udp.receive();
            if (incoming && incoming->first.id != me.id) peers.update(incoming->first, incoming->second);
        }
    });
    auto broadcaster = worker([&](std::stop_token stop) {
        bool warned = false;
        while (!stop.stop_requested()) {
            bool ok = udp.announce(hello, cfg.destinations);
            if (!ok && !warned) io.print("Не удалось отправить UDP HELLO. Проверьте адаптер.");
            warned = !ok;
            auto next = Clock::now() + 3s;
            while (!stop.stop_requested() && Clock::now() < next) {
                peers.cleanup();
                std::this_thread::sleep_for(100ms);
            }
        }
    });
    commands(io, peers, me, client);
    broadcaster.request_stop(); listener.request_stop(); tcp_thread.request_stop();
    broadcaster.join(); // Последним UDP-пакетом должен быть BYE, а не запоздалый HELLO.
    if (!udp.announce(bye, cfg.destinations)) io.print("Не удалось отправить BYE.");
    listener.join(); tcp_thread.join();
    io.print("Сетевые потоки завершены.");
    return failed ? 1 : 0;
}

int main(int argc, char** argv) {
    Console io;
    try {
        if (argc == 3 && string(argv[1]) == "--check-frame") {
            string transport = argv[2];
            if (transport != "udp" && transport != "tcp") return 2;
            _setmode(_fileno(stdin), _O_BINARY);
            string wire((std::istreambuf_iterator<char>(std::cin)), {});
            bool ok = decode(std::move(wire), transport == "tcp").has_value();
            io.print(ok ? "VALID" : "INVALID");
            return ok ? 0 : 1;
        }
        Winsock network;
        return chat(io, settings(argc, argv));
    } catch (const std::exception& e) {
        io.print(string("Ошибка: ") + e.what());
        return 1;
    }
}
