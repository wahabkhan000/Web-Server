#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unordered_map>
#include <vector>

static volatile sig_atomic_t g_running = 1;
static void on_signal(int) { g_running = 0; }

static std::string g_dir = "data";
static const unsigned long long kMaxFile = 1ULL << 40;  // 1 TiB

enum class St { Headers, Body, Respond, SendFile };
enum class Flow { Wait, Close };

struct Conn {
    St st = St::Headers;
    std::string in, out;
    size_t out_off = 0;
    int file_fd = -1;
    uint64_t remaining = 0;   // upload: body bytes still expected
    uint64_t received = 0;    // upload: body bytes written so far
    off_t send_off = 0;       // download: next file offset to send
    uint64_t file_size = 0;   // download: total size
    std::string part_path, final_path;
};

static std::string http(int code, const char* reason, const std::string& body) {
    return "HTTP/1.1 " + std::to_string(code) + " " + reason + "\r\n"
           "Content-Type: text/plain\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n"
           "Connection: close\r\n\r\n" + body;
}

static void respond(Conn& c, int code, const char* reason, const std::string& body) {
    c.out = http(code, reason, body);
    c.out_off = 0;
    c.st = St::Respond;
}

static bool valid_name(const std::string& n) {
    if (n.empty() || n.size() > 128 || n[0] == '.') return false;
    if (n.size() >= 5 && n.compare(n.size() - 5, 5, ".part") == 0) return false;
    for (unsigned char ch : n)
        if (!(std::isalnum(ch) || ch == '.' || ch == '_' || ch == '-')) return false;
    return true;
}

// Finds "name:" in an already lower-cased header block and returns its trimmed value.
static bool header_value(const std::string& lower, const char* name, std::string& out) {
    const std::string key = std::string("\r\n") + name + ":";
    size_t p = lower.find(key);
    if (p == std::string::npos) return false;
    p += key.size();
    const size_t e = lower.find("\r\n", p);
    out = lower.substr(p, e == std::string::npos ? std::string::npos : e - p);
    const size_t a = out.find_first_not_of(" \t");
    out = (a == std::string::npos) ? std::string() : out.substr(a);
    return true;
}

// ---- upload ----------------------------------------------------------------

static void fail_upload(Conn& c, int code, const char* reason, const std::string& msg) {
    if (c.file_fd >= 0) { close(c.file_fd); c.file_fd = -1; }
    unlink(c.part_path.c_str());
    respond(c, code, reason, msg);
}

static void finish_upload(Conn& c) {
    close(c.file_fd);
    c.file_fd = -1;
    if (rename(c.part_path.c_str(), c.final_path.c_str()) != 0) {
        unlink(c.part_path.c_str());
        respond(c, 500, "Internal Server Error", "rename failed\n");
        return;
    }
    std::printf("stored %s (%llu bytes)\n", c.final_path.c_str(),
                static_cast<unsigned long long>(c.received));
    std::fflush(stdout);
    respond(c, 201, "Created", "stored " + std::to_string(c.received) + " bytes\n");
}

static void consume_body(Conn& c, const char* p, size_t n) {
    if (static_cast<uint64_t>(n) > c.remaining) n = static_cast<size_t>(c.remaining);
    size_t done = 0;
    while (done < n) {
        const ssize_t w = write(c.file_fd, p + done, n - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOSPC) fail_upload(c, 507, "Insufficient Storage", "disk full\n");
            else fail_upload(c, 500, "Internal Server Error", "write failed\n");
            return;
        }
        done += static_cast<size_t>(w);
    }
    c.remaining -= n;
    c.received += n;
    if (c.remaining == 0) finish_upload(c);
}

static void start_upload(int fd, Conn& c, const std::string& name, const std::string& lower,
                         const std::string& body_start) {
    std::string v;
    if (!header_value(lower, "content-length", v)) {
        respond(c, 411, "Length Required", "Content-Length required\n");
        return;
    }
    char* endp = nullptr;
    errno = 0;
    const unsigned long long len = std::strtoull(v.c_str(), &endp, 10);
    if (v.empty() || *endp != '\0' || errno != 0) {
        respond(c, 400, "Bad Request", "bad Content-Length\n");
        return;
    }
    if (len > kMaxFile) {
        respond(c, 413, "Payload Too Large", "file too large\n");
        return;
    }

    c.final_path = g_dir + "/" + name;
    c.part_path = c.final_path + ".part";
    c.file_fd = open(c.part_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (c.file_fd < 0) {
        respond(c, 500, "Internal Server Error", "cannot open file\n");
        return;
    }
    c.remaining = len;
    c.received = 0;
    c.st = St::Body;

    std::string expect;
    if (body_start.empty() && header_value(lower, "expect", expect) &&
        expect.find("100-continue") != std::string::npos) {
        static const char kContinue[] = "HTTP/1.1 100 Continue\r\n\r\n";
        send(fd, kContinue, sizeof(kContinue) - 1, MSG_NOSIGNAL);
    }
    consume_body(c, body_start.data(), body_start.size());  // also handles len == 0
}

// ---- download --------------------------------------------------------------

static void start_download(Conn& c, const std::string& name) {
    const std::string path = g_dir + "/" + name;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) { respond(c, 404, "Not Found", "not found\n"); return; }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        respond(c, 404, "Not Found", "not found\n");
        return;
    }
    c.file_fd = fd;
    c.file_size = static_cast<uint64_t>(sb.st_size);
    c.send_off = 0;
    c.out = "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Length: " + std::to_string(c.file_size) + "\r\n"
            "Connection: close\r\n\r\n";
    c.out_off = 0;
    c.st = St::SendFile;
}

// ---- request dispatch ------------------------------------------------------

static void start_request(int fd, Conn& c, size_t hdr_end) {
    const std::string head = c.in.substr(0, hdr_end);
    const std::string body_start = c.in.substr(hdr_end + 4);
    c.in.clear();

    const std::string line = head.substr(0, head.find("\r\n"));
    const size_t sp1 = line.find(' ');
    const size_t sp2 = (sp1 == std::string::npos) ? sp1 : line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) {
        respond(c, 400, "Bad Request", "bad request\n");
        return;
    }
    const std::string method = line.substr(0, sp1);
    const std::string path = line.substr(sp1 + 1, sp2 - sp1 - 1);
    std::printf("%s %s\n", method.c_str(), path.c_str());
    std::fflush(stdout);

    std::string lower = head;
    for (auto& ch : lower) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));

    if (method == "GET" && path == "/health") {
        respond(c, 200, "OK", "ok\n");
    } else if (path.compare(0, 7, "/files/") == 0) {
        const std::string name = path.substr(7);
        if (!valid_name(name)) respond(c, 400, "Bad Request", "invalid file name\n");
        else if (method == "PUT") start_upload(fd, c, name, lower, body_start);
        else if (method == "GET") start_download(c, name);
        else respond(c, 405, "Method Not Allowed", "use PUT or GET\n");
    } else {
        respond(c, 404, "Not Found", "not found\n");
    }
}

// ---- output pump -----------------------------------------------------------

static Flow pump_out(int fd, Conn& c) {
    while (c.out_off < c.out.size()) {
        const ssize_t w = send(fd, c.out.data() + c.out_off, c.out.size() - c.out_off, MSG_NOSIGNAL);
        if (w > 0) { c.out_off += static_cast<size_t>(w); continue; }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return Flow::Wait;
        return Flow::Close;
    }
    if (c.st == St::SendFile) {
        while (static_cast<uint64_t>(c.send_off) < c.file_size) {
            const uint64_t left = c.file_size - static_cast<uint64_t>(c.send_off);
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(left, 1u << 20));
            const ssize_t w = sendfile(fd, c.file_fd, &c.send_off, chunk);
            if (w > 0) continue;
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return Flow::Wait;
            return Flow::Close;  // error, or the file shrank underneath us
        }
    }
    return Flow::Close;  // everything sent; we use Connection: close
}

static void close_conn(int ep, int fd, std::unordered_map<int, Conn>& conns) {
    auto it = conns.find(fd);
    if (it != conns.end()) {
        Conn& c = it->second;
        if (c.file_fd >= 0) {
            close(c.file_fd);
            if (c.st == St::Body) unlink(c.part_path.c_str());  // aborted upload
        }
        conns.erase(it);
    }
    epoll_ctl(ep, EPOLL_CTL_DEL, fd, nullptr);
    close(fd);
}

int main(int argc, char** argv) {
    const int port = (argc > 1) ? std::atoi(argv[1]) : 8080;
    if (argc > 2) g_dir = argv[2];
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGPIPE, SIG_IGN);

    if (mkdir(g_dir.c_str(), 0755) != 0 && errno != EEXIST) { std::perror("mkdir"); return 1; }

    const int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (lfd < 0) { std::perror("socket"); return 1; }
    const int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) { std::perror("bind"); return 1; }
    if (listen(lfd, SOMAXCONN) < 0) { std::perror("listen"); return 1; }

    const int ep = epoll_create1(0);
    if (ep < 0) { std::perror("epoll_create1"); return 1; }
    epoll_event le{};
    le.events = EPOLLIN;
    le.data.fd = lfd;
    epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &le);

    std::unordered_map<int, Conn> conns;
    std::printf("dzolvask-server on port %d, storing files in '%s' (Ctrl+C to stop)\n",
                port, g_dir.c_str());

    epoll_event evs[64];
    while (g_running) {
        const int n = epoll_wait(ep, evs, 64, 500);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::perror("epoll_wait");
            break;
        }
        for (int i = 0; i < n; ++i) {
            const int fd = evs[i].data.fd;
            const uint32_t ev = evs[i].events;

            if (fd == lfd) {
                for (;;) {
                    const int cfd = accept4(lfd, nullptr, nullptr, SOCK_NONBLOCK);
                    if (cfd < 0) break;
                    epoll_event ce{};
                    ce.events = EPOLLIN;
                    ce.data.fd = cfd;
                    epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &ce);
                    conns.emplace(cfd, Conn{});
                }
                continue;
            }

            auto it = conns.find(fd);
            if (it == conns.end()) continue;
            Conn& c = it->second;

            if (ev & (EPOLLERR | EPOLLHUP)) { close_conn(ep, fd, conns); continue; }

            if ((ev & EPOLLIN) && (c.st == St::Headers || c.st == St::Body)) {
                char buf[65536];
                const ssize_t r = read(fd, buf, sizeof(buf));
                if (r == 0) { close_conn(ep, fd, conns); continue; }
                if (r < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                    close_conn(ep, fd, conns);
                    continue;
                }
                if (c.st == St::Headers) {
                    c.in.append(buf, static_cast<size_t>(r));
                    const size_t pos = c.in.find("\r\n\r\n");
                    if (pos != std::string::npos) start_request(fd, c, pos);
                    else if (c.in.size() > 16384)
                        respond(c, 431, "Request Header Fields Too Large", "too large\n");
                    else continue;
                } else {
                    consume_body(c, buf, static_cast<size_t>(r));
                }
            }

            if (c.st == St::Respond || c.st == St::SendFile) {
                if (pump_out(fd, c) == Flow::Close) {
                    close_conn(ep, fd, conns);
                } else {
                    epoll_event oe{};
                    oe.events = EPOLLOUT;
                    oe.data.fd = fd;
                    epoll_ctl(ep, EPOLL_CTL_MOD, fd, &oe);
                }
            }
        }
    }

    std::vector<int> open_fds;
    for (auto& kv : conns) open_fds.push_back(kv.first);
    for (int fd : open_fds) close_conn(ep, fd, conns);
    close(ep);
    close(lfd);
    std::printf("\nstopped cleanly\n");
    return 0;
}
