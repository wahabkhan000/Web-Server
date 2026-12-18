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
#include <unordered_set>
#include <vector>

#include "sha256.hpp"

static volatile sig_atomic_t g_running = 1;
static void on_signal(int) { g_running = 0; }

static std::string g_dir = "data";
static const unsigned long long kMaxFile = 1ULL << 40;
static std::unordered_set<std::string> g_active;

enum class St { Headers, Body, Respond, SendFile, Hashing };
enum class Flow { Wait, Close };

struct Conn {
    St st = St::Headers;
    std::string in, out;
    size_t out_off = 0;
    int file_fd = -1;
    bool uploading = false;
    std::string name;
    uint64_t base = 0;
    uint64_t remaining = 0;
    uint64_t received = 0;
    std::string part_path, final_path;
    off_t send_off = 0;
    uint64_t file_size = 0;
    dz::Sha256 hasher;
    uint64_t hash_off = 0;
    uint64_t hash_size = 0;
    bool hash_armed = false;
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

static bool parse_u64(const std::string& s, uint64_t& out) {
    if (s.empty() || s.size() > 20) return false;
    for (unsigned char ch : s)
        if (!std::isdigit(ch)) return false;
    errno = 0;
    const unsigned long long v = std::strtoull(s.c_str(), nullptr, 10);
    if (errno != 0) return false;
    out = v;
    return true;
}

static bool stat_size(const std::string& path, uint64_t& size) {
    struct stat sb;
    if (stat(path.c_str(), &sb) != 0 || !S_ISREG(sb.st_mode)) return false;
    size = static_cast<uint64_t>(sb.st_size);
    return true;
}

static bool header_value(const std::string& lower, const char* name, std::string& out) {
    const std::string key = std::string("\r\n") + name + ":";
    size_t p = lower.find(key);
    if (p == std::string::npos) return false;
    p += key.size();
    const size_t e = lower.find("\r\n", p);
    out = lower.substr(p, e == std::string::npos ? std::string::npos : e - p);
    const size_t a = out.find_first_not_of(" \t");
    if (a == std::string::npos) { out.clear(); return true; }
    out.erase(0, a);
    out.erase(out.find_last_not_of(" \t") + 1);
    return true;
}

static void release_upload(Conn& c) {
    if (c.uploading) {
        g_active.erase(c.name);
        c.uploading = false;
    }
}

static void fail_upload(Conn& c, int code, const char* reason, const std::string& msg) {
    if (c.file_fd >= 0) { close(c.file_fd); c.file_fd = -1; }
    unlink(c.part_path.c_str());
    release_upload(c);
    respond(c, code, reason, msg);
}

static void finish_upload(Conn& c) {
    close(c.file_fd);
    c.file_fd = -1;
    release_upload(c);
    if (rename(c.part_path.c_str(), c.final_path.c_str()) != 0) {
        unlink(c.part_path.c_str());
        respond(c, 500, "Internal Server Error", "rename failed\n");
        return;
    }
    const uint64_t total = c.base + c.received;
    std::printf("stored %s (%llu bytes)\n", c.final_path.c_str(),
                static_cast<unsigned long long>(total));
    std::fflush(stdout);
    respond(c, 201, "Created", "stored " + std::to_string(total) + " bytes\n");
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
    std::string te;
    if (header_value(lower, "transfer-encoding", te)) {
        respond(c, 501, "Not Implemented", "chunked uploads are not supported, send Content-Length\n");
        return;
    }
    if (g_active.count(name)) {
        respond(c, 409, "Conflict", "another upload of this file is in progress\n");
        return;
    }

    std::string v;
    uint64_t len = 0;
    if (!header_value(lower, "content-length", v)) {
        respond(c, 411, "Length Required", "Content-Length required\n");
        return;
    }
    if (!parse_u64(v, len)) {
        respond(c, 400, "Bad Request", "bad Content-Length\n");
        return;
    }

    uint64_t offset = 0;
    if (header_value(lower, "x-resume-offset", v) && !parse_u64(v, offset)) {
        respond(c, 400, "Bad Request", "bad X-Resume-Offset\n");
        return;
    }
    if (offset > kMaxFile || len > kMaxFile - offset) {
        respond(c, 413, "Payload Too Large", "file too large\n");
        return;
    }

    c.final_path = g_dir + "/" + name;
    c.part_path = c.final_path + ".part";

    if (offset == 0) {
        c.file_fd = open(c.part_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (c.file_fd < 0) {
            respond(c, 500, "Internal Server Error", "cannot open file\n");
            return;
        }
    } else {
        c.file_fd = open(c.part_path.c_str(), O_WRONLY | O_CLOEXEC);
        uint64_t have = 0;
        struct stat sb;
        if (c.file_fd >= 0 && fstat(c.file_fd, &sb) == 0) have = static_cast<uint64_t>(sb.st_size);
        if (c.file_fd < 0 || have != offset) {
            if (c.file_fd >= 0) { close(c.file_fd); c.file_fd = -1; }
            respond(c, 409, "Conflict", "server has " + std::to_string(have) + " bytes of this upload\n");
            return;
        }
        if (lseek(c.file_fd, static_cast<off_t>(offset), SEEK_SET) < 0) {
            close(c.file_fd);
            c.file_fd = -1;
            respond(c, 500, "Internal Server Error", "seek failed\n");
            return;
        }
    }

    c.name = name;
    c.uploading = true;
    g_active.insert(name);
    c.base = offset;
    c.remaining = len;
    c.received = 0;
    c.st = St::Body;

    std::string expect;
    if (body_start.empty() && header_value(lower, "expect", expect) &&
        expect.find("100-continue") != std::string::npos) {
        static const char kContinue[] = "HTTP/1.1 100 Continue\r\n\r\n";
        send(fd, kContinue, sizeof(kContinue) - 1, MSG_NOSIGNAL);
    }
    consume_body(c, body_start.data(), body_start.size());
}

static int parse_range(const std::string& v, uint64_t size, uint64_t& start, uint64_t& end) {
    if (v.compare(0, 6, "bytes=") != 0) return 0;
    const std::string spec = v.substr(6);
    if (spec.find(',') != std::string::npos) return 0;
    const size_t dash = spec.find('-');
    if (dash == std::string::npos) return 0;
    const std::string a = spec.substr(0, dash), b = spec.substr(dash + 1);

    if (a.empty()) {
        uint64_t n = 0;
        if (!parse_u64(b, n) || n == 0 || size == 0) return -1;
        if (n > size) n = size;
        start = size - n;
        end = size - 1;
        return 1;
    }
    if (!parse_u64(a, start) || start >= size) return -1;
    if (b.empty()) {
        end = size - 1;
    } else {
        if (!parse_u64(b, end) || end < start) return -1;
        if (end >= size) end = size - 1;
    }
    return 1;
}

static void start_download(Conn& c, const std::string& name, const std::string& lower, bool head_only) {
    const std::string path = g_dir + "/" + name;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) { respond(c, 404, "Not Found", "not found\n"); return; }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        respond(c, 404, "Not Found", "not found\n");
        return;
    }
    const uint64_t size = static_cast<uint64_t>(sb.st_size);

    uint64_t start = 0, end = 0;
    int pr = 0;
    std::string rv;
    if (header_value(lower, "range", rv)) pr = parse_range(rv, size, start, end);

    if (pr < 0) {
        close(fd);
        c.out = "HTTP/1.1 416 Range Not Satisfiable\r\n"
                "Content-Range: bytes */" + std::to_string(size) + "\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n";
        c.out_off = 0;
        c.st = St::Respond;
        return;
    }

    const bool partial = (pr == 1);
    if (!partial) start = 0;
    const uint64_t len = partial ? (end - start + 1) : size;

    c.out = std::string(partial ? "HTTP/1.1 206 Partial Content\r\n" : "HTTP/1.1 200 OK\r\n") +
            "Accept-Ranges: bytes\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Length: " + std::to_string(len) + "\r\n";
    if (partial)
        c.out += "Content-Range: bytes " + std::to_string(start) + "-" + std::to_string(end) +
                 "/" + std::to_string(size) + "\r\n";
    c.out += "Connection: close\r\n\r\n";
    c.out_off = 0;

    if (head_only) {
        close(fd);
        c.st = St::Respond;
        return;
    }
    c.file_fd = fd;
    c.send_off = static_cast<off_t>(start);
    c.file_size = start + len;
    c.st = St::SendFile;
}

static void start_hash(Conn& c, const std::string& name) {
    if (!valid_name(name)) {
        respond(c, 400, "Bad Request", "invalid file name\n");
        return;
    }
    const int fd = open((g_dir + "/" + name).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        respond(c, 404, "Not Found", "not found\n");
        return;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        respond(c, 404, "Not Found", "not found\n");
        return;
    }
    c.file_fd = fd;
    c.hash_off = 0;
    c.hash_size = static_cast<uint64_t>(sb.st_size);
    c.hasher.reset();
    c.st = St::Hashing;
}

static void hash_step(Conn& c) {
    static char buf[1 << 20];
    const uint64_t left = c.hash_size - c.hash_off;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(sizeof(buf), left));
    if (want > 0) {
        const ssize_t r = pread(c.file_fd, buf, want, static_cast<off_t>(c.hash_off));
        if (r < 0 && errno == EINTR) return;
        if (r <= 0) {
            close(c.file_fd);
            c.file_fd = -1;
            respond(c, 500, "Internal Server Error", "read failed\n");
            return;
        }
        c.hasher.update(buf, static_cast<size_t>(r));
        c.hash_off += static_cast<uint64_t>(r);
    }
    if (c.hash_off >= c.hash_size) {
        close(c.file_fd);
        c.file_fd = -1;
        respond(c, 200, "OK", c.hasher.hex() + "\n");
    }
}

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
    } else if (method == "GET" && path.compare(0, 6, "/hash/") == 0) {
        start_hash(c, path.substr(6));
    } else if (path.compare(0, 8, "/status/") == 0) {
        const std::string name = path.substr(8);
        if (!valid_name(name)) { respond(c, 400, "Bad Request", "invalid file name\n"); return; }
        uint64_t size = 0;
        if (stat_size(g_dir + "/" + name, size))
            respond(c, 200, "OK", "complete " + std::to_string(size) + "\n");
        else if (stat_size(g_dir + "/" + name + ".part", size))
            respond(c, 200, "OK", "partial " + std::to_string(size) + "\n");
        else
            respond(c, 200, "OK", "none 0\n");
    } else if (path.compare(0, 7, "/files/") == 0) {
        const std::string name = path.substr(7);
        if (!valid_name(name)) respond(c, 400, "Bad Request", "invalid file name\n");
        else if (method == "PUT") start_upload(fd, c, name, lower, body_start);
        else if (method == "GET") start_download(c, name, lower, false);
        else if (method == "HEAD") start_download(c, name, lower, true);
        else respond(c, 405, "Method Not Allowed", "use PUT, GET or HEAD\n");
    } else {
        respond(c, 404, "Not Found", "not found\n");
    }
}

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
            return Flow::Close;
        }
    }
    return Flow::Close;
}

static void close_conn(int ep, int fd, std::unordered_map<int, Conn>& conns) {
    auto it = conns.find(fd);
    if (it != conns.end()) {
        Conn& c = it->second;
        if (c.file_fd >= 0) close(c.file_fd);
        release_upload(c);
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
        bool hashing = false;
        {
            std::vector<int> hfds;
            for (auto& kv : conns)
                if (kv.second.st == St::Hashing) hfds.push_back(kv.first);
            for (int hfd : hfds) {
                auto hit = conns.find(hfd);
                if (hit == conns.end()) continue;
                Conn& hc = hit->second;
                hash_step(hc);
                if (hc.st == St::Respond) {
                    if (pump_out(hfd, hc) == Flow::Close) {
                        close_conn(ep, hfd, conns);
                    } else {
                        epoll_event oe{};
                        oe.events = EPOLLOUT;
                        oe.data.fd = hfd;
                        epoll_ctl(ep, EPOLL_CTL_MOD, hfd, &oe);
                    }
                }
            }
            for (auto& kv : conns)
                if (kv.second.st == St::Hashing) {
                    hashing = true;
                    break;
                }
        }
        const int n = epoll_wait(ep, evs, 64, hashing ? 0 : 500);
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
            if (c.st == St::Hashing && (ev & EPOLLRDHUP)) { close_conn(ep, fd, conns); continue; }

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

            if (c.st == St::Hashing && !c.hash_armed) {
                epoll_event he{};
                he.events = EPOLLRDHUP;
                he.data.fd = fd;
                epoll_ctl(ep, EPOLL_CTL_MOD, fd, &he);
                c.hash_armed = true;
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
