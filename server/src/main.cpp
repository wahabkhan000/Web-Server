#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unordered_map>

static volatile sig_atomic_t g_running = 1;
static void on_signal(int) { g_running = 0; }

struct Conn {
    std::string in;
    std::string out;
    size_t out_off = 0;
};

static std::string http(int code, const char* reason, const std::string& body) {
    return "HTTP/1.1 " + std::to_string(code) + " " + reason + "\r\n"
           "Content-Type: text/plain\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n"
           "Connection: close\r\n\r\n" + body;
}

static std::string respond(const std::string& req) {
    const size_t eol = req.find("\r\n");
    const std::string line = req.substr(0, eol);
    const size_t sp1 = line.find(' ');
    const size_t sp2 = (sp1 == std::string::npos) ? sp1 : line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos)
        return http(400, "Bad Request", "bad request\n");

    const std::string method = line.substr(0, sp1);
    const std::string path = line.substr(sp1 + 1, sp2 - sp1 - 1);
    std::printf("%s %s\n", method.c_str(), path.c_str());
    std::fflush(stdout);

    if (method == "GET" && path == "/health") return http(200, "OK", "ok\n");
    return http(404, "Not Found", "not found\n");
}

static void close_conn(int ep, int fd, std::unordered_map<int, Conn>& conns) {
    epoll_ctl(ep, EPOLL_CTL_DEL, fd, nullptr);
    close(fd);
    conns.erase(fd);
}

int main(int argc, char** argv) {
    const int port = (argc > 1) ? std::atoi(argv[1]) : 8080;
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGPIPE, SIG_IGN);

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
    std::printf("dzolvask-server listening on port %d (Ctrl+C to stop)\n", port);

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
                    if (cfd < 0) break;  // EAGAIN: no more pending connections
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

            if ((ev & EPOLLIN) && c.out.empty()) {
                char buf[4096];
                const ssize_t r = read(fd, buf, sizeof(buf));
                if (r == 0) { close_conn(ep, fd, conns); continue; }
                if (r < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                    close_conn(ep, fd, conns);
                    continue;
                }
                c.in.append(buf, static_cast<size_t>(r));
                if (c.in.size() > 16384) c.out = http(431, "Request Header Fields Too Large", "too large\n");
                else if (c.in.find("\r\n\r\n") != std::string::npos) c.out = respond(c.in);
                else continue;  // headers not complete yet
            }

            if (c.out.empty()) continue;

            bool failed = false;
            while (c.out_off < c.out.size()) {
                const ssize_t w = send(fd, c.out.data() + c.out_off, c.out.size() - c.out_off, MSG_NOSIGNAL);
                if (w > 0) { c.out_off += static_cast<size_t>(w); continue; }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    epoll_event oe{};
                    oe.events = EPOLLOUT;
                    oe.data.fd = fd;
                    epoll_ctl(ep, EPOLL_CTL_MOD, fd, &oe);
                    break;
                }
                failed = true;
                break;
            }
            if (failed || c.out_off >= c.out.size()) close_conn(ep, fd, conns);
        }
    }

    for (auto& kv : conns) close(kv.first);
    close(ep);
    close(lfd);
    std::printf("\nstopped cleanly\n");
    return 0;
}
