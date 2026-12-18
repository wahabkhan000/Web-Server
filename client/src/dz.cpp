#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include <atomic>
#include <thread>
#include "sha256.hpp"

using Clock = std::chrono::steady_clock;

static const int kRetries = 20;
static double g_rate = 0.0;
static int g_timeout_s = 30;
static int g_threads = 4;
static uint64_t g_chunk = 8ULL << 20;

struct Server {
    std::string host = "127.0.0.1";
    std::string port = "8080";
};

struct Response {
    int status = 0;
    long long content_length = -1;
    std::string body;
};

struct Remote {
    std::string kind;
    uint64_t size = 0;
};

class Progress {
public:
    Progress(const char* label, uint64_t total, uint64_t start)
        : label_(label), total_(total), done_(start), start_(start),
          t0_(Clock::now()), last_(Clock::now()) {}

    void add(uint64_t n) {
        done_ += n;
        const auto now = Clock::now();
        if (now - last_ >= std::chrono::milliseconds(250)) {
            show();
            last_ = now;
        }
    }

    void finish() {
        show();
        std::fputc('\n', stderr);
    }

private:
    void show() const {
        const double secs = std::chrono::duration<double>(Clock::now() - t0_).count();
        const double mib = static_cast<double>(done_ - start_) / 1048576.0;
        const double rate = secs > 0 ? mib / secs : 0.0;
        const double pct = total_ ? 100.0 * static_cast<double>(done_) / static_cast<double>(total_) : 100.0;
        std::fprintf(stderr, "\r%s %6.2f%%  %.1f / %.1f MiB  %.1f MiB/s   ", label_, pct,
                     static_cast<double>(done_) / 1048576.0,
                     static_cast<double>(total_) / 1048576.0, rate);
    }

    const char* label_;
    uint64_t total_, done_, start_;
    Clock::time_point t0_, last_;
};

static std::string to_lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static int connect_to(const Server& s) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(s.host.c_str(), s.port.c_str(), &hints, &res) != 0) return -1;
    int fd = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        timeval tv{};
        tv.tv_sec = g_timeout_s;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static bool send_all(int fd, const char* p, size_t n) {
    while (n > 0) {
        const ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w > 0) {
            p += w;
            n -= static_cast<size_t>(w);
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static bool write_all(int fd, const char* p, size_t n) {
    while (n > 0) {
        const ssize_t w = write(fd, p, n);
        if (w > 0) {
            p += w;
            n -= static_cast<size_t>(w);
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static std::string build_req(const char* method, const std::string& path, const Server& s,
                             const std::string& extra) {
    return std::string(method) + " " + path + " HTTP/1.1\r\nHost: " + s.host + ":" + s.port +
           "\r\nConnection: close\r\n" + extra + "\r\n";
}

static bool read_head(int fd, Response& r, std::string& leftover) {
    std::string buf;
    char tmp[4096];
    size_t pos;
    while ((pos = buf.find("\r\n\r\n")) == std::string::npos) {
        const ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) return false;
        buf.append(tmp, static_cast<size_t>(n));
        if (buf.size() > 65536) return false;
    }
    const std::string head = buf.substr(0, pos);
    leftover = buf.substr(pos + 4);
    if (head.compare(0, 5, "HTTP/") != 0) return false;
    const size_t sp = head.find(' ');
    if (sp == std::string::npos) return false;
    r.status = std::atoi(head.c_str() + sp + 1);
    const std::string lower = to_lower(head);
    const std::string key = "\r\ncontent-length:";
    const size_t p = lower.find(key);
    if (p != std::string::npos) r.content_length = std::atoll(lower.c_str() + p + key.size());
    return true;
}

static void read_small_body(int fd, Response& r, std::string leftover) {
    r.body = std::move(leftover);
    while (r.content_length < 0 || static_cast<long long>(r.body.size()) < r.content_length) {
        if (r.body.size() > (1u << 20)) break;
        char tmp[4096];
        const ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) break;
        r.body.append(tmp, static_cast<size_t>(n));
    }
}

static bool simple_request(const Server& s, const char* method, const std::string& path, Response& r) {
    const int fd = connect_to(s);
    if (fd < 0) return false;
    const std::string req = build_req(method, path, s, "");
    bool ok = send_all(fd, req.data(), req.size());
    std::string left;
    if (ok) ok = read_head(fd, r, left);
    if (ok && std::strcmp(method, "HEAD") != 0) read_small_body(fd, r, left);
    close(fd);
    return ok;
}

static int remote_status(const Server& s, const std::string& name, Remote& out) {
    Response r;
    if (!simple_request(s, "GET", "/status/" + name, r)) return 1;
    if (r.status == 400) return 2;
    if (r.status != 200) return 1;
    char kind[16] = {0};
    unsigned long long sz = 0;
    if (std::sscanf(r.body.c_str(), "%15s %llu", kind, &sz) != 2) return 1;
    out.kind = kind;
    out.size = sz;
    return 0;
}

static bool hash_fd(int fd, uint64_t size, const char* label, std::string& out) {
    dz::Sha256 h;
    std::vector<char> buf(1 << 20);
    Progress prog(label, size, 0);
    uint64_t pos = 0;
    while (pos < size) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), size - pos));
        const ssize_t r = pread(fd, buf.data(), want, static_cast<off_t>(pos));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        h.update(buf.data(), static_cast<size_t>(r));
        pos += static_cast<uint64_t>(r);
        prog.add(static_cast<uint64_t>(r));
    }
    prog.finish();
    out = h.hex();
    return true;
}

static int remote_hash(const Server& s, const std::string& name, std::string& out) {
    Response r;
    g_timeout_s = 7200;
    const bool ok = simple_request(s, "GET", "/hash/" + name, r);
    g_timeout_s = 30;
    if (!ok) return 1;
    if (r.status == 404) return 2;
    if (r.status != 200 || r.body.size() < 64) return 1;
    out = r.body.substr(0, 64);
    return 0;
}

static int put_attempt(const Server& s, const std::string& name, int file_fd, uint64_t size,
                       uint64_t offset) {
    const int fd = connect_to(s);
    if (fd < 0) return 1;
    std::string extra = "Content-Length: " + std::to_string(size - offset) + "\r\n";
    if (offset > 0) extra += "X-Resume-Offset: " + std::to_string(offset) + "\r\n";
    const std::string req = build_req("PUT", "/files/" + name, s, extra);
    bool ok = send_all(fd, req.data(), req.size());

    Progress prog("upload", size, offset);
    std::vector<char> buf(1 << 20);
    uint64_t pos = offset;
    const auto t0 = Clock::now();
    while (ok && pos < size) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), size - pos));
        const ssize_t r = pread(file_fd, buf.data(), want, static_cast<off_t>(pos));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            std::fprintf(stderr, "\nread error on the local file\n");
            close(fd);
            return 2;
        }
        if (!send_all(fd, buf.data(), static_cast<size_t>(r))) {
            ok = false;
            break;
        }
        pos += static_cast<uint64_t>(r);
        prog.add(static_cast<uint64_t>(r));
        if (g_rate > 0) {
            const double target = static_cast<double>(pos - offset) / (g_rate * 1048576.0);
            const double actual = std::chrono::duration<double>(Clock::now() - t0).count();
            if (target > actual) usleep(static_cast<useconds_t>((target - actual) * 1e6));
        }
    }
    prog.finish();

    Response resp;
    std::string left;
    const bool got = read_head(fd, resp, left);
    close(fd);
    if (got && resp.status == 201) return 0;
    if (!got) return 1;
    std::fprintf(stderr, "server answered %d\n", resp.status);
    if (resp.status == 409) return 1;
    return 2;
}

static int cmd_put(const Server& s, const std::string& path, std::string name, bool force) {
    const int file_fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file_fd < 0) {
        std::fprintf(stderr, "cannot open %s: %s\n", path.c_str(), std::strerror(errno));
        return 1;
    }
    struct stat sb;
    if (fstat(file_fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        std::fprintf(stderr, "%s is not a regular file\n", path.c_str());
        close(file_fd);
        return 1;
    }
    const uint64_t size = static_cast<uint64_t>(sb.st_size);
    std::string local_hash;
    if (!hash_fd(file_fd, size, "hashing", local_hash)) {
        std::fprintf(stderr, "cannot read %s\n", path.c_str());
        close(file_fd);
        return 1;
    }
    std::printf("sha256 %s\n", local_hash.c_str());
    if (name.empty()) {
        const size_t sl = path.find_last_of('/');
        name = (sl == std::string::npos) ? path : path.substr(sl + 1);
    }

    for (int attempt = 1; attempt <= kRetries; ++attempt) {
        Remote rem;
        const int st = remote_status(s, name, rem);
        if (st == 2) {
            std::fprintf(stderr, "the server rejected the name '%s'\n", name.c_str());
            close(file_fd);
            return 1;
        }
        if (st == 0) {
            uint64_t offset = 0;
            std::string existing;
            if (rem.kind == "complete" && !force && rem.size == size &&
                remote_hash(s, name, existing) == 0 && existing == local_hash) {
                std::printf("already on the server with an identical hash, nothing to do\n");
                close(file_fd);
                return 0;
            }
            if (rem.kind == "partial" && rem.size <= size) offset = rem.size;
            if (offset > 0)
                std::fprintf(stderr, "resuming from byte %llu\n", static_cast<unsigned long long>(offset));
            const int result = put_attempt(s, name, file_fd, size, offset);
            if (result == 0) {
                std::string rh;
                const int hr = remote_hash(s, name, rh);
                if (hr != 0) {
                    std::fprintf(stderr, "uploaded, but the hash could not be verified\n");
                    close(file_fd);
                    return 1;
                }
                if (rh != local_hash) {
                    std::fprintf(stderr, "HASH MISMATCH: the server's copy differs from your file\n");
                    close(file_fd);
                    return 1;
                }
                std::printf("uploaded %s (%llu bytes), sha256 verified\n", name.c_str(), static_cast<unsigned long long>(size));
                close(file_fd);
                return 0;
            }
            if (result == 2) {
                close(file_fd);
                return 1;
            }
        }
        if (attempt < kRetries) {
            std::fprintf(stderr, "attempt %d/%d failed, retrying in 2 s\n", attempt, kRetries);
            sleep(2);
        }
    }
    std::fprintf(stderr, "giving up\n");
    close(file_fd);
    return 1;
}

static int get_attempt(const Server& s, const std::string& name, const std::string& part,
                       uint64_t total, uint64_t have) {
    if (have == total) {
        const int z = open(part.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        if (z < 0) return 2;
        close(z);
        return 0;
    }
    const int fd = connect_to(s);
    if (fd < 0) return 1;
    std::string extra;
    if (have > 0) extra = "Range: bytes=" + std::to_string(have) + "-\r\n";
    const std::string req = build_req("GET", "/files/" + name, s, extra);
    Response r;
    std::string left;
    if (!send_all(fd, req.data(), req.size()) || !read_head(fd, r, left)) {
        close(fd);
        return 1;
    }
    uint64_t start = have;
    if (r.status == 200) {
        start = 0;
    } else if (r.status == 416) {
        unlink(part.c_str());
        close(fd);
        return 1;
    } else if (r.status != 206) {
        std::fprintf(stderr, "server answered %d\n", r.status);
        close(fd);
        return 2;
    }
    const uint64_t expected = total - start;
    if (r.content_length < 0 || static_cast<uint64_t>(r.content_length) != expected) {
        unlink(part.c_str());
        close(fd);
        return 1;
    }

    const int ofd = open(part.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | (start == 0 ? O_TRUNC : 0), 0644);
    if (ofd < 0) {
        std::fprintf(stderr, "cannot write %s: %s\n", part.c_str(), std::strerror(errno));
        close(fd);
        return 2;
    }
    if (start > 0 && lseek(ofd, static_cast<off_t>(start), SEEK_SET) < 0) {
        close(ofd);
        close(fd);
        return 2;
    }

    Progress prog("download", total, start);
    uint64_t got = 0;
    bool ok = true;
    if (!left.empty()) {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(left.size(), expected));
        ok = write_all(ofd, left.data(), n);
        got += n;
        prog.add(n);
    }
    std::vector<char> buf(1 << 20);
    while (ok && got < expected) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), expected - got));
        const ssize_t n = recv(fd, buf.data(), want, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            ok = false;
            break;
        }
        if (!write_all(ofd, buf.data(), static_cast<size_t>(n))) {
            ok = false;
            break;
        }
        got += static_cast<uint64_t>(n);
        prog.add(static_cast<uint64_t>(n));
    }
    prog.finish();
    close(ofd);
    close(fd);
    return (ok && got == expected) ? 0 : 1;
}

static int cmd_get(const Server& s, const std::string& name, std::string out) {
    if (out.empty()) out = name;
    Response h;
    if (!simple_request(s, "HEAD", "/files/" + name, h)) {
        std::fprintf(stderr, "cannot reach the server\n");
        return 1;
    }
    if (h.status == 404) {
        std::fprintf(stderr, "'%s' is not on the server\n", name.c_str());
        return 1;
    }
    if (h.status != 200 || h.content_length < 0) {
        std::fprintf(stderr, "unexpected answer (%d)\n", h.status);
        return 1;
    }
    const uint64_t total = static_cast<uint64_t>(h.content_length);
    const std::string part = out + ".part";

    for (int attempt = 1; attempt <= kRetries; ++attempt) {
        uint64_t have = 0;
        struct stat sb;
        if (stat(part.c_str(), &sb) == 0 && S_ISREG(sb.st_mode)) have = static_cast<uint64_t>(sb.st_size);
        if (have > total) {
            unlink(part.c_str());
            have = 0;
        }
        if (have > 0)
            std::fprintf(stderr, "resuming from byte %llu\n", static_cast<unsigned long long>(have));
        const int result = get_attempt(s, name, part, total, have);
        if (result == 0) {
            const int pfd = open(part.c_str(), O_RDONLY | O_CLOEXEC);
            std::string lh, rh;
            const bool lok = pfd >= 0 && hash_fd(pfd, total, "verifying", lh);
            if (pfd >= 0) close(pfd);
            const int hr = remote_hash(s, name, rh);
            if (!lok || hr != 0) {
                std::fprintf(stderr, "could not verify the download, the .part file is kept\n");
                return 1;
            }
            if (lh != rh) {
                std::fprintf(stderr, "HASH MISMATCH, deleting the corrupt download\n");
                unlink(part.c_str());
                return 1;
            }
            if (rename(part.c_str(), out.c_str()) != 0) {
                std::perror("rename");
                return 1;
            }
            std::printf("downloaded %s (%llu bytes)\n", out.c_str(), static_cast<unsigned long long>(total));
            return 0;
        }
        if (result == 2) return 1;
        if (attempt < kRetries) {
            std::fprintf(stderr, "attempt %d/%d failed, retrying in 2 s\n", attempt, kRetries);
            sleep(2);
        }
    }
    std::fprintf(stderr, "giving up\n");
    return 1;
}

static const int kChunkRetries = 8;

struct ChunkJob {
    ChunkJob(const Server& srv, const std::string& nm, int fd, uint64_t sz, uint64_t ck)
        : s(srv), name(nm), file_fd(fd), size(sz), chunk(ck) {}
    const Server& s;
    const std::string& name;
    int file_fd;
    uint64_t size;
    uint64_t chunk;
    double rate = 0.0;
    std::vector<uint64_t> pending;
    std::atomic<size_t> next{0};
    std::atomic<uint64_t> done_bytes{0};
    std::atomic<bool> failed{false};
    std::atomic<int> active{0};
};

static bool request_with(const Server& s, const char* method, const std::string& path,
                         const std::string& extra, Response& r) {
    const int fd = connect_to(s);
    if (fd < 0) return false;
    const std::string req = build_req(method, path, s, extra);
    bool ok = send_all(fd, req.data(), req.size());
    std::string left;
    if (ok) ok = read_head(fd, r, left);
    if (ok) read_small_body(fd, r, left);
    close(fd);
    return ok;
}

static bool send_chunk(const Server& s, const std::string& name, uint64_t index, const char* data,
                       size_t len, const std::string& hash, double rate, int& status) {
    status = 0;
    const int fd = connect_to(s);
    if (fd < 0) return false;
    const std::string extra =
        "Content-Length: " + std::to_string(len) + "\r\nX-Chunk-Sha256: " + hash + "\r\n";
    const std::string req = build_req("PUT", "/chunks/" + name + "/" + std::to_string(index), s, extra);
    bool ok = send_all(fd, req.data(), req.size());
    size_t sent = 0;
    const auto t0 = Clock::now();
    while (ok && sent < len) {
        const size_t n = std::min<size_t>(1 << 18, len - sent);
        if (!send_all(fd, data + sent, n)) {
            ok = false;
            break;
        }
        sent += n;
        if (rate > 0) {
            const double target = static_cast<double>(sent) / (rate * 1048576.0);
            const double actual = std::chrono::duration<double>(Clock::now() - t0).count();
            if (target > actual) usleep(static_cast<useconds_t>((target - actual) * 1e6));
        }
    }
    Response r;
    std::string left;
    const bool got = read_head(fd, r, left);
    close(fd);
    if (!got) return false;
    status = r.status;
    return r.status == 200;
}

static void chunk_worker(ChunkJob& j) {
    std::vector<char> buf(static_cast<size_t>(j.chunk));
    for (;;) {
        if (j.failed.load()) return;
        const size_t k = j.next.fetch_add(1);
        if (k >= j.pending.size()) return;
        const uint64_t index = j.pending[k];
        const uint64_t off = index * j.chunk;
        const size_t len = static_cast<size_t>(std::min<uint64_t>(j.chunk, j.size - off));

        size_t got = 0;
        bool read_ok = true;
        while (got < len) {
            const ssize_t r = pread(j.file_fd, buf.data() + got, len - got, static_cast<off_t>(off + got));
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) {
                read_ok = false;
                break;
            }
            got += static_cast<size_t>(r);
        }
        if (!read_ok) {
            std::fprintf(stderr, "\nread error on the local file\n");
            j.failed = true;
            return;
        }

        dz::Sha256 h;
        h.update(buf.data(), len);
        const std::string hash = h.hex();

        bool done = false;
        for (int attempt = 1; attempt <= kChunkRetries; ++attempt) {
            int status = 0;
            if (send_chunk(j.s, j.name, index, buf.data(), len, hash, j.rate, status)) {
                done = true;
                break;
            }
            if (status == 400 || status == 404) break;
            if (attempt < kChunkRetries) usleep(static_cast<useconds_t>(500000 * attempt));
        }
        if (!done) {
            j.failed = true;
            return;
        }
        j.done_bytes.fetch_add(len);
    }
}

static void print_live(uint64_t done, uint64_t total, uint64_t base, double secs) {
    const double mib = static_cast<double>(done - base) / 1048576.0;
    const double rate = secs > 0 ? mib / secs : 0.0;
    const double pct = total ? 100.0 * static_cast<double>(done) / static_cast<double>(total) : 100.0;
    std::fprintf(stderr, "\rupload %6.2f%%  %.1f / %.1f MiB  %.1f MiB/s   ", pct,
                 static_cast<double>(done) / 1048576.0, static_cast<double>(total) / 1048576.0, rate);
}

static int cmd_cput(const Server& s, const std::string& path, std::string name, bool force) {
    const int file_fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file_fd < 0) {
        std::fprintf(stderr, "cannot open %s: %s\n", path.c_str(), std::strerror(errno));
        return 1;
    }
    struct stat sb;
    if (fstat(file_fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        std::fprintf(stderr, "%s is not a regular file\n", path.c_str());
        close(file_fd);
        return 1;
    }
    const uint64_t size = static_cast<uint64_t>(sb.st_size);
    if (name.empty()) {
        const size_t sl = path.find_last_of('/');
        name = (sl == std::string::npos) ? path : path.substr(sl + 1);
    }

    std::string local_hash;
    if (!hash_fd(file_fd, size, "hashing", local_hash)) {
        std::fprintf(stderr, "cannot read %s\n", path.c_str());
        close(file_fd);
        return 1;
    }
    std::printf("sha256 %s\n", local_hash.c_str());

    Remote rem;
    if (!force && remote_status(s, name, rem) == 0 && rem.kind == "complete" && rem.size == size) {
        std::string existing;
        if (remote_hash(s, name, existing) == 0 && existing == local_hash) {
            std::printf("already on the server with an identical hash, nothing to do\n");
            close(file_fd);
            return 0;
        }
    }

    const uint64_t count = (size + g_chunk - 1) / g_chunk;
    std::string bits;
    bool session_ok = false;
    for (int attempt = 1; attempt <= 5 && !session_ok; ++attempt) {
        Response r;
        const std::string extra = "X-File-Size: " + std::to_string(size) +
                                  "\r\nX-Chunk-Size: " + std::to_string(g_chunk) +
                                  "\r\nContent-Length: 0\r\n";
        Response q;
        if (!request_with(s, "POST", "/sessions/" + name, extra, r) ||
            !request_with(s, "GET", "/sessions/" + name, "", q)) {
            std::fprintf(stderr, "cannot reach the server, retrying in 2 s\n");
            sleep(2);
            continue;
        }
        if (r.status != 200 && r.status != 201) {
            std::fprintf(stderr, "the server refused the session (%d): %s", r.status, r.body.c_str());
            close(file_fd);
            return 1;
        }
        unsigned long long ssz = 0, sck = 0, scount = 0;
        if (q.status != 200 ||
            std::sscanf(q.body.c_str(), "session %llu %llu %llu", &ssz, &sck, &scount) != 3 ||
            ssz != size || sck != g_chunk || scount != count) {
            std::fprintf(stderr, "unexpected session answer\n");
            close(file_fd);
            return 1;
        }
        const size_t nl = q.body.find('\n');
        if (nl == std::string::npos || q.body.size() < nl + 1 + count) {
            std::fprintf(stderr, "the chunk list is too large, use a bigger --chunk\n");
            close(file_fd);
            return 1;
        }
        bits = q.body.substr(nl + 1, static_cast<size_t>(count));
        session_ok = true;
    }
    if (!session_ok) {
        std::fprintf(stderr, "giving up\n");
        close(file_fd);
        return 1;
    }

    ChunkJob job(s, name, file_fd, size, g_chunk);
    uint64_t already = 0;
    for (uint64_t i = 0; i < count; ++i) {
        const uint64_t len = std::min<uint64_t>(g_chunk, size - i * g_chunk);
        if (bits[static_cast<size_t>(i)] == '1') already += len;
        else job.pending.push_back(i);
    }
    const int nthreads = job.pending.empty() ? 0 : std::min<int>(g_threads, static_cast<int>(job.pending.size()));
    job.rate = (g_rate > 0 && nthreads > 0) ? g_rate / nthreads : 0.0;
    std::fprintf(stderr, "%zu of %llu chunks to send, %.2f MiB each, %d threads\n", job.pending.size(),
                 static_cast<unsigned long long>(count), static_cast<double>(g_chunk) / 1048576.0, nthreads);

    if (nthreads > 0) {
        job.active = nthreads;
        std::vector<std::thread> pool;
        for (int i = 0; i < nthreads; ++i)
            pool.emplace_back([&job]() {
                chunk_worker(job);
                job.active.fetch_sub(1);
            });
        const auto t0 = Clock::now();
        while (job.active.load() > 0) {
            print_live(already + job.done_bytes.load(), size, already,
                       std::chrono::duration<double>(Clock::now() - t0).count());
            usleep(200000);
        }
        for (auto& t : pool) t.join();
        print_live(already + job.done_bytes.load(), size, already,
                   std::chrono::duration<double>(Clock::now() - t0).count());
        std::fputc('\n', stderr);
        if (job.failed.load()) {
            std::fprintf(stderr, "some chunks failed; run the same command again to resume, the server keeps the finished ones\n");
            close(file_fd);
            return 1;
        }
    }

    bool completed = false;
    for (int attempt = 1; attempt <= 3 && !completed; ++attempt) {
        Response r;
        if (!request_with(s, "POST", "/complete/" + name, "Content-Length: 0\r\n", r)) {
            sleep(2);
            continue;
        }
        if (r.status == 201 || (r.status == 404 && attempt > 1)) {
            completed = true;
            break;
        }
        std::fprintf(stderr, "completing failed (%d): %s", r.status, r.body.c_str());
        close(file_fd);
        return 1;
    }
    close(file_fd);
    if (!completed) {
        std::fprintf(stderr, "could not complete the upload, run the command again\n");
        return 1;
    }

    std::string rh;
    if (remote_hash(s, name, rh) != 0) {
        std::fprintf(stderr, "uploaded, but the hash could not be verified\n");
        return 1;
    }
    if (rh != local_hash) {
        std::fprintf(stderr, "HASH MISMATCH: the server's copy differs from your file\n");
        return 1;
    }
    std::printf("uploaded %s (%llu bytes), sha256 verified\n", name.c_str(),
                static_cast<unsigned long long>(size));
    return 0;
}

static bool parse_server(const std::string& v, Server& s) {
    const size_t c = v.rfind(':');
    if (c == std::string::npos) {
        s.host = v;
        return !v.empty();
    }
    if (c == 0 || c + 1 >= v.size()) return false;
    s.host = v.substr(0, c);
    s.port = v.substr(c + 1);
    return true;
}

static int usage() {
    std::fputs(
        "usage: dz [-s host:port] [-f] [--rate MiB/s] <command>\n"
        "  put <file> [name]      upload a file, resuming if possible\n"
        "  get <name> [outfile]   download a file, resuming if possible\n"
        "  status <name>          show what the server holds for a name\n"
        "  hash <name>            show the SHA-256 the server computes for a file\n"
        "  sha256 <file>          show the SHA-256 of a local file\n"
        "  cput <file> [name]     parallel chunked upload (--threads N, --chunk MiB)\n"
        "the server can also be set with the DZ_SERVER environment variable\n",
        stderr);
    return 2;
}

int main(int argc, char** argv) {
    Server s;
    bool force = false;
    if (const char* env = std::getenv("DZ_SERVER")) {
        if (!parse_server(env, s)) {
            std::fprintf(stderr, "bad DZ_SERVER value\n");
            return 2;
        }
    }
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if ((a == "-s" || a == "--server") && i + 1 < argc) {
            if (!parse_server(argv[++i], s)) {
                std::fprintf(stderr, "bad server address\n");
                return 2;
            }
        } else if (a == "-f" || a == "--force") {
            force = true;
        } else if (a == "--rate" && i + 1 < argc) {
            g_rate = std::atof(argv[++i]);
        } else if (a == "--threads" && i + 1 < argc) {
            g_threads = std::min(64, std::max(1, std::atoi(argv[++i])));
        } else if (a == "--chunk" && i + 1 < argc) {
            g_chunk = static_cast<uint64_t>(std::max(0.001, std::atof(argv[++i])) * 1048576.0);
        } else {
            args.push_back(a);
        }
    }
    if (args.empty()) return usage();

    const std::string& cmd = args[0];
    if (cmd == "put" && (args.size() == 2 || args.size() == 3))
        return cmd_put(s, args[1], args.size() == 3 ? args[2] : std::string(), force);
    if (cmd == "get" && (args.size() == 2 || args.size() == 3))
        return cmd_get(s, args[1], args.size() == 3 ? args[2] : std::string());
    if (cmd == "cput" && (args.size() == 2 || args.size() == 3))
        return cmd_cput(s, args[1], args.size() == 3 ? args[2] : std::string(), force);
    if (cmd == "sha256" && args.size() == 2) {
        const int hf = open(args[1].c_str(), O_RDONLY | O_CLOEXEC);
        struct stat hsb;
        std::string hx;
        if (hf < 0 || fstat(hf, &hsb) != 0 || !S_ISREG(hsb.st_mode) ||
            !hash_fd(hf, static_cast<uint64_t>(hsb.st_size), "hashing", hx)) {
            std::fprintf(stderr, "cannot hash %s\n", args[1].c_str());
            return 1;
        }
        close(hf);
        std::printf("%s  %s\n", hx.c_str(), args[1].c_str());
        return 0;
    }
    if (cmd == "hash" && args.size() == 2) {
        std::string rh;
        const int hr = remote_hash(s, args[1], rh);
        if (hr == 0) {
            std::printf("%s  %s\n", rh.c_str(), args[1].c_str());
            return 0;
        }
        if (hr == 2) std::fprintf(stderr, "not on the server\n");
        else std::fprintf(stderr, "cannot reach the server\n");
        return 1;
    }
    if (cmd == "status" && args.size() == 2) {
        Remote rem;
        const int st = remote_status(s, args[1], rem);
        if (st == 0) {
            std::printf("%s %llu\n", rem.kind.c_str(), static_cast<unsigned long long>(rem.size));
            return 0;
        }
        std::fprintf(stderr, st == 2 ? "invalid name\n" : "cannot reach the server\n");
        return 1;
    }
    return usage();
}
