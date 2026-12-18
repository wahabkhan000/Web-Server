#include <cstdio>
#include <vector>
#include "sha256.hpp"

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    FILE* f = std::fopen(argv[1], "rb");
    if (!f) return 1;
    dz::Sha256 h;
    std::vector<char> buf(1 << 16);
    size_t n;
    while ((n = std::fread(buf.data(), 1, buf.size(), f)) > 0) h.update(buf.data(), n);
    std::fclose(f);
    std::printf("%s\n", h.hex().c_str());
    return 0;
}
