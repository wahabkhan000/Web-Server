# Dzolvask

A file-transfer server written in C++17 on Linux, built from raw sockets and epoll with no frameworks. It is designed so that a 1 KB file and a multi-gigabyte file are handled the same way: streamed to and from disk, never loaded into memory.

Status: early. The server core works. The chunked client, sharing links and TLS are still to come.

## Features

- Single-threaded epoll event loop handling many connections at once
- Streaming uploads straight to disk and zero-copy downloads with `sendfile`
- Resumable uploads: ask the server how many bytes it has, then continue from that byte
- Range downloads (`206 Partial Content`) and `HEAD`, so interrupted downloads can resume
- Uploads land in a `.part` file and are renamed only when complete
- Safe file names only, a 1 TiB size cap, one active upload per name, chunked uploads refused

## Build

Requires a C++17 compiler and CMake 3.16 or newer.

    cmake -S . -B build
    cmake --build build
    ./build/dzolvask-server 8080

Files are stored in `data/` by default. A different directory can be given as the second argument.

## API

| Request | Meaning |
|---|---|
| `PUT /files/<name>` | Upload. `Content-Length` is required. Optional `X-Resume-Offset: N` continues a partial upload. |
| `GET /files/<name>` | Download. Supports `Range: bytes=...`. |
| `HEAD /files/<name>` | File size and headers only. |
| `GET /status/<name>` | `complete N`, `partial N` or `none 0` |
| `GET /health` | `ok` |

## Examples

Upload and download:

    curl -T photo.jpg http://localhost:8080/files/photo.jpg
    curl -o copy.jpg http://localhost:8080/files/photo.jpg

Resume an interrupted download:

    curl -C - -o big.iso http://localhost:8080/files/big.iso

Resume an interrupted upload:

    curl http://localhost:8080/status/big.iso
    tail -c +400001 big.iso > rest.bin
    curl -T rest.bin -H "X-Resume-Offset: 400000" http://localhost:8080/files/big.iso

## Tests

With the server running:

    ./tests/stress.sh 50 20

This uploads and downloads about 50 random files, 20 at a time, and compares every file byte for byte.

Measured so far: a 1 GiB upload and download completed with identical SHA-256 hashes while the server's peak memory stayed around 4.3 MB.

## Roadmap

1. Server core (done)
2. Command-line client with chunking, per-chunk SHA-256 and parallel transfer
3. Share links, expiry and storage management
4. Web page client
5. TLS, authentication, rate limits and testing under packet loss

## Safety

Only run this on networks you own or have permission to use. There is no authentication or TLS yet, so do not expose it to the internet.

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
