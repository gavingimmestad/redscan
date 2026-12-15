"""A throwaway lab of badly run services on 127.0.0.1, for demos and the sample report.

    python tools/demo_lab.py        # leave it running, then in another terminal:
    redscan 127.0.0.1 -p 21,23,2375,6379,8080,8443 --html report.html

Nothing here is real: each port answers just enough, the way a careless server would.
Ctrl+C stops it.
"""

from __future__ import annotations

import asyncio
import json
import ssl
from pathlib import Path

PAGE = b"<html><head><title>Staging admin</title></head><body>hi</body></html>"
DOCKER = json.dumps({"Version": "20.10.7", "ApiVersion": "1.41", "Os": "linux"}).encode()


def http(body: bytes, status: str = "200 OK", kind: str = "text/html") -> bytes:
    return (f"HTTP/1.1 {status}\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: {kind}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


def web(request: bytes) -> bytes:
    path = request.split(b" ")[1] if request.count(b" ") >= 2 else b"/"
    if path == b"/.git/HEAD":
        return http(b"ref: refs/heads/main\n", kind="text/plain")
    if path == b"/.env":
        return http(b"APP_ENV=staging\nDB_PASSWORD=not-a-real-password\n", kind="text/plain")
    return http(PAGE) if path == b"/" else http(b"not found", "404 Not Found")


def docker(request: bytes) -> bytes:
    return http(DOCKER, kind="application/json") if b"/version" in request else http(b"{}", kind="application/json")


def redis(request: bytes) -> bytes:
    if b"INFO" in request.upper():
        info = b"# Server\r\nredis_version:5.0.7\r\n"
        return b"$%d\r\n%s\r\n" % (len(info), info)
    return b"+PONG\r\n"


def ftp(request: bytes) -> bytes:
    word = request.split(b" ")[0].strip().upper()
    return {b"USER": b"331 Please specify the password.\r\n",
            b"PASS": b"230 Login successful.\r\n",
            b"SYST": b"215 UNIX Type: L8\r\n",
            b"QUIT": b"221 Goodbye.\r\n"}.get(word, b"500 Unknown command.\r\n")


# port: (what it says first, how it answers each request)
LAB = {
    21: (b"220 (vsFTPd 2.3.4)\r\n", ftp),
    23: (b"\xff\xfd\x18\xff\xfd\x20Ubuntu 14.04 LTS\r\nlogin: ", lambda _: b"Password: "),
    2375: (b"", docker),
    6379: (b"", redis),
    8080: (b"", web),
    8443: (b"", web),     # the same site over TLS, with a self-signed certificate
}
CERT = Path(__file__).resolve().parents[1] / "tests" / "selfsigned.pem"


async def serve(port: int) -> asyncio.base_events.Server:
    greeting, answer = LAB[port]

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if greeting:
                writer.write(greeting)
                await writer.drain()
            while data := await asyncio.wait_for(reader.read(4096), 10):
                writer.write(answer(data))
                await writer.drain()
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    tls = None
    if port == 8443:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(CERT)
    return await asyncio.start_server(handle, "127.0.0.1", port, ssl=tls)


async def main() -> None:
    servers = [await serve(port) for port in LAB]
    print("lab up on 127.0.0.1:", ", ".join(map(str, LAB)))
    await asyncio.gather(*(server.serve_forever() for server in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
