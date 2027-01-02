# SPDX-License-Identifier: Apache-2.0
"""synproxytrace lab: the clients and the server, run in their namespaces.

  peers.py server <address> <port> <kind>
  peers.py clients <address> <port> <kind> <count> <at once> <deadline s> <out.json> <source>...

Kinds:
  speaks   the client speaks first: 517 bytes (a TLS ClientHello's size) in one
           write; the server answers once it has them all
  speaks1  the same 517 bytes, the first one written alone and the rest at once
           after it: on the wire what a BSD-derived stack (macOS, iOS, FreeBSD)
           sends into a SYN-ACK's window of one byte, as its sender's
           silly-window avoidance sends `len >= max_sndwnd / 2` at once
  waits    the server speaks first: a 20-byte greeting on accept (SMTP, FTP,
           IMAP, POP3); the client only reads

Each client's time to the first byte runs from the start of its connect to
the first byte it reads. A client that has none within the deadline is hung:
`hung_connected` if its connect had returned, `hung_connecting` if not.
"""

import asyncio
import json
import sys
import time

REQUEST = b"Q" * 517
ANSWER = b"A" * 100
GREETING = b"220 lab greeting  \r\n"


async def serve(address, port, kind):
    async def handle(reader, writer):
        try:
            if kind == "waits":
                writer.write(GREETING)
            else:
                await asyncio.wait_for(reader.readexactly(len(REQUEST)), 120)
                writer.write(ANSWER)
            await writer.drain()
            await asyncio.wait_for(reader.read(), 120)
        except (OSError, asyncio.IncompleteReadError, TimeoutError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, address, port, backlog=4096, reuse_address=True)
    print("listening", flush=True)
    async with server:
        await server.serve_forever()


async def clients(address, port, kind, count, at_once, deadline, out, sources):
    gate = asyncio.Semaphore(at_once)
    results = [None] * count

    async def one(i):
        async with gate:
            stage = "connecting"
            began = time.monotonic()
            writer = None
            try:
                async with asyncio.timeout(deadline):
                    reader, writer = await asyncio.open_connection(
                        address, port, local_addr=(sources[i % len(sources)], 0))
                    stage = "connected"
                    connected = time.monotonic() - began
                    if kind == "speaks":
                        writer.write(REQUEST)
                    elif kind == "speaks1":
                        writer.write(REQUEST[:1])
                        writer.write(REQUEST[1:])
                    first = await reader.read(1)
                    took = time.monotonic() - began
                    if not first:
                        results[i] = {"outcome": "closed", "connect": connected, "t": took}
                    else:
                        results[i] = {"outcome": "ok", "connect": connected, "t": took}
            except TimeoutError:
                results[i] = {"outcome": f"hung_{stage}", "t": time.monotonic() - began}
            except OSError as why:
                results[i] = {"outcome": f"error_{stage}", "why": type(why).__name__,
                              "t": time.monotonic() - began}
            finally:
                if writer is not None:
                    writer.close()

    began = time.monotonic()
    await asyncio.gather(*(one(i) for i in range(count)))
    with open(out, "w") as f:
        json.dump({"took": time.monotonic() - began, "results": results}, f)


def main():
    if sys.argv[1] == "server":
        asyncio.run(serve(sys.argv[2], int(sys.argv[3]), sys.argv[4]))
    else:
        address, port, kind = sys.argv[2], int(sys.argv[3]), sys.argv[4]
        count, at_once, deadline = int(sys.argv[5]), int(sys.argv[6]), float(sys.argv[7])
        asyncio.run(clients(address, port, kind, count, at_once, deadline, sys.argv[8], sys.argv[9:]))


if __name__ == "__main__":
    main()
