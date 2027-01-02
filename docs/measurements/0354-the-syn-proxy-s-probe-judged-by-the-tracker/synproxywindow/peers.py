# SPDX-License-Identifier: Apache-2.0
"""synproxywindow lab (from synproxytrace's): the clients and the server, run
in their namespaces.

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

The kind rfc1122 is rawclient.py's (lab.py starts it).

Probes of the MSS (synproxywindow): with LAB_SERVER_LOG set the server writes
one JSON line a connection there once it has the request (or has greeted):
the peer, getsockopt TCP_MAXSEG and TCP_INFO's snd_mss, rcv_mss, advmss and
pmtu of the accepted socket. With LAB_PROBE=<router namespace> a client,
once it has its first byte, adds its own socket's figures and `ss -tin` of
its namespace and of the router's to its record, holding the connection
open while they run.

Each client's time to the first byte runs from the start of its connect to
the first byte it reads. A client that has none within the deadline is hung:
`hung_connected` if its connect had returned, `hung_connecting` if not.
"""

import asyncio
import json
import os
import socket
import struct
import subprocess
import sys
import time

REQUEST = b"Q" * 517
ANSWER = b"A" * 100
GREETING = b"220 lab greeting  \r\n"


def sockinfo(sock):
    """getsockopt TCP_MAXSEG and TCP_INFO's MSS fields of a socket."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    u32 = struct.unpack_from("21I", info, 8)
    # rto ato snd_mss rcv_mss unacked sacked lost retrans fackets last_data_sent
    # last_ack_sent last_data_recv last_ack_recv pmtu rcv_ssthresh rtt rttvar
    # snd_ssthresh snd_cwnd advmss reordering
    return {"maxseg": sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG),
            "snd_mss": u32[2], "rcv_mss": u32[3], "pmtu": u32[13], "advmss": u32[19],
            "options": info[5], "wscale": info[6]}


def server_log(writer):
    path = os.environ.get("LAB_SERVER_LOG")
    if not path:
        return
    sock = writer.get_extra_info("socket")
    try:
        record = {"peer": "%s:%d" % sock.getpeername()[:2], **sockinfo(sock)}
    except OSError as why:
        record = {"error": repr(why)}
    with open(path, "a") as f:
        f.write(json.dumps(record) + "\n")


def ss(*prefix, flt):
    done = subprocess.run([*prefix, "ss", "-tinoe", "state", "established", flt], capture_output=True,
                          text=True)
    return " ".join((done.stdout + done.stderr).split())


async def serve(address, port, kind):
    async def handle(reader, writer):
        try:
            if kind == "waits":
                writer.write(GREETING)
            else:
                await asyncio.wait_for(reader.readexactly(len(REQUEST)), 120)
                writer.write(ANSWER)
            server_log(writer)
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
                        router = os.environ.get("LAB_PROBE")
                        if router:
                            sock = writer.get_extra_info("socket")
                            results[i]["client"] = {"local": "%s:%d" % sock.getsockname()[:2], **sockinfo(sock)}
                            results[i]["ss_client"] = ss(flt="( dport = :%d )" % port)
                            results[i]["ss_router"] = ss("ip", "netns", "exec", router, flt="( sport = :%d )" % port)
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
