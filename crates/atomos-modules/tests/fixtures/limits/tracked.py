# SPDX-License-Identifier: Apache-2.0
#
# What the kernel's connection table of this network namespace holds of
# TCP connections from one address to one port, asked as `conntrack -L`
# asks it -- a dump over netlink (ctnetlink), which a namespace's own root
# may ask of its own table, where the table's file in /proc is the
# machine's root's:
#
#   tracked.py <source> <port>
#
# prints `established: <n>`, the entries in the state ESTABLISHED, which
# the tracker keeps five days where nothing ends them.
import socket
import struct
import sys

source, port = socket.inet_aton(sys.argv[1]), int(sys.argv[2])
# NETLINK_NETFILTER; ctnetlink's subsystem and its message to get entries.
NETFILTER, CTNETLINK, GET = 12, 1, 1
REQUEST, DUMP, DONE, ERROR = 0x1, 0x300, 3, 2
NESTED = 0x8000
# The attributes asked after: the original direction's tuple, its
# addresses and ports, and TCP's state.
ORIGINAL, ADDRESSES, SOURCE, PROTOCOL, DESTINATION_PORT = 1, 1, 1, 2, 3
PROTOCOL_NUMBER, PROTOCOL_INFO, TCP_INFO, TCP_STATE = 1, 4, 1, 1
ESTABLISHED = 3


def attributes(data):
    """Each attribute of `data` as its type, nesting bit cleared, and value."""
    out = {}
    while len(data) >= 4:
        length, kind = struct.unpack("=HH", data[:4])
        if length < 4:
            break
        out[kind & ~NESTED] = data[4:length]
        data = data[(length + 3) & ~3:]
    return out


asking = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETFILTER)
asking.bind((0, 0))
asked = struct.pack("=BBH", socket.AF_INET, 0, 0)
asking.send(struct.pack("=IHHII", 16 + len(asked), (CTNETLINK << 8) | GET, REQUEST | DUMP, 1, 0)
            + asked)
established = 0
done = False
while not done:
    data = asking.recv(1 << 20)
    while len(data) >= 16:
        length, kind = struct.unpack("=IH", data[:6])
        message, data = data[16:length], data[(length + 3) & ~3:]
        if kind == DONE:
            done = True
            break
        if kind == ERROR:
            code = struct.unpack("=i", message[:4])[0]
            raise SystemExit("ctnetlink: error %d" % code)
        entry = attributes(message[4:])
        if ORIGINAL not in entry or PROTOCOL_INFO not in entry:
            continue
        tuple_ = attributes(entry[ORIGINAL])
        addresses = attributes(tuple_.get(ADDRESSES, b""))
        protocol = attributes(tuple_.get(PROTOCOL, b""))
        if (addresses.get(SOURCE) != source
                or protocol.get(PROTOCOL_NUMBER, b"\0")[0] != socket.IPPROTO_TCP
                or struct.unpack("!H", protocol.get(DESTINATION_PORT, b"\0\0"))[0] != port):
            continue
        tcp = attributes(attributes(entry[PROTOCOL_INFO]).get(TCP_INFO, b""))
        if tcp.get(TCP_STATE, b"\0")[0] == ESTABLISHED:
            established += 1
print("established: %d" % established)
