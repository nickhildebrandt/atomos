# SPDX-License-Identifier: Apache-2.0
#
# Valid WireGuard handshake initiations (the whitepaper's section 5.4.2),
# from peers whose keys the machine knows, faster than one kernel peer
# would ever send them -- each one the machine's WireGuard answers with a
# handshake response:
#
#   initiate.py <source> <target> <port> <responder-public-key-file>
#               <count> <seconds> <initiator-private-key-file>...
#
# sends <count> initiations from a UDP socket bound to <source> to
# <target>'s <port>, spread evenly over <seconds> (0: as fast as it can),
# taking the initiator keys in turn. Each key file holds one key in base64
# as `wg genkey` writes it, the responder's as `wg pubkey` writes it.
#
# Linux takes at most one initiation of a peer every 20 ms
# (INITIATIONS_PER_SECOND, 50, in drivers/net/wireguard/noise.c) and drops
# the others unanswered, so with K keys at most 50 * K a second are
# answered; the caller picks K and the rate. Sent at exactly 50 a second
# a key, about one in twenty still goes unanswered: the kernel reads its
# coarse clock, by which some arrive a tick early. A machine under load (its
# queue of handshakes long) answers with a cookie instead, which this does
# not follow.
#
# Prints `sent: <count> in <seconds>`, how long the sending took, and
# `answered: <n>`, the handshake responses to its initiations received on
# its socket until a second after the last was sent.
#
# With FORGED set, the socket is transparent (IP_TRANSPARENT) before it is
# bound, so that <source> need not be the namespace's own address.
import base64
import hashlib
import hmac
import os
import select
import socket
import struct
import sys
import time

# X25519 (RFC 7748, section 5): the Montgomery ladder over 2^255 - 19.
P = 2**255 - 19


def x25519(scalar, point):
    k = bytearray(scalar)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a % P, c * b % P
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public(private):
    return x25519(private, (9).to_bytes(32, "little"))


# ChaCha20 and Poly1305, and the AEAD of the two (RFC 8439, sections 2.3,
# 2.5 and 2.8).
def chacha20_block(key, counter, nonce):
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key),
             counter, *struct.unpack("<3I", nonce)]
    x = state[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & 0xFFFFFFFF
            x[d] ^= x[a]
            x[d] = ((x[d] << 16) | (x[d] >> 16)) & 0xFFFFFFFF
            x[c] = (x[c] + x[d]) & 0xFFFFFFFF
            x[b] ^= x[c]
            x[b] = ((x[b] << 12) | (x[b] >> 20)) & 0xFFFFFFFF
            x[a] = (x[a] + x[b]) & 0xFFFFFFFF
            x[d] ^= x[a]
            x[d] = ((x[d] << 8) | (x[d] >> 24)) & 0xFFFFFFFF
            x[c] = (x[c] + x[d]) & 0xFFFFFFFF
            x[b] ^= x[c]
            x[b] = ((x[b] << 7) | (x[b] >> 25)) & 0xFFFFFFFF
    return struct.pack("<16I", *((x[i] + state[i]) & 0xFFFFFFFF for i in range(16)))


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    accumulator = 0
    for i in range(0, len(message), 16):
        block = int.from_bytes(message[i:i + 16] + b"\x01", "little")
        accumulator = (accumulator + block) * r % (2**130 - 5)
    return ((accumulator + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def seal(key, nonce, plaintext, data):
    stream = b"".join(chacha20_block(key, 1 + i, nonce) for i in range((len(plaintext) + 63) // 64))
    sealed = bytes(p ^ k for p, k in zip(plaintext, stream))
    padded = data + bytes(-len(data) % 16) + sealed + bytes(-len(sealed) % 16)
    lengths = struct.pack("<QQ", len(data), len(sealed))
    return sealed + poly1305(chacha20_block(key, 0, nonce)[:32], padded + lengths)


# WireGuard's hash, MAC and key derivation (the whitepaper, section 5.4).
def blake(data):
    return hashlib.blake2s(data).digest()


def kdf(key, data, n):
    secret = hmac.digest(key, data, "blake2s")
    outputs, previous = [], b""
    for i in range(1, n + 1):
        previous = hmac.digest(secret, previous + bytes([i]), "blake2s")
        outputs.append(previous)
    return outputs


def key(path):
    with open(path) as f:
        decoded = base64.b64decode(f.read().strip())
    if len(decoded) != 32:
        raise SystemExit("initiate.py: %s holds no 32-byte key" % path)
    return decoded


source, target, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
responder = key(sys.argv[4])
count, seconds = int(sys.argv[5]), float(sys.argv[6])
if len(sys.argv) < 8:
    raise SystemExit("initiate.py: no initiator key file named")
CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
NONCE = bytes(12)
mac1_key = blake(b"mac1----" + responder)

# What an initiation of one key holds that does not change from one to the
# next: the responder checks no ephemeral key for freshness, so each key
# keeps one, and with it the chaining key, the hash, the sealed static key
# and the key that seals the timestamp are the same every time. Left to
# seal for each initiation is its timestamp; then its mac1.
initiators = []
for path in sys.argv[7:]:
    static = key(path)
    ephemeral = os.urandom(32)
    ephemeral_public = public(ephemeral)
    chaining = blake(CONSTRUCTION)
    hashed = blake(blake(chaining + IDENTIFIER) + responder)
    (chaining,) = kdf(chaining, ephemeral_public, 1)
    hashed = blake(hashed + ephemeral_public)
    chaining, k = kdf(chaining, x25519(ephemeral, responder), 2)
    sealed_static = seal(k, NONCE, public(static), hashed)
    hashed = blake(hashed + sealed_static)
    chaining, k = kdf(chaining, x25519(static, responder), 2)
    # The timestamp last sent with this key, in nanoseconds: the responder
    # takes only one greater than the last it took of the peer.
    initiators.append({"head": ephemeral_public + sealed_static, "key": k, "hash": hashed,
                       "last": 0})

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if "FORGED" in os.environ:
    s.setsockopt(socket.SOL_IP, 19, 1)
s.bind((source, 0))
s.setblocking(False)
first_index = struct.unpack("<I", os.urandom(4))[0]
indices = set()
answered = 0


def drain():
    """Counts the handshake responses waiting on the socket: 92 bytes of
    message type 2 whose receiver index is one this sent."""
    global answered
    while True:
        try:
            data = s.recv(2048)
        except BlockingIOError:
            return
        if len(data) == 92 and data[0] == 2 and struct.unpack("<I", data[8:12])[0] in indices:
            answered += 1


began = time.monotonic()
for sent in range(count):
    wait = began + seconds * sent / count - time.monotonic()
    while wait > 0:
        select.select([s], [], [], wait)
        drain()
        wait = began + seconds * sent / count - time.monotonic()
    initiator = initiators[sent % len(initiators)]
    now = max(time.time_ns(), initiator["last"] + 1)
    initiator["last"] = now
    timestamp = struct.pack(">QI", 0x400000000000000A + now // 10**9, now % 10**9)
    index = (first_index + sent) & 0xFFFFFFFF
    indices.add(index)
    message = (b"\x01\x00\x00\x00" + struct.pack("<I", index) + initiator["head"]
               + seal(initiator["key"], NONCE, timestamp, initiator["hash"]))
    message += hashlib.blake2s(message, key=mac1_key, digest_size=16).digest() + bytes(16)
    while True:
        try:
            s.sendto(message, (target, port))
            break
        except BlockingIOError:
            select.select([], [s], [], 1.0)
    drain()
took = time.monotonic() - began
deadline = time.monotonic() + 1.0
while (left := deadline - time.monotonic()) > 0:
    select.select([s], [], [], left)
    drain()
print("sent: %d in %.4f" % (count, took))
print("answered: %d" % answered)
