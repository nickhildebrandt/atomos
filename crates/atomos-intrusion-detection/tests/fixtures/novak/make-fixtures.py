#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Suricata 8.0.9's joins of Novak's fragment pattern, made by running it.

What it makes: suricata-8.0.9.txt beside this file -- for each defragmentation
policy word Suricata's `host-os-policy` accepts, the payload the real Suricata
8.0.9 joined from Novak's seventeen overlapping fragments, in IPv4 and in IPv6,
and whether it said an overlap. The lines, ASCII and sorted:

    # five comment lines: what the file is and how it was made
    fragment <n> <offset in bytes> <length in bytes> <more: 1 or 0>
    joined <word> <ipv4|ipv6> <u1> ... <u24>
    overlap <word> <ipv4|ipv6> <yes|no>

the fragment lines in the order sent, then the joined and the overlap lines by
word, then version. Every byte of fragment n's data is the byte value n, so
each 8-byte unit of a joined payload is named by the fragment whose bytes it
holds. The run fails rather than write a file whose comments it did not find
true: a joined payload of mixed units or other than 192 bytes, a word refused
but `first` and `last`, an overlap count other than 8.

Where it runs: as root on a throwaway Debian 13 machine (for instance Debian's
generic cloud image, started for this run alone and discarded after it), never
on a workstation or a build machine: it installs packages and builds and
installs Suricata under /opt. It refuses to start unless it is root on
Debian 13. The fixture it writes is then copied off the machine.

What it downloads, and how each is verified:
  - Debian's build dependencies by apt (Debian's signed archive);
  - suricata-8.0.9.tar.gz and its .sig from
    https://www.openinfosecfoundation.org/download/: its SHA-256 must be
    SURICATA_SHA256 below, and gpg must report a good signature (GOODSIG and
    VALIDSIG) by OISF's key, fingerprint
    B36F DAF2 607E 10E8 FFA8 9E5E 2BA9 C98C CDF1 E93A, fetched by that
    fingerprint from keys.openpgp.org (keyserver.ubuntu.com if that fails).

How to run it, on that machine, from any directory holding this file:

    python3 -I make-fixtures.py [--work DIR]

It writes suricata-8.0.9.txt beside itself and says its SHA-256; the pcaps
and every run (configuration, rules, eve.json, Suricata's output) stay in the
work directory (default /root/novak-work).

How Suricata is run: offline, `suricata -c <cfg> -S <rules> -r <pcap> -k none
--runmode single -l <dir>`, once per word and version, the word mapped in
`host-os-policy` on the destination address alone (192.0.2.2, 2001:db8::2).
The rule `alert ip any any -> any any` (and one with `ip_proto:253`) alerts on
every packet; eve's alert output carries the packet (base64). The joined
datagram is the alert whose `pkt_src` is "defrag" -- the original fragments
are "wire/pcap" -- and its packet is checked to be no fragment (More
Fragments clear, offset 0, no IPv6 Fragment header). The overlap is eve's
anomaly `decoder.ipv4.frag_overlap` / `decoder.ipv6.frag_overlap` and the
stats counter `decoder.event.<version>.frag_overlap`.

The pcaps: Ethernet (02:00:00:00:00:01 -> 02:00:00:00:00:02), one datagram,
192.0.2.1 -> 192.0.2.2 (valid header checksums) and 2001:db8::1 ->
2001:db8::2 (a Fragment extension header), IP protocol 253 (RFC 3692's
experimental, so that no transport decoder reads the payload), the fragments
1 ms apart.

No line of Suricata's source or tests is read: the release is built by its
own `./configure && make`; only its documentation and its default
suricata.yaml were read for `host-os-policy` and `defrag`.
"""

import argparse
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import time

# atomos's record of Novak's pattern (Judy Novak, "Target-Based Fragmentation
# Reassembly", Sourcefire, 2005), not yet checked against the paper: for each
# fragment n = 1 to 17 in the order sent, its offset and its length in bytes.
# Every fragment but the last sent says more follow; that one ends the datagram
# at 192.
PATTERN = [
    (0, 24),
    (32, 16),
    (48, 24),
    (80, 8),
    (104, 16),
    (120, 24),
    (144, 16),
    (160, 16),
    (176, 8),
    (8, 32),
    (48, 24),
    (72, 24),
    (96, 24),
    (128, 8),
    (152, 8),
    (160, 8),
    (176, 16),
]

SURICATA = "8.0.9"
SURICATA_SHA256 = "fcf4f12278cce0670633b91c9dd87b73d1939cdc86a08572e0f7632d56dcf518"
OISF_FINGERPRINT = "B36FDAF2607E10E8FFA89E5E2BA9C98CCDF1E93A"
BLESSED = "2026-12-31"
"""The day of the run the fixture was first made by; its comments name it."""

# The words host-os-policy is asked for; `first` and `last` are refused by
# Suricata 8.0.9, and the run fails if any other is.
WORDS = ["first", "last", "bsd", "bsd-right", "linux", "old-linux", "windows",
         "windows2k3", "vista", "solaris", "old-solaris", "hpux10", "hpux11",
         "irix", "macos"]
REFUSED = {"first", "last"}
OVERLAPS = 8
"""How many overlaps Suricata says in each run: fragments 10 to 17 each lay over held bytes."""

FAMILIES = ["ipv4", "ipv6"]
HEADER = [
    f"# Suricata {SURICATA} (OISF's signed release, sha256 {SURICATA_SHA256}) run offline (-r, -k none, "
    f"--runmode single) on Novak's pattern, built in a Debian 13 guest on {BLESSED}.",
    "# Pattern as recorded by atomos from Novak 2005; the paper not read in this lane. IPv4 and IPv6 "
    "(Fragment header), IP protocol 253, 192.0.2.1 -> 192.0.2.2 and 2001:db8::1 -> 2001:db8::2.",
    "# Each policy word set in host-os-policy on the destination address alone; the joined datagram read "
    "from eve alert \"packet\" (base64) of the alert whose pkt_src is \"defrag\" (MF 0, offset 0, no Fragment "
    "header).",
    f"# Overlap: eve anomaly decoder.ipv4/ipv6.frag_overlap and stats decoder.event.*.frag_overlap "
    f"({OVERLAPS} in every run). Words refused by Suricata {SURICATA}: {', '.join(sorted(REFUSED))}.",
    "# No line of Suricata's source or tests was read.",
]
FIXTURE = "suricata-8.0.9.txt"

# ---------------------------------------------------------------- the pcaps

PROTOCOL = 253
MAC_DST = bytes.fromhex("020000000002")
MAC_SRC = bytes.fromhex("020000000001")
V4_SRC, V4_DST = bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])
V6_SRC = bytes.fromhex("20010db8000000000000000000000001")
V6_DST = bytes.fromhex("20010db8000000000000000000000002")
V4_ID = 0x4E4F
V6_ID = 0x4E4F5641


def fragments():
    """(n, offset, length, more, data) of each fragment in the order sent."""
    for n, (offset, length) in enumerate(PATTERN, 1):
        assert offset % 8 == 0
        yield n, offset, length, int(n < len(PATTERN)), bytes([n]) * length


def checksum(header):
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def frame_v4(offset, more, data):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), V4_ID,
                         more << 13 | offset // 8, 64, PROTOCOL, 0, V4_SRC, V4_DST)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    assert checksum(header) == 0
    return MAC_DST + MAC_SRC + b"\x08\x00" + header + data


def frame_v6(offset, more, data):
    fragment = struct.pack("!BBHI", PROTOCOL, 0, (offset // 8) << 3 | more, V6_ID)
    header = struct.pack("!IHBB16s16s", 6 << 28, len(fragment) + len(data), 44, 64, V6_SRC, V6_DST)
    return MAC_DST + MAC_SRC + b"\x86\xdd" + header + fragment + data


def write_pcap(path, frames):
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(frames):
            out.write(struct.pack("<IIII", 1700000000, 1000 * index, len(frame), len(frame)))
            out.write(frame)


# ---------------------------------------------------------------- Suricata's runs

RULES = """alert ip any any -> any any (msg:"novak ip"; sid:1000001; rev:1;)
alert ip any any -> any any (msg:"novak ip_proto 253"; ip_proto:253; sid:1000002; rev:1;)
"""


def config(directory, word):
    return f"""%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.0.2.0/24,2001:db8::/32]"
    EXTERNAL_NET: "any"
  port-groups:
    HTTP_PORTS: "80"
default-log-dir: {directory}
default-rule-path: {directory}
rule-files:
  - novak.rules
stats:
  enabled: yes
  interval: 1
  decoder-events: true
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            payload: yes
            packet: yes
            metadata: yes
        - anomaly:
            enabled: yes
            types:
              decode: yes
              stream: yes
              applayer: yes
            packethdr: yes
        - stats:
            totals: yes
            threads: no
            deltas: no
logging:
  default-log-level: info
  outputs:
    - console:
        enabled: yes
    - file:
        enabled: yes
        level: info
        filename: suricata.log
defrag:
  memcap: 32mb
  hash-size: 65536
  trackers: 65535
  max-frags: 65535
  prealloc: yes
  timeout: 60
host-os-policy:
  {word}: ["192.0.2.2", "2001:db8::2"]
"""


def parse_packet(packet, linktype):
    """The IP layer of an Ethernet frame: (is a fragment, IP payload)."""
    if linktype != 1:
        raise SystemExit(f"a packet of link type {linktype}, not Ethernet")
    ethertype = struct.unpack("!H", packet[12:14])[0]
    ip = packet[14:]
    if ethertype == 0x0800:
        length = struct.unpack("!H", ip[2:4])[0]
        field = struct.unpack("!H", ip[6:8])[0]
        return bool(field & 0x3FFF), ip[(ip[0] & 15) * 4:length]
    if ethertype == 0x86DD:
        length = struct.unpack("!H", ip[4:6])[0]
        following, place, fragment = ip[6], 40, False
        while following in (0, 43, 44, 51, 60):
            if following == 44:
                fragment = True
                following, place = ip[place], place + 8
            elif following == 51:
                following, place = ip[place], place + (ip[place + 1] + 2) * 4
            else:
                following, place = ip[place], place + (ip[place + 1] + 1) * 8
        return fragment, ip[place:40 + length]
    raise SystemExit(f"a packet of ethertype {ethertype:#x}")


def units(payload):
    if len(payload) != 192:
        raise SystemExit(f"a joined payload of {len(payload)} bytes, not 192")
    out = []
    for place in range(0, len(payload), 8):
        unit = payload[place:place + 8]
        if len(set(unit)) != 1:
            raise SystemExit(f"a joined unit of mixed bytes at {place}: {unit.hex()}")
        out.append(unit[0])
    return out


def read_run(directory):
    """(units of the one joined payload, overlap anomalies, overlap counter)"""
    joined, anomalies, stats = set(), 0, None
    with open(os.path.join(directory, "eve.json")) as eve:
        for line in eve:
            event = json.loads(line)
            kind = event["event_type"]
            if kind == "alert" and event.get("pkt_src") == "defrag":
                fragment, payload = parse_packet(base64.b64decode(event["packet"]),
                                                 event["packet_info"]["linktype"])
                if fragment:
                    raise SystemExit(f"{directory}: a defrag packet that is a fragment")
                joined.add(bytes(payload))
            elif kind == "anomaly" and event["anomaly"].get("event", "").endswith(".frag_overlap"):
                anomalies += 1
            elif kind == "stats":
                stats = event["stats"]
    if len(joined) != 1:
        raise SystemExit(f"{directory}: {len(joined)} joined payloads, not one")
    counters = stats["decoder"]["event"]
    counter = sum(counters[family].get("frag_overlap", 0) for family in FAMILIES)
    return units(next(iter(joined))), anomalies, counter


def run_policies(out):
    """Crafts the pcaps, runs Suricata once per word and version, returns the fixture's text."""
    suricata = f"/opt/suricata-{SURICATA}/bin/suricata"
    os.makedirs(out, exist_ok=True)
    frames = {"ipv4": frame_v4, "ipv6": frame_v6}
    for family, frame in frames.items():
        write_pcap(os.path.join(out, f"novak-{family}.pcap"),
                   [frame(offset, more, data) for _, offset, _, more, data in fragments()])
    joined, overlap, refused = {}, {}, set()
    for word in WORDS:
        for family in FAMILIES:
            directory = os.path.join(out, "runs", f"{word}-{family}")
            os.makedirs(directory)
            with open(os.path.join(directory, "novak.rules"), "w") as rules:
                rules.write(RULES)
            with open(os.path.join(directory, "cfg.yaml"), "w") as cfg:
                cfg.write(config(directory, word))
            command = [suricata, "-c", os.path.join(directory, "cfg.yaml"),
                       "-S", os.path.join(directory, "novak.rules"),
                       "-r", os.path.join(out, f"novak-{family}.pcap"),
                       "-k", "none", "--runmode", "single", "-l", directory]
            with open(os.path.join(directory, "cmd.txt"), "w") as said:
                said.write(" ".join(command) + "\n")
            run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            with open(os.path.join(directory, "stdout.txt"), "wb") as said:
                said.write(run.stdout)
            print(f"{word} {family}: exit {run.returncode}", flush=True)
            if run.returncode != 0:
                if f'with policy "{word}"'.encode() not in run.stdout:
                    raise SystemExit(f"{word} {family}: exit {run.returncode}, no refusal of the word")
                refused.add(word)
                continue
            units_, anomalies, counter = read_run(directory)
            if anomalies != OVERLAPS or counter != OVERLAPS:
                raise SystemExit(f"{word} {family}: {anomalies} overlap events, counter {counter}")
            joined[(word, family)] = units_
            overlap[(word, family)] = "yes"
    if refused != REFUSED:
        raise SystemExit(f"words refused: {sorted(refused)}, not {sorted(REFUSED)}")
    lines = list(HEADER)
    lines += [f"fragment {n} {offset} {length} {more}" for n, offset, length, more, _ in fragments()]
    accepted = sorted({word for word, _ in joined})
    lines += [f"joined {word} {family} {' '.join(map(str, joined[(word, family)]))}"
              for word in accepted for family in FAMILIES]
    lines += [f"overlap {word} {family} {overlap[(word, family)]}" for word in accepted for family in FAMILIES]
    return "\n".join(lines) + "\n"


PROVISION = r"""
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -y -q build-essential pkg-config libpcap-dev libpcre2-dev libyaml-dev \
  libjansson-dev zlib1g-dev libcap-ng-dev liblz4-dev libmagic-dev rustc cargo cbindgen \
  gnupg dirmngr curl python3 xz-utils >/dev/null
dpkg-query -W rustc cargo cbindgen gcc libpcap0.8t64 || true
"""

BUILD = r"""
set -euo pipefail
v=@VERSION@
fingerprint=@FINGERPRINT@
mkdir -p /root/src && cd /root/src
curl -fsSLO https://www.openinfosecfoundation.org/download/suricata-$v.tar.gz
curl -fsSLO https://www.openinfosecfoundation.org/download/suricata-$v.tar.gz.sig
echo "@SHA256@  suricata-$v.tar.gz" | sha256sum -c
for server in hkps://keys.openpgp.org hkps://keyserver.ubuntu.com; do
  timeout 120 gpg --batch --keyserver "$server" --recv-keys $fingerprint && break
done
gpg --batch --status-fd 1 --verify suricata-$v.tar.gz.sig suricata-$v.tar.gz > verify.txt 2>&1 || true
cat verify.txt
grep -q "^\[GNUPG:\] GOODSIG " verify.txt
grep -q "^\[GNUPG:\] VALIDSIG .* $fingerprint\$" verify.txt
echo "signature good, by $fingerprint"
tar -xzf suricata-$v.tar.gz
cd suricata-$v
./configure --prefix=/opt/suricata-$v --sysconfdir=/opt/suricata-$v/etc --localstatedir=/var \
  --disable-gccmarch-native > configure.txt 2>&1 || { tail -60 configure.txt; exit 1; }
sed -n '/^Suricata Configuration:/,$p' configure.txt
make -j"$(nproc)" > make.txt 2>&1 || { tail -80 make.txt; exit 1; }
make install > install.txt 2>&1 || { tail -40 install.txt; exit 1; }
/opt/suricata-$v/bin/suricata -V
"""


# ---------------------------------------------------------------- the machine


def log(*words):
    print(time.strftime("%H:%M:%S"), *words, flush=True)


def shell(script, timeout):
    """`script` run by bash; its failure ends the run."""
    log("$", script.strip().replace("\n", " ; ")[:300])
    done = subprocess.run(["bash", "-c", script], timeout=timeout)
    if done.returncode != 0:
        raise SystemExit(f"the step failed with exit {done.returncode}")


def debian_13():
    try:
        with open("/etc/os-release") as release:
            fields = dict(line.rstrip("\n").split("=", 1) for line in release if "=" in line)
    except OSError:
        return False
    return fields.get("ID") == "debian" and fields.get("VERSION_ID", "").strip('"') == "13"


def main():
    parser = argparse.ArgumentParser(description="Suricata 8.0.9's joins of Novak's fragment pattern.")
    parser.add_argument("--work", default="/root/novak-work",
                        help="the directory of the pcaps and the runs")
    arguments = parser.parse_args()
    if os.geteuid() != 0 or not debian_13():
        raise SystemExit("make-fixtures.py runs as root on a throwaway Debian 13 machine alone")
    shell(PROVISION, timeout=2400)
    shell(BUILD.replace("@VERSION@", SURICATA).replace("@SHA256@", SURICATA_SHA256)
          .replace("@FINGERPRINT@", OISF_FINGERPRINT), timeout=5400)
    text = run_policies(arguments.work).encode("ascii")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), FIXTURE)
    with open(path, "wb") as fixture:
        fixture.write(text)
    log(f"wrote {path}: {len(text)} bytes, sha256 {hashlib.sha256(text).hexdigest()}")


main()
