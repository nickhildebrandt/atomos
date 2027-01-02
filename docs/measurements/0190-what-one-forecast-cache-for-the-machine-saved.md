# 0190 -- What one forecast cache for the machine saved

**Date:** 2026-12-22
**Question:** Decision 0206 first kept one cache of weather forecasts for
the whole machine, so that a second person looking at a place another had
looked at within the forecast's lifetime was answered from the cache. The
amendment of 2026-12-22 gives that up for privacy: each person's forecasts
are that person's own, and each request to MET goes on a connection of its
own. What did the shared cache save -- in requests to MET Norway, in bytes,
and in the time the second person waits -- and what does a connection of
its own for each request cost?
**Answer:** **One request of about 7 KB per further person, place and
forecast lifetime (5 to 32 minutes, MET's), and about a seventh of a
second of the second person's first look.** Answered from the cache, a
`Forecast` took a median of 1.18 and 1.74 ms end to end in
the two series (200 calls each, 1.00 to 6.22 ms); fetched from
MET it took a median of 134.2 ms (92.6 to 183.3 ms) with the
first agent, which may keep a connection for the next request, and
143.7 ms (92.3 to 266.3 ms) with the agent that keeps none --
from an Azure VM in Sweden, ten cells each. The two medians differ by
9.5 ms, within each series' spread: a connection of its own for
each request costs nothing measurable here. MET's answer was 6,845 bytes
gzipped (Oslo's cell). On a machine of one person nothing changes; with N
people looking at one place, MET is asked N times a lifetime instead of
once.

---

## Input and hardware

- **Machine:** atomos-build13, an Azure Spot VM (64 vCPU AMD EPYC 9V45,
  251 GiB, Debian 13, kernel 6.12.122+deb13-cloud-amd64, systemd 257.13),
  in the build pool, with other gates running beside. A desktop at home
  reaches MET over a longer path; its misses take longer and its hits the
  same, so the saving per miss there is larger than here and of the same
  kind.
- **Program:** release builds of `atomos-forecasts` from this block's
  tree (`target/release/atomos-forecasts`, built as the effect stage
  builds them, on the VM), with the per-person cache. Series A: the agent
  as decision 0206 first configured it (ureq's pool of idle connections,
  its default). Series B: the agent with `max_idle_connections(0)`, as
  amended.
- **MET:** the live `locationforecast/2.0/complete`, ten cells a series
  and twenty cells in all, each asked once -- a first request each, so
  that no cell was asked again before its `Expires` -- on 2026-12-22 at
  about 07:00 (A) and 07:25 CET (B). Lifetimes MET gave: 316 to 1,886 s
  (A) and 1,126 to 1,914 s (B).

## Method

The program ran under `systemd-socket-activate` with a cache directory of
its own, and a client on its socket timed each call from `connect` to the
reply's last byte (Python's `perf_counter`). After one `Held` that started
the service, for each cell: one `Forecast` (a miss, fetched from MET), then
twenty `Forecast`s and twenty `Held`s answered from what was held, then 3 s
of pause. A hit for one person costs what a hit on the shared cache cost a
second person: the same file read and the same reply.

On atomos-build13, from the root of the block's tree, with the script
below laid as `${TMPDIR:-/tmp}/weathercache-measure/measure.py` and
`/srv/work/vartmp` its scratch:

```
nice -n 19 timeout 240 \
  python3 -I "${TMPDIR:-/tmp}/weathercache-measure/measure.py" \
  target/release/atomos-forecasts /srv/work/vartmp
curl -s -o /dev/null -H "Accept-Encoding: gzip" \
  -A "atomos-forecasts/measurement +https://atomos.ts13.de" \
  -w "%{http_code} %{size_download} %{time_connect} %{time_appconnect} %{time_total}\n" \
  "https://api.met.no/weatherapi/locationforecast/2.0/complete?lat=59.92&lon=10.76"
```

`measure.py` as run for series B; series A ran the same with the cells
Oslo (59.91, 10.75), Berlin (52.52, 13.40), Paris (48.86, 2.35), London
(51.51, -0.13), Madrid (40.42, -3.70), Rome (41.90, 12.50), Copenhagen
(55.68, 12.57), Stockholm (59.33, 18.07), Helsinki (60.17, 24.94) and
Budapest (47.50, 19.04). Its last line failed in both runs on the socket
`systemd-socket-activate` leaves (`Directory not empty`), after every
number was printed; the directory was removed by hand by its exact name.
What the two series printed, series A's with the `curl` line after it,
lies beside this record byte for byte as it was captured:
[weathercache-measure-a.json](0190-what-one-forecast-cache-for-the-machine-saved/weathercache-measure-a.json)
and
[weathercache-measure-b.json](0190-what-one-forecast-cache-for-the-machine-saved/weathercache-measure-b.json).

```python
"""Measurement 0190: a request to MET against an answer from the cache.

Runs atomos-forecasts (the release program) under systemd-socket-activate
with a cache directory of its own, and times each call end to end from a
client on its socket: for each of ten cells one Forecast that is a miss
(fetched from MET Norway), then twenty Forecasts and twenty Helds answered
from what is held. Prints every number as JSON.
"""
import json, os, socket, statistics, subprocess, sys, tempfile, time

binary, scratch = sys.argv[1], sys.argv[2]
work = tempfile.mkdtemp(prefix="wc-measure-", dir=scratch)
cache = os.path.join(work, "cache")
os.mkdir(cache, 0o700)
sock = os.path.join(work, "sock")
service = subprocess.Popen(
    ["systemd-socket-activate", "-l", sock, "-E", "CACHE_DIRECTORY=" + cache, binary],
    stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, "journal.txt"), "wb"))
for _ in range(100):
    if os.path.exists(sock):
        break
    time.sleep(0.05)

def call(method, latitude, longitude):
    started = time.perf_counter()
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(sock)
    client.sendall(json.dumps({"method": "de.ts13.atomos.Forecasts." + method,
                               "parameters": {"latitude": latitude, "longitude": longitude}}).encode() + b"\0")
    reply = b""
    while not reply.endswith(b"\0"):
        chunk = client.recv(1 << 20)
        if not chunk:
            break
        reply += chunk
    client.close()
    elapsed = (time.perf_counter() - started) * 1000
    answer = json.loads(reply[:-1])
    return elapsed, answer.get("error"), len(reply)

cells = [(53.55, 9.99), (48.14, 11.58), (48.21, 16.37), (50.08, 14.44), (52.23, 21.01),
         (52.37, 4.90), (50.85, 4.35), (47.38, 8.54), (38.72, -9.14), (53.35, -6.26)]
result = {"start": call("Held", *cells[0]), "cells": []}
for latitude, longitude in cells:
    miss = call("Forecast", latitude, longitude)
    hits = [call("Forecast", latitude, longitude) for _ in range(20)]
    helds = [call("Held", latitude, longitude) for _ in range(20)]
    result["cells"].append({"cell": [latitude, longitude], "miss": miss,
                            "hits": [hit[0] for hit in hits], "hit_errors": [hit[1] for hit in hits if hit[1]],
                            "helds": [held[0] for held in helds], "reply_bytes": miss[2]})
    time.sleep(3)
service.terminate()
service.wait(timeout=30)
misses = [entry["miss"][0] for entry in result["cells"]]
hits = [hit for entry in result["cells"] for hit in entry["hits"]]
helds = [held for entry in result["cells"] for held in entry["helds"]]
result["summary"] = {
    "miss_median_ms": statistics.median(misses), "miss_min_ms": min(misses), "miss_max_ms": max(misses),
    "hit_median_ms": statistics.median(hits), "hit_min_ms": min(hits), "hit_max_ms": max(hits),
    "held_median_ms": statistics.median(helds),
    "miss_errors": [entry["miss"][1] for entry in result["cells"] if entry["miss"][1]],
}
result["journal"] = open(os.path.join(work, "journal.txt"), errors="replace").read()
print(json.dumps(result))
for name in ("journal.txt",):
    os.remove(os.path.join(work, name))
subprocess.run(["rm", "-rf", "--", cache], check=False)
os.rmdir(work)
```

## Raw numbers

Series A, the agent with its pool:

| Cell | Miss, ms | Hit, median ms | Hits, ms | `Held`, median ms | Reply, bytes |
| --- | --- | --- | --- | --- | --- |
| Oslo (59.91, 10.75) | 183.3 | 1.35 | 1.28 to 1.46 | 1.34 | 60420 |
| Berlin (52.52, 13.40) | 97.3 | 1.14 | 1.10 to 1.25 | 1.06 | 39255 |
| Paris (48.86, 2.35) | 138.9 | 1.14 | 1.05 to 1.20 | 1.08 | 40054 |
| London (51.51, -0.13) | 135.7 | 1.15 | 1.07 to 1.23 | 1.06 | 40183 |
| Madrid (40.42, -3.70) | 141.6 | 1.13 | 1.00 to 1.24 | 1.10 | 40343 |
| Rome (41.90, 12.50) | 137.7 | 1.15 | 1.09 to 1.29 | 1.04 | 40235 |
| Copenhagen (55.68, 12.57) | 132.7 | 1.37 | 1.26 to 1.63 | 1.34 | 60202 |
| Stockholm (59.33, 18.07) | 92.6 | 1.32 | 1.14 to 1.59 | 1.13 | 59848 |
| Helsinki (60.17, 24.94) | 95.5 | 1.40 | 1.34 to 1.54 | 1.31 | 59958 |
| Budapest (47.50, 19.04) | 100.8 | 1.15 | 1.05 to 1.34 | 1.05 | 39555 |

Series B, a connection of its own for each request:

| Cell | Miss, ms | Hit, median ms | Hits, ms | `Held`, median ms | Reply, bytes |
| --- | --- | --- | --- | --- | --- |
| Hamburg (53.55, 9.99) | 200.8 | 1.65 | 1.38 to 2.15 | 1.59 | 60143 |
| Munich (48.14, 11.58) | 152.9 | 3.51 | 1.64 to 6.18 | 1.93 | 39192 |
| Vienna (48.21, 16.37) | 139.8 | 1.81 | 1.60 to 2.06 | 1.35 | 39626 |
| Prague (50.08, 14.44) | 92.3 | 1.89 | 1.28 to 2.38 | 1.55 | 39242 |
| Warsaw (52.23, 21.01) | 159.8 | 2.05 | 1.45 to 6.22 | 1.74 | 39151 |
| Amsterdam (52.37, 4.90) | 137.3 | 1.60 | 1.08 to 1.87 | 1.77 | 39376 |
| Brussels (50.85, 4.35) | 143.3 | 1.92 | 1.30 to 2.60 | 1.87 | 39481 |
| Zurich (47.38, 8.54) | 144.1 | 1.32 | 1.12 to 1.82 | 1.21 | 39707 |
| Lisbon (38.72, -9.14) | 137.6 | 1.85 | 1.36 to 2.39 | 1.52 | 40141 |
| Dublin (53.35, -6.26) | 266.3 | 1.32 | 1.01 to 1.91 | 1.52 | 40176 |

The service's start, answering the first `Held` (`NotHeld`): 2.19 ms (A),
4.43 ms (B). `curl` of Oslo's cell: `200 6845 0.030073 0.062224
0.091021` -- 6,845 bytes gzipped, the TCP connection after 30 ms, TLS
after 62 ms, the answer complete after 91 ms. The service's journal said
ten times a series "MET answered 200, a forecast current for ... s", and
nothing else. The reply to the client is the whole forecast, 39 to 60 KB.

## Conclusion

- A further person's first look at a place another person looked at
  within the forecast's lifetime now costs a request to MET: here about
  144 ms (median) against about 1.7 ms from the cache, about a seventh of a
  second more, and about 7 KB on the network. Every look after it within
  the lifetime is a hit on the person's own cache, as fast as before.
- The saving the shared cache gave was that, once per further person,
  place and lifetime: on a desktop of two or three people, a handful of
  requests an hour at most. Decision 0206's amendment gives it up for the
  privacy of what each person looks at.
- Keeping no connection for the next request, which closes the way a
  warm connection could tell that someone had just asked, costs nothing
  that these series can tell apart. Each of series B's misses is a full
  handshake: atomos's TLS client resumes no session (atomos-cryptography's
  `a_client_of_atomos_s_never_resumes_the_session_a_server_gave_it`), so
  that no ticket links one request to another and no resumption makes a
  request faster; turning resumption off costs nothing, as it was never
  on. One way remains, the machine's resolver: its cache of `api.met.no`
  answers sooner within the record's lifetime after any request, which
  tells only that MET was asked for some forecast, never for which place
  (decision 0206).
- MET's terms ask for caching per client and for respecting `Expires`;
  both still hold per person, and the machine's bound of 60 requests an
  hour, now counted per person and cell, holds the total.
