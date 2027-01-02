# 0237 -- The compositor's shader cache, and the GPU it draws on

**Date:** 2026-12-23
**Question:** The desktop's compositor said at every start that Mesa
"Failed to create $HOME for shader cache (Permission denied)", `$HOME`
being the person's home, because its unit hides the home
(`ProtectHome=yes`). Would a shader cache of its own make the session's
first frame come sooner, or its first ten seconds smoother -- enough to
give the compositor a directory it writes? And does the unit's
`GALLIUM_DRIVER=softpipe` keep the compositor, or anything it reaches,
from drawing on the GPU?
**Answer:** **A shader cache gains nothing measurable, so none is built and
Mesa's is switched off where it failed.** On the test laptop's Intel GPU
the compositor compiles nine shader programs at its start; with a warm
cache it takes all nine from the cache (`hits = 9, misses = 0`), and yet
its first frame comes no sooner beyond chance: in 14 rounds started in
random order, the median from the unit's start to the first frame was
248.5 ms with a warm cache, 264.1 ms with an empty one, 267.4 ms as
shipped and 257.7 ms with the cache switched off
(`MESA_SHADER_CACHE_DISABLE=true`); no variant differs from the shipped
one beyond chance (permutation tests, p 0.18 to 0.96). The warm cache's
lead of about 20 ms is as much as these 14 starts, whose quartiles lie
70 ms apart, cannot tell from chance -- and it never ran first in a round,
the slowest place. The longest drawing time of the first ten seconds is
the same in every variant (medians 33.5 to 38.9 ms).
**`GALLIUM_DRIVER=softpipe` reaches no GPU's driver**: on the laptop the
compositor draws with iris on `renderD128` while it is set, and Mesa's
source reads it only where it makes a software screen.

- On the desktop the cache would cost a trust boundary: the person's apps
  run as the person's account, the compositor's account, so a directory
  the compositor writes is one they could write, and a shader binary
  planted in it would be run by the compositor's driver. A kiosk's
  compositor runs as an account of its own, so there the case rests on the
  two other reasons alone.
- `/var` is memory on the image: a cache there would be empty at every
  boot, so it could only ever help a compositor started again within one.
- What the unit says now: `MESA_SHADER_CACHE_DISABLE=true` beside
  `GALLIUM_DRIVER=softpipe`, both written once by the session's
  confinement (`atomos_modules::systemd::MESA_ENVIRONMENT`) for every
  compositor that takes its devices from logind -- the desktop's, the
  kiosk's, and the greeter's once it exists -- which refuses a unit that
  says either again, and handed on to the shell's components.

---

## Input and hardware

- **Machine:** the test laptop, an HP EliteBook 650 G10: Intel Core
  i5-1345U (Raptor Lake-U, 12 threads), 31 GiB, Intel Iris Xe (device
  a7a1, i915), panel eDP-1 1920x1080 at 60.038 Hz.
- **Image:** the laptop's desktop round 3, `20261223T0819Z` (slot B, verity
  root `6f790c2e4ac9…`), kernel 6.12 of Debian 13, systemd 257.13, Mesa
  25.0.7. The session's compositor says `draws with Mesa Intel(R) Iris(R)
  Xe Graphics (RPL-U) on /dev/dri/renderD128` at every start, and holds
  `/dev/dri/card0` (logind's) and `renderD128`; its environment holds
  `GALLIUM_DRIVER=softpipe`.
- **The session:** the person's ten apps of the kit, started by the
  person's service manager each time the compositor serves; nobody at the
  laptop (the keyboard's and the touchpad's interrupts unchanged).

## Method

Each run starts the session's unit, waits ten seconds and stops it, as root
on the laptop (`lab.sh` below, in a transient unit of its own). A run's
variant is a drop-in under `/run`, gone at the next start of the machine:

| Variant | The unit's drop-in |
| --- | --- |
| `off` | none: as shipped, Mesa fails to make its cache under the hidden home and goes without |
| `disabled` | `Environment=MESA_SHADER_CACHE_DISABLE=true` |
| `cold` | `CacheDirectory=atomos-shadercache-lab` and `MESA_SHADER_CACHE_DIR` pointing there, the directory removed before the start |
| `warm` | the same, right after `cold`, so the cache holds what `cold` compiled |

`MESA_SHADER_CACHE_SHOW_STATS=true` in the two cache variants has Mesa say
its hits and misses as the compositor stops.

- **The first frame** is the first page flip the kernel completed for the
  compositor: the first `drm:drm_vblank_event_delivered` event with a
  client (`file` not null) after the unit's
  `ExecMainStartTimestampMonotonic`, recorded in a trace instance of its
  own on the `mono` clock, the clock of systemd's timestamp. Nothing of the
  compositor is asked.
- **The longest frame** is the longest drawing time of the run, from the
  compositor's own statistics line, said as it stops: "drawing p99" over
  the run's frames. In the runs that drew fewer than 100 frames it is the
  longest one (to its bucket, about 3 %); the runs where an app animated
  drew 194 to 256, and are left out of that figure, unevenly between the
  variants (below). Which frame it was is not recorded.
- **Three series.** The first (15 rounds) ran `cold`, `warm`, `off` in that
  order each round, the second (12 rounds) `disabled`, `off`. Each showed
  the variant run first in its round slower (`cold` by 34 ms, `disabled` by
  23 ms, p 0.000 and 0.026), though `disabled` and `off` run the same code
  in Mesa but for one failed `mkdir`. The third series (14 rounds) shuffled
  the order every round (`cold` always followed by `warm`); there the first
  position was the slowest whatever ran in it (medians by position 275.8,
  261.6, 244.2 and 264.6 ms), and no variant differed. The third series is
  the answer; the first two are shown for what they are.

```bash
#!/bin/bash
# lab.sh ROUNDS HOLD [VARIANTS|shuffled], as root on the laptop:
#   systemd-run --wait --collect --unit=shadercache-lab -p RuntimeMaxSec=1400 \
#     /srv/work/shadercache-lab/lab.sh 14 10 shuffled
set -u
ROUNDS=${1:-15}
HOLD=${2:-10}
UNIT=atomos-desktop.service
OUT=/srv/work/shadercache-lab/results-$(date +%Y%m%dT%H%M%S)
TR=/sys/kernel/tracing/instances/shadercache
DROP=/run/systemd/system/$UNIT.d
LABDIR=/var/cache/atomos-shadercache-lab
mkdir -p "$OUT" "$DROP"
mkdir "$TR" || exit 1
echo mono >"$TR/trace_clock"
echo 1 >"$TR/events/drm/drm_vblank_event_delivered/enable"
echo 1 >"$TR/tracing_on"
cleanup() {
    rm -f "$DROP/60-shadercache-lab.conf"
    rmdir "$DROP" 2>/dev/null
    systemctl daemon-reload
    echo 0 >"$TR/tracing_on"
    rmdir "$TR"
    rm -rf "$LABDIR"
    systemctl start "$UNIT"
}
trap cleanup EXIT
variant() {
    case $1 in
    off) rm -f "$DROP/60-shadercache-lab.conf" ;;
    disabled) printf '[Service]\nEnvironment=MESA_SHADER_CACHE_DISABLE=true\n' >"$DROP/60-shadercache-lab.conf" ;;
    cold | warm)
        printf '[Service]\nCacheDirectory=atomos-shadercache-lab\nEnvironment=MESA_SHADER_CACHE_DIR=%s MESA_SHADER_CACHE_SHOW_STATS=true\n' "$LABDIR" >"$DROP/60-shadercache-lab.conf"
        [ "$1" = cold ] && rm -rf "$LABDIR"
        ;;
    esac
    systemctl daemon-reload
}
run() {
    local name=$1 i=$2
    variant "$name"
    echo >"$TR/trace"
    systemctl start "$UNIT"
    local start pid
    start=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$UNIT")
    pid=$(systemctl show -p MainPID --value "$UNIT")
    sleep "$HOLD"
    systemctl stop "$UNIT"
    sleep 1
    cp "$TR/trace" "$OUT/$name-$i.trace"
    journalctl -b "_PID=$pid" -o json --no-pager >"$OUT/$name-$i.journal.json"
    printf '%s\t%s\t%s\n' "$name" "$i" "$start" >>"$OUT/runs.tsv"
    sleep 3
}
systemctl stop "$UNIT"
sleep 3
VARIANTS=${3:-cold warm off}
for i in $(seq 1 "$ROUNDS"); do
    if [ "$VARIANTS" = shuffled ]; then
        order=$(printf '%s\n' off disabled cold | shuf | sed 's/^cold$/cold warm/' | tr '\n' ' ')
    else
        order=$VARIANTS
    fi
    printf '%s\t%s\n' "$i" "$order" >>"$OUT/order.tsv"
    for v in $order; do run "$v" "$i"; done
done
```

The analysis takes each run's first delivered event with a client after its
start, the statistics line and Mesa's cache line from its journal, and
compares each variant with `off` by the Hodges-Lehmann estimate of the
shift and a two-sided permutation test of the difference of medians
(100,000 permutations).

The lab as it ran lies beside this record:
[lab.sh](0237-the-compositor-s-shader-cache/lab.sh), the script above as
it was run, which also wrote each run's invocation and its cache's bytes,
laid at `/srv/work/shadercache-lab/lab.sh` on the laptop;
[analyse.py](0237-the-compositor-s-shader-cache/analyse.py) and
[analyse3.py](0237-the-compositor-s-shader-cache/analyse3.py), each run
over one series' results directory (`python3 -I analyse3.py <directory>`);
and [stats.py](0237-the-compositor-s-shader-cache/stats.py), the first
series' tests.

**Not reproducible:** the runs' outputs -- each run's trace, the
compositor's journal and the runs' table -- were taken on the test laptop,
a person's machine, whose journal names the person, and are not in the
repository; the laptop, with its person's session, is not public either.

## Raw numbers

From the unit's start to the first frame, in milliseconds, each round's
run in its order.

**Third series, shuffled (the answer):**

| Variant | Runs | Median | Quartiles | Min | Max | Against `off` |
| --- | --- | --- | --- | --- | --- | --- |
| `off` | 228 232 263 241 255 273 340 271 253 314 274 309 204 349 | 267.4 | 238.4 to 310.3 | 204.0 | 349.4 | -- |
| `disabled` | 306 245 231 266 261 278 259 342 253 245 237 195 266 257 | 257.7 | 242.9 to 268.8 | 195.5 | 342.0 | -8.1 ms, p 0.38 |
| `cold` | 250 237 264 264 278 263 290 293 279 244 277 219 290 263 | 264.1 | 248.4 to 281.9 | 218.8 | 293.2 | +0.3 ms, p 0.96 |
| `warm` | 259 424 219 197 255 281 246 251 266 273 234 203 191 237 | 248.5 | 215.3 to 267.3 | 190.8 | 423.6 | -21.3 ms, p 0.18 |

The orders, round by round: `cold warm off disabled`, `cold warm disabled
off`, `cold warm disabled off`, `off cold warm disabled`, `cold warm off
disabled`, `disabled off cold warm`, `disabled cold warm off`, `disabled
cold warm off`, `cold warm disabled off`, `off disabled cold warm`, `off
cold warm disabled`, `off disabled cold warm`, `cold warm off disabled`,
`cold warm off disabled`.

**First series, fixed order `cold`, `warm`, `off`:**

| Variant | Runs | Median | Against `off` |
| --- | --- | --- | --- |
| `cold` | 291 303 248 259 245 269 293 371 281 295 257 294 266 299 345 | 290.5 | +33.9 ms, p 0.000 |
| `warm` | 246 234 248 236 280 242 257 243 340 232 234 261 233 334 279 | 245.6 | +5.1 ms, p 0.59 |
| `off` | 235 237 256 246 241 264 289 230 270 225 268 242 225 231 276 | 241.7 | -- |

**Second series, fixed order `disabled`, `off`:**

| Variant | Runs | Median | Against `off` |
| --- | --- | --- | --- |
| `disabled` | 253 334 330 355 240 215 221 226 277 265 229 282 | 258.5 | +23.0 ms, p 0.026 |
| `off` | 248 247 244 263 234 230 222 217 209 231 239 218 | 232.8 | -- |

**The longest drawing time of the first ten seconds** (the runs with fewer
than 100 frames), median: third series `off` 36.36 ms (10 runs), `disabled`
35.84 (14), `cold` 37.38 (12), `warm` 38.92 (9); first series `cold`
37.38, `warm` 33.54, `off` 35.33.

**Mesa's own count:** every `cold` run `disk shader cache: hits = 1,
misses = 8`, every `warm` run `hits = 9, misses = 0`; every `off` run two
lines "Failed to create $HOME for shader cache (Permission
denied)---disabling." (`$HOME` the laptop's person's home, by the person's
name in the journal) -- Mesa makes a cache for each screen of a driver it
opens, so the compositor's start makes two iris screens; which of its five
opens of `renderD128` they stand on was not traced -- and no `disabled`
run says anything of a cache.
The cache directory held 1,318,436 bytes after a `cold` run.

## What Mesa's source says

Mesa 25.0.7, the version the image ships:

- **`GALLIUM_DRIVER`** is read in
  `src/gallium/auxiliary/target-helpers/sw_helper.h`
  (`sw_screen_create_vk`), which makes a software screen -- the first name
  in its list is the variable's, then llvmpipe and softpipe -- and in
  `src/egl/main/eglapi.c`, where a display whose driver failed to
  initialise falls back to zink only while the variable is unset. A
  hardware screen is made by the pipe loader for the driver the render
  node's kernel driver names (`src/loader/loader.c`,
  `loader_get_driver_for_fd`, overridden only by
  `MESA_LOADER_DRIVER_OVERRIDE`), which never reads it. So the variable
  chooses softpipe over llvmpipe where Mesa draws in software, and keeps
  EGL from trying zink after a GPU's driver failed -- and nothing else.
- **The disk cache** (`src/util/disk_cache.c`, `disk_cache_os.c`) is made
  by the drivers that compile for a GPU (iris, radeonsi, nouveau, panfrost
  and others) and by llvmpipe; softpipe makes none, so in the QEMU tests,
  which draw with softpipe, there is no cache either way. Its place is
  `MESA_SHADER_CACHE_DIR`, else `$XDG_CACHE_HOME`, else `$HOME/.cache`;
  `MESA_SHADER_CACHE_DISABLE` turns it off before any path is tried, which
  is why the `disabled` runs say nothing. Its entries carry a CRC-32, which
  finds a damaged entry and drops it, but no authentication: an entry
  written with a valid checksum under the right key is taken as the
  driver's own compiled code.

## Conclusions

- **No shader cache for the compositor.** On a GPU the compositor's nine
  programs compile in less time than the start's own spread: a warm cache
  is not faster beyond chance, the most these runs leave room for is about
  20 ms once per compositor start, and `/var` being memory, only for a
  start after the first of a boot. Against that stands, on the desktop, a
  directory the person's apps could plant code in. The brief's rule --
  measure first, and if it gains nothing worth having, switch it off
  explicitly and stop -- holds.
- **`MESA_SHADER_CACHE_DISABLE=true`** in the session's confinement, beside
  `GALLIUM_DRIVER=softpipe`: the journal no longer says twice at every
  start that the cache failed, and nobody reads that warning as a fault.
  The hardware harness's `renderer` claim holds it there (decision 0263):
  it reads each running compositor's lines of this boot from the journal,
  holds where each says its renderer on a render node and Mesa says
  nothing of a shader cache, fails on any of Mesa's lines about one, and
  leaves a machine drawn by the processor unmet -- answered on one with a
  GPU, never held.
- **`GALLIUM_DRIVER=softpipe` stays where it is**: it is needed where the
  compositor draws in software, under `MemoryDenyWriteExecute`, and reaches
  no GPU's driver. The hardware harness's `gpu` claim holds the compositor
  to the GPU's render engine on the laptop (measurement 0184): it held on
  this image (12,452,804 ns of the render engine over 60 motions).
- **The figures of an image that drew in software are softpipe's.** The
  laptop's images of 2026-12-22 without the render node in the compositor's
  `/dev` drew in software; every latency or frame time taken on them
  (compositortopology's start of 144 ms among them) is softpipe's, and is
  to be taken again on this image or a later one.
- **Not measured here:** another GPU (an AMD's radeonsi compiles with ACO,
  an older Intel with the same compiler as this one), a cache that outlives
  a boot, and the shell's components, whose GTK compiles more programs than
  the compositor -- on a GPU, as measurement 0168 found, the driver's
  compiling is far cheaper than llvmpipe's 50 ms a program.
