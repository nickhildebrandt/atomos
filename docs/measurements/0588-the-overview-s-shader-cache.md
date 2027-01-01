# 0588 -- The overview's shader cache

**Date:** 2026-12-31
**Question:** What do the shaders Mesa compiles at a start of the
overview (`atomos-shell-overview.service`) cost the start, with no cache,
with an empty one and with a warm one? And where could a cache be kept
that no other program of the person's can write? On the test laptop's
r25 the overview's unit said at every start "Failed to create
/home/<person> for shader cache (Permission denied)---disabling", so
today it compiles every shader at every start. The brief overviewshaders
set the bound: under 1.2 times, the cache is turned off by the
compositor's constant; above it, a place of the overview's own is built.
**Answer:** **A start without a cache spends 1.47 times the processor
time of a start that finds its shaders kept** (the ratio of the medians
of 14 rounds; the median of the per-round ratios 1.52, 13 of 14 rounds
above 1, permutation p 0.001). A cold start keeps 4 entries,
1,325,140 bytes, and three starts after it added nothing. A place made
by `DynamicUser=yes` beside the static `User=` is systemd's private
state directory: the person's login and a unit of her own manager are
refused it by its paths. Her login still wrote it through the
overview's `/proc/<pid>/root`, the way into every place the overview
writes. An undumpable shell would close that, but then the compositor,
which reads a part's unit from `/proc/<pid>/cgroup` under
`ProtectProc=invisible`, sees no part and grants none its role.

## Input

The desktop's QEMU machine (`crates/atomos-cli/tests/qemu/desktop_session.rs`,
`a_desktop_machine`), logged in as `ada`. It was built from the train
foldtrainb40's tree (`refs/qa/foldtrainb40-9e30c2afc`), which carries
virgltests (9e30c2afc39): the machine draws with virgl, and GTK in the
shell's parts draws with GL through Mesa's libgallium 25.0.7
(25.0.7-2+deb13u1), not with Cairo as a machine drawn in software does.
The block's own base has no virgl, so the lab ran on that tree in a
helper worktree outside the block. Three lab tests were appended to that
copy of `desktop_session.rs` (`overviewshaders_lab`, `_lab2`, `_lab3`).
They are not in the block's code, but they are written out whole below
(Reproducing it), with the statistics that judged them.

Each start was asked by root, `systemctl restart
atomos-shell-overview.service`, with a drop-in in `/run/systemd/system`
for the variant:

- **shipped**: as the image has it; Mesa refuses the home and goes
  without a cache;
- **cold**: `MESA_SHADER_CACHE_DIR` a directory of the lab's, emptied
  before the start;
- **warm**: the same directory, kept from the start before;
- **disabled**: `MESA_SHADER_CACHE_DISABLE=true`, as the compositor has
  it (measurement 0237).

One cold start came first so that warm had a cache. Then 14 rounds of
the four, their order turned by one place each round and reversed every
second round.

## Hardware

QEMU/KVM guests on atomos-build19 (Azure, Debian 13, with `vgem` for
virgl), run beside other lanes' work: the VM's load was 63 to 80 during
run 1.

## Command lines

`vm-qemu.sh` runs `atomos-overviewshaders-lab-qemu-20261231T174029-4046606`
(run 1), `-20261231T181607-1822552` (run 2) and
`-20261231T182836-2450001` (run 3), each `cargo test -p atomos-cli
--features qemu --test qemu -- --ignored --exact <the lab test>
--nocapture`. In each start, as root:

```
begun=$(sed -n 's/^usage_usec //p' $group/cpu.stat)
sleep 6
used=$(sed -n 's/^usage_usec //p' $group/cpu.stat)
```

with `$group` the unit's control group. Processor time is the unit's
`usage_usec` over the six seconds after the restart; the overview draws
its first picture unseen within them (roadmap M22.738). The cache is
counted by its files' bytes and by its index entries: Mesa 25.0.7 keeps
a multipart database (`mesa_shader_cache_db/partN/mesa_cache.{db,idx}`,
101 files whatever it holds), and an index's entries are its size less
20 bytes, over 28 (no index of 50 left a remainder).

## Reproducing it

The raw readings of run 1 are in
[`0588-the-overview-s-shader-cache/starts.tsv`](0588-the-overview-s-shader-cache/starts.tsv).
There is one row for each start: its round (0 is the cold warm-up start,
left out of every figure), its place in the round, its variant, the
unit's `usage_usec` at the window's end and at the restart's return,
the cache's files the start made new and all of them, whether the
journal said the overview held ready, and the cache lines the unit said.

**The lab tests.** They were appended to `desktop_session.rs` of
`refs/qa/foldtrainb40-9e30c2afc`. They use its `workspace`,
`a_desktop_machine` and the acceptance kit's `pooled::as_root` and
`login::logged_in_as`. Each was run alone, as under Command lines.

Run 1: the four variants, their drop-ins and the order of the rounds.
Each round is turned by one place from the last (the variant at place
`i` of round `r` is the `(i + r) mod 4`th of shipped, cold, warm,
disabled), and every even round is reversed.

```rust

// overviewshaders lab (not for any block): the overview's start on virgl,
// as shipped, with a cache cold, with it warm, and with it disabled.
#[test]
#[ignore = "the lab of block overviewshaders"]
fn overviewshaders_lab() {
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    let port = desktop.port;
    let prepare = "set -e; lab=/var/lib/overviewshaders-lab; mkdir -p $lab/cache; \
                   chown -R ada:ada $lab; chmod 0700 $lab; \
                   mkdir -p /run/systemd/system/atomos-shell-overview.service.d; \
                   cat /run/atomos-drawing/drawing.env 2>&1 | sed 's/^/LAB drawing.env: /'; \
                   echo LAB mesa $(dpkg-query -W -f='${Version}' libgl1-mesa-dri 2>/dev/null || true); \
                   ls /usr/share/vulkan/icd.d 2>&1 | sed 's/^/LAB icd: /'";
    println!("{}", crate::acceptance::pooled::as_root(port, &root, prepare));
    let variants = ["shipped", "cold", "warm", "disabled"];
    // A warm-up start with a cold cache first, so that warm has a cache.
    println!(
        "{}",
        crate::acceptance::pooled::as_root(port, &root, &lab_start("cold", 0))
    );
    for round in 1..=14_usize {
        // A rotation and a reversal by round: every variant in every place.
        let mut order: Vec<&str> = (0..4).map(|i| variants[(i + round) % 4]).collect();
        if round % 2 == 0 {
            order.reverse();
        }
        for variant in order {
            println!(
                "{}",
                crate::acceptance::pooled::as_root(port, &root, &lab_start(variant, round))
            );
        }
    }
    let ending = "lab=/var/lib/overviewshaders-lab; find $lab/cache -type f | head -50 | sed 's/^/LAB file: /'; \
                  du -sb $lab/cache | sed 's/^/LAB size: /'; \
                  journalctl -b -u atomos-shell-overview.service -o short-monotonic | grep -i -E 'shader|mesa|vulkan|egl' | tail -80 | sed 's/^/LAB journal: /'";
    println!("{}", crate::acceptance::pooled::as_root(port, &root, ending));
}

/// One start of the overview's unit in `variant`, said on a line `LAB`.
fn lab_start(variant: &str, round: usize) -> String {
    let conf = match variant {
        "shipped" => String::new(),
        "cold" | "warm" => "[Service]\\nEnvironment=MESA_SHADER_CACHE_DIR=/var/lib/overviewshaders-lab/cache\\n\
                            Environment=MESA_SHADER_CACHE_SHOW_STATS=true\\n\
                            ReadWritePaths=/var/lib/overviewshaders-lab\\n"
            .to_owned(),
        _ => "[Service]\\nEnvironment=MESA_SHADER_CACHE_DISABLE=true\\n".to_owned(),
    };
    let empty = if variant == "cold" {
        "find $lab/cache -mindepth 1 -delete; "
    } else {
        ""
    };
    format!(
        "set -e; unit=atomos-shell-overview.service; lab=/var/lib/overviewshaders-lab; \
         d=/run/systemd/system/$unit.d; \
         printf '{conf}' > $d/lab.conf; {empty} systemctl daemon-reload; \
         touch $lab/stamp; since=$(date +%s.%N); \
         systemctl restart $unit; \
         group=/sys/fs/cgroup$(systemctl show -P ControlGroup $unit); \
         begun=$(sed -n 's/^usage_usec //p' $group/cpu.stat); \
         sleep 6; \
         pid=$(systemctl show -P MainPID $unit); \
         used=$(sed -n 's/^usage_usec //p' $group/cpu.stat); \
         new=$(find $lab/cache -type f -newer $lab/stamp | wc -l); \
         all=$(find $lab/cache -type f | wc -l); \
         libs=$(awk '{{print $6}}' /proc/$pid/maps | grep -E 'dri|gallium|vulkan|libGL|EGL|lvp|virtio' | sort -u | xargs -r -n1 basename | tr '\\n' ' '); \
         ready=$(journalctl -b --since=@$since -o cat | grep -c 'held ready' || true); \
         lines=$(journalctl -b --since=@$since -u $unit -o cat | grep -i 'shader cache' | sort | uniq -c | tr '\\n' ';' || true); \
         echo \"LAB start {round} {variant} used_us $used begun_us $begun new $new entries $all ready $ready libs [$libs] lines [$lines]\""
    )
}
```

Run 2: the place by hand, below a root-owned `0700` parent, and what of
the person's reaches it.

```rust

// overviewshaders lab 2 (not for any block): the private place by hand, its
// second start, what of the person's reaches it, and the other parts.
#[test]
#[ignore = "the lab of block overviewshaders"]
fn overviewshaders_lab2() {
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    let port = desktop.port;
    let run = |script: &str| crate::acceptance::pooled::as_root(port, &root, script);
    let ada = |script: &str| {
        crate::acceptance::login::logged_in_as("ada", port, &desktop.key, script).1
    };
    println!("{}", run("systemctl --version | head -1 | sed 's/^/LAB2 systemd: /'; \
        ls -ld /var/lib /var/lib/private 2>&1 | sed 's/^/LAB2 /'; \
        stat -c 'LAB2 shell %a %U' /usr/lib/atomos/atomos-shell; \
        cat /proc/sys/kernel/yama/ptrace_scope | sed 's/^/LAB2 ptrace_scope /'; \
        grep -E ' /proc ' /proc/self/mountinfo | sed 's/^/LAB2 proc mount: /'"));
    // The place by hand: a parent root's alone, the leaf the person's.
    println!("{}", run(
        "set -e; mkdir -m 0700 /var/lib/ovs-private; mkdir -m 0700 /var/lib/ovs-private/overview; \
         chown ada:ada /var/lib/ovs-private/overview; \
         d=/run/systemd/system/atomos-shell-overview.service.d; mkdir -p $d; \
         printf '[Service]\\nBindPaths=/var/lib/ovs-private/overview:/var/cache/atomos-shell-overview\\n\
Environment=MESA_SHADER_CACHE_DIR=/var/cache/atomos-shell-overview\\n\
Environment=MESA_SHADER_CACHE_MAX_SIZE=16M\\n' > $d/lab2.conf; systemctl daemon-reload; \
         ls -ld /var/cache/atomos-shell-overview 2>&1 | sed 's/^/LAB2 host target before: /'"));
    for start in 1..=4 {
        println!("{}", run(&format!(
            "set -e; unit=atomos-shell-overview.service; systemctl restart $unit; \
             group=/sys/fs/cgroup$(systemctl show -P ControlGroup $unit); sleep 6; \
             pid=$(systemctl show -P MainPID $unit); \
             used=$(sed -n 's/^usage_usec //p' $group/cpu.stat); \
             idx=$(find /var/lib/ovs-private/overview -name '*.idx' -printf '%s\\n' | awk '{{s+=$1-20; if (($1-20)%28) odd++}} END {{print s/28, odd+0}}'); \
             bytes=$(find /var/lib/ovs-private/overview -type f -printf '%s\\n' | awk '{{s+=$1}} END {{print s+0}}'); \
             files=$(find /var/lib/ovs-private/overview -type f | wc -l); \
             echo \"LAB2 start {start} pid $pid used_us $used index_entries_and_odd $idx bytes $bytes files $files\"; \
             grep -E 'atomos-shell-overview' /proc/$pid/mountinfo | sed 's/^/LAB2 mount: /'; \
             journalctl -b -u $unit --since=-8s -o cat | grep -i 'shader cache' | sed 's/^/LAB2 line: /' || true"
        )));
        if start == 2 {
            // Every part of the person's may try: by the host's path, by the
            // overview's root, and from a unit of her service manager.
            let pid = run("systemctl show -P MainPID atomos-shell-overview.service");
            let pid = pid.trim();
            println!("{}", ada(&format!(
                "for p in /var/lib/ovs-private/overview/planted /proc/{pid}/root/var/cache/atomos-shell-overview/planted \
                    /var/lib/ovs-private/planted; do \
                   echo \"LAB2 ada writes $p: $( (echo x > $p) 2>&1 && echo written)\"; done; \
                 echo \"LAB2 ada lists: $( (ls /proc/{pid}/root/var/cache/atomos-shell-overview) 2>&1 | head -3 | tr '\\n' ' ')\"; \
                 echo \"LAB2 ada app unit: $(systemd-run --user --wait --pipe --quiet sh -c 'echo x > /proc/{pid}/root/var/cache/atomos-shell-overview/planted-by-unit && echo written; echo x > /var/lib/ovs-private/overview/planted-by-unit && echo written' 2>&1 | tr '\\n' ' ')\""
            )));
            println!("{}", run("find /var/lib/ovs-private -name 'planted*' | sed 's/^/LAB2 planted found: /'; \
                find /var/lib/ovs-private -name 'planted*' -delete"));
        }
    }
    // The program undumpable, as a copy laid 0711: what of the person's
    // reaches the overview's root then.
    println!("{}", run(
        "set -e; mkdir -m 0755 -p /var/lib/ovs-bin; cp /usr/lib/atomos/atomos-shell /var/lib/ovs-bin/atomos-shell; chmod 0711 /var/lib/ovs-bin/atomos-shell; \
         d=/run/systemd/system/atomos-shell-overview.service.d; \
         printf '[Service]\\nExecStart=\\nExecStart=/var/lib/ovs-bin/atomos-shell overview\\n' > $d/lab2-undumpable.conf; \
         systemctl daemon-reload; systemctl restart atomos-shell-overview.service; sleep 6; \
         pid=$(systemctl show -P MainPID atomos-shell-overview.service); \
         stat -c 'LAB2 proc root owner %U' /proc/$pid; grep -E '^(Name|Uid)' /proc/$pid/status | tr '\\n' ' ' | sed 's/^/LAB2 /'; echo"));
    let pid = run("systemctl show -P MainPID atomos-shell-overview.service");
    let pid = pid.trim();
    println!("{}", ada(&format!(
        "echo \"LAB2 undumpable: ada writes via root: $( (echo x > /proc/{pid}/root/var/cache/atomos-shell-overview/planted) 2>&1 && echo written)\"; \
         echo \"LAB2 undumpable: ada reads maps: $( (head -1 /proc/{pid}/maps) 2>&1)\""
    )));
    println!("{}", run(
        "find /var/lib/ovs-private -name 'planted*' | sed 's/^/LAB2 planted found: /'; \
         rm /run/systemd/system/atomos-shell-overview.service.d/lab2-undumpable.conf; systemctl daemon-reload; \
         systemctl restart atomos-shell-overview.service; sleep 3; \
         find /var/lib/ovs-private -type f -printf 'LAB2 file %P %s\\n' | head -12"
    ));
    // The other parts: warm against as shipped, six rounds each.
    for part in ["panel", "switcher", "close-dialog"] {
        let unit = format!("atomos-shell-{part}.service");
        println!("{}", run(&format!(
            "set -e; mkdir -m 0700 -p /var/lib/ovs-private/{part}; chown ada:ada /var/lib/ovs-private/{part}; \
             mkdir -p /run/systemd/system/{unit}.d"
        )));
        for round in 0..=6_usize {
            let order: &[&str] = if round % 2 == 0 { &["warm", "shipped"] } else { &["shipped", "warm"] };
            for variant in order {
                let conf = if *variant == "warm" {
                    format!("[Service]\\nBindPaths=/var/lib/ovs-private/{part}:/var/cache/ovs\\nEnvironment=MESA_SHADER_CACHE_DIR=/var/cache/ovs\\n")
                } else {
                    String::new()
                };
                println!("{}", run(&format!(
                    "set -e; unit={unit}; printf '{conf}' > /run/systemd/system/$unit.d/lab2.conf; systemctl daemon-reload; \
                     systemctl restart $unit; group=/sys/fs/cgroup$(systemctl show -P ControlGroup $unit); sleep 6; \
                     used=$(sed -n 's/^usage_usec //p' $group/cpu.stat); \
                     bytes=$(find /var/lib/ovs-private/{part} -type f -printf '%s\\n' | awk '{{s+=$1}} END {{print s+0}}'); \
                     echo \"LAB2 part {part} {round} {variant} used_us $used bytes $bytes\""
                )));
            }
        }
        println!("{}", run(&format!(
            "journalctl -b -u {unit} -o cat | grep -i 'shader cache' | sort | uniq -c | sed 's/^/LAB2 part {part} line: /'"
        )));
    }
}
```

Run 3: systemd's private state directory, with `DynamicUser=yes` beside
`User=ada`.

```rust

// overviewshaders lab 3 (not for any block): systemd's own private state
// directory (DynamicUser=yes beside the static User=) for the overview.
#[test]
#[ignore = "the lab of block overviewshaders"]
fn overviewshaders_lab3() {
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    let port = desktop.port;
    let run = |script: &str| crate::acceptance::pooled::as_root(port, &root, script);
    let ada = |script: &str| {
        crate::acceptance::login::logged_in_as("ada", port, &desktop.key, script).1
    };
    println!("{}", run(
        "set -e; unit=atomos-shell-overview.service; d=/run/systemd/system/$unit.d; mkdir -p $d; \
         printf '[Service]\\nDynamicUser=yes\\nStateDirectory=atomos-shell-overview\\nStateDirectoryMode=0700\\n\
Environment=MESA_SHADER_CACHE_DIR=/var/lib/atomos-shell-overview\\nEnvironment=MESA_SHADER_CACHE_MAX_SIZE=16M\\n' > $d/lab3.conf; \
         systemctl daemon-reload; ls -ld /var/lib/private 2>&1 | sed 's/^/LAB3 before: /'"));
    for start in 1..=3 {
        println!("{}", run(&format!(
            "unit=atomos-shell-overview.service; since=$(date +%s.%N); systemctl restart $unit; echo \"LAB3 restart $?\"; sleep 6; \
             pid=$(systemctl show -P MainPID $unit); \
             echo \"LAB3 start {start} state $(systemctl show -P ActiveState $unit) pid $pid user $(ps -o user= -p $pid) \
               bytes $(find /var/lib/private/atomos-shell-overview -type f -printf '%s\\n' 2>/dev/null | awk '{{s+=$1}} END {{print s+0}}') \
               entries $(find /var/lib/private/atomos-shell-overview -name '*.idx' -printf '%s\\n' 2>/dev/null | awk '{{s+=$1-20; if (($1-20)%28) odd++}} END {{print s/28, odd+0}}')\"; \
             grep -E '^(Uid|Gid|Groups)' /proc/$pid/status | tr '\\n' ' ' | sed 's/^/LAB3 ids: /'; echo; \
             ls -ld /var/lib/private /var/lib/private/atomos-shell-overview /var/lib/atomos-shell-overview 2>&1 | sed 's/^/LAB3 host: /'; \
             grep -E 'private|atomos-shell-overview' /proc/$pid/mountinfo | sed 's/^/LAB3 mount: /'; \
             journalctl -b -u $unit --since=@$since -o cat | grep -v -E '^(Started|Stopping|Stopped|Starting)' | head -12 | sed 's/^/LAB3 said: /'; \
             journalctl -b --since=@$since -o cat | grep -c 'held ready' | sed 's/^/LAB3 held ready lines: /'"
        )));
        if start == 2 {
            let pid = run("systemctl show -P MainPID atomos-shell-overview.service");
            let pid = pid.trim();
            println!("{}", ada(&format!(
                "for p in /var/lib/atomos-shell-overview/planted /var/lib/private/atomos-shell-overview/planted \
                    /proc/{pid}/root/var/lib/atomos-shell-overview/planted; do \
                   echo \"LAB3 ada writes $p: $( (echo x > $p) 2>&1 && echo written)\"; done; \
                 echo \"LAB3 ada app unit: $(systemd-run --user --wait --pipe --quiet sh -c 'echo x > /var/lib/atomos-shell-overview/planted-by-unit && echo written' 2>&1 | tr '\\n' ' ')\""
            )));
            println!("{}", run("find /var/lib/private/atomos-shell-overview -name 'planted*' | sed 's/^/LAB3 planted found: /'; \
                find /var/lib/private/atomos-shell-overview -name 'planted*' -delete"));
        }
    }
}
```

**The statistics.** Each start's processor time is `used_us` over 1000,
in milliseconds, and round 0 is left out. For each variant against warm:

- the ratio of the two variants' medians of the 14 starts;
- the ratio within each round (the variant's start over warm's start in
  the same round), and the median, least and most of those 14, with how
  many of them are above 1;
- a two-sided permutation test of the difference of the two medians:
  the 28 starts pooled, their labels shuffled 20,000 times by Python's
  `random.Random(1)`. p is the share of shuffles whose difference of
  medians is at least the observed one.

The script below computed them from run 1's log. Run on the rows kept
here, `python3 -I analyse.py starts.tsv` prints the figures under Results
unchanged: it reads `starts.tsv` by its header, where the log's `new` and
`entries` are the columns `new_files` and `files`.

```python
"""The overviewshaders lab's starts: medians by variant, ratios, a permutation test.

Reads starts.tsv (its first line the header `round place variant used_us begun_us
new_files files ...`) or a run log's `LAB start <round> <variant> used_us <n> begun_us <n>
new <n> entries <n> ...` lines; round 0 is the warm-up and is left out.
"""

import random
import re
import statistics
import sys

LINE = re.compile(
    r"LAB start (\d+) (\w+) used_us (\d+) begun_us (\d+) new (\d+) entries (\d+)"
)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as source:
        lines = source.read().splitlines()
    header = lines[0].split("\t") if lines else []
    if header[:3] == ["round", "place", "variant"]:
        rows = (dict(zip(header, line.split("\t"))) for line in lines[1:] if line)
        found = [
            (r["round"], r["variant"], r["used_us"], r["begun_us"], r["new_files"], r["files"])
            for r in rows
        ]
    else:
        found = [m.groups() for m in map(LINE.search, lines) if m]
    starts = []
    order = {}
    for round_, variant, used, begun, new, entries in found:
        round_ = int(round_)
        if round_ == 0:
            continue
        place = order.setdefault(round_, 0)
        order[round_] += 1
        starts.append(
            {
                "round": round_,
                "variant": variant,
                "used": int(used) / 1000.0,
                "begun": int(begun) / 1000.0,
                "new": int(new),
                "entries": int(entries),
                "place": place,
            }
        )
    return starts


def permutation_p(a, b, draws=20000, seed=1):
    """Two-sided p of the difference of medians, labels permuted."""
    rng = random.Random(seed)
    observed = abs(statistics.median(a) - statistics.median(b))
    pooled = a + b
    hits = 0
    for _ in range(draws):
        rng.shuffle(pooled)
        if abs(statistics.median(pooled[: len(a)]) - statistics.median(pooled[len(a) :])) >= observed:
            hits += 1
    return hits / draws


def main(path):
    starts = read(path)
    by = {}
    for start in starts:
        by.setdefault(start["variant"], []).append(start)
    print("variant  n  median_ms  q1  q3  least  most  new(median)  entries(median)")
    for variant, runs in sorted(by.items()):
        used = sorted(r["used"] for r in runs)
        q = statistics.quantiles(used, n=4)
        print(
            f"{variant:9} {len(runs):2} {statistics.median(used):8.1f} {q[0]:7.1f} {q[2]:7.1f} "
            f"{used[0]:7.1f} {used[-1]:7.1f}  {statistics.median(r['new'] for r in runs):5}  "
            f"{statistics.median(r['entries'] for r in runs):5}"
        )
    warm = [r["used"] for r in by.get("warm", [])]
    for other in ("shipped", "cold", "disabled"):
        if other in by and warm:
            values = [r["used"] for r in by[other]]
            ratio = statistics.median(values) / statistics.median(warm)
            # Paired by round: the ratio within each round, its median.
            paired = []
            for round_ in sorted({r["round"] for r in starts}):
                w = [r["used"] for r in by["warm"] if r["round"] == round_]
                o = [r["used"] for r in by[other] if r["round"] == round_]
                if w and o:
                    paired.append(o[0] / w[0])
            print(
                f"{other} / warm: ratio of medians {ratio:.3f}; median of per-round ratios "
                f"{statistics.median(paired):.3f} (least {min(paired):.3f}, most {max(paired):.3f}, "
                f"{sum(1 for p in paired if p > 1)} of {len(paired)} rounds above 1); "
                f"permutation p {permutation_p(values, warm):.4f}"
            )
    places = {}
    for start in starts:
        places.setdefault(start["place"], []).append(start["used"])
    print(
        "by place in the round (median ms): "
        + ", ".join(f"{p}: {statistics.median(v):.1f}" for p, v in sorted(places.items()))
    )


if __name__ == "__main__":
    main(sys.argv[1])
```

## Results

Run 1, processor time of a start as a ratio to warm's, as the brief
asks (the times themselves are the loaded VM's, not the overview's): by
the ratio of the medians, the median of the per-round ratios and a
permutation test of the rounds:

| | Ratio | Per round | Rounds above 1 | p |
|---|---|---|---|---|
| shipped / warm | 1.47 | 1.52 (0.93 to 1.95) | 13 of 14 | 0.001 |
| cold / warm | 1.63 | 1.55 (0.98 to 2.44) | 12 of 14 | 0.0003 |
| disabled / warm | 1.44 | 1.37 (0.87 to 2.03) | 13 of 14 | 0.004 |

By place in the round the medians of all four variants were within
1.33 times of each other with no trend from first to last: no drift the
turned order would hide.

Run 2: a cold start kept 4 index entries, 1,325,140 bytes in 101 files;
starts 2, 3 and 4 added none (each 1,325,140 bytes). The place was then
a directory below a root-owned `0700` parent, bound into the unit. Her
login was refused it by its host path (`Permission denied`), and so was a
unit of her own manager (`systemd-run --user`), but her login wrote
`/proc/<pid>/root/<the place>/planted`, which root found there.

Run 3: the same with `DynamicUser=yes`, `StateDirectory=` and
`StateDirectoryMode=0700` said beside `User=ada`. systemd 257 ran the
overview as `ada` (her uid and her group alone) and made the place
`/var/lib/private/<name>`, `0700` hers, below root's `0700`
`/var/lib/private`, with `/var/lib/<name>` a link to it and the place
bound writable over a read-only `0755` tmpfs at `/var/lib/private` in
the overview's namespace. The overview said no cache line. Her login
was refused the link and the private path; her manager's unit was
refused the link; her login wrote through `/proc/<pid>/root` again.
The other parts at their start: the panel compiles about 1.32 MB as
well, its shipped-to-warm ratio between about 1.0 and 1.4 from round to
round, and says the cache line 16 times; the switcher and the close
dialog compile nothing at their start and say no cache line.

## Variables and limits

- One machine, drawn with virgl: the laptop's iris compiles to machine
  code where virgl hands its host shaders on, so the ratio on a GPU's
  own driver is not this one. The claim `overview-shaders` judges the
  laptop's, its oracle the index entries kept, not the time.
- The VM was loaded (63 to 80): the spread within a variant is wide,
  and only paired rounds tell the variants apart.
- `/var` is memory: a cache there helps every start after a boot's
  first, never the first.
- Processor time alone: the first picture's wall-clock time was not
  measured, as it is drawn unseen.

## Conclusions

- The ratio is over the brief's 1.2: the overview gets a place of its
  own (roadmap M22.802), not the compositor's constant.
- The place is systemd's private state directory, which no other
  program of the person's reaches by a path. Amended 2027-01-01 (the
  coordinator's ruling, no new state directory): the same private place
  under `/run/private`, a runtime directory of the person's own,
  `atomos-overview-shaders-<person>`, kept past each run
  (`RuntimeDirectoryPreserve=yes`), which systemd keeps private for a
  user of the moment as it keeps `/var/lib/private`
  (`exec_directory_is_private`); `/var` is memory too, so nothing that
  lasts is lost. Her processes that see the
  overview in `/proc` still reach it through `/proc/<pid>/root`, as they
  reach every other place the overview writes. Closing that by an
  undumpable shell (`0711`, as the compositor is, decision 0365) was
  built and tried on the desktop's QEMU machine (vm-qemu run
  `atomos-overviewshaders-qemu-20261231T204453-4008046`, on the block's
  own base, drawn in software): all four parts were refused their role,
  the compositor's log saying `/proc/<pid>/cgroup could not be read: No
  such file or directory` for each, as `ProtectProc=invisible` hides a
  process the reader may not trace. So the shell stays as it is laid.
  The coordinator accepted the open root for this block (2026-12-31),
  as it is for every part of the shell, and the brief shellpartsclosed
  carries it: a judge by unit that reads no `/proc/<pid>`, then
  undumpable parts.
- No shaders are shipped ready: they are compiled for one GPU and one
  driver's version, and no cache builder of CONTRIBUTING §15.18 makes
  them.
- The apps take theirs another way: each is a unit of the person's own
  manager, and Mesa keeps its cache in her home's `~/.cache`
  (`mesa_shader_cache_db`, measurement 0168; the 2.9 times of measurement
  0380 is that cache switched off). That place every program of hers may
  write -- the danger the brief names --, so the overview does not take
  it.
- The panel would gain from the same, about as much; it is left as it
  is, the brief allowing no wall beyond the one place.
