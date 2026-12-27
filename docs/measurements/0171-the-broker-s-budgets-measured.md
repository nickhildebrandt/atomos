# 0171 -- The broker's budgets measured: a session bus's peaks and the match index

**Date:** 2026-12-21
**Question:** What does a desktop's session bus hold per connection at its
peak? What do the policies in use need of the broker's name ownership?
What do the references refuse? And what do `AddMatch`, `RemoveMatch` and
a broadcast cost with each form of the match index (decision 0240)?
**Answer:** **Every budget of decision 0240 is above the peaks measured
here, with room:**

| What | Peak measured | Budget | Room |
|---|---:|---:|---:|
| Bytes queued for one connection | 530 141 | 8 MiB | 15× |
| Match rules of one connection, system bus | 209 | 512 | 2.4× |
| Match rules of one connection, session bus | 209 | 4 096 | 19.6× |
| Calls one connection waits for, an idle quarter hour | 2 | 1 024 | 512× |
| Names of one connection | 19 | 512 | 27× |
| Descriptors queued for one connection | 3 | 64 | 21× |
| A rule's text, in bytes | 269 | 1 024 | 4× |

- **Waiting calls:** `dbus-daemon` keeps no peak of them. A quarter hour
  watched as a monitor saw no caller wait for more than two; that is a
  floor, and the budget stays the system bus's.
- **Name ownership:** the system bus's policies need a name per user and
  nothing else. 36 names are allowed in 30 files, all of them exact names
  to a `user=`.
- **The references:** `dbus-daemon` refuses a rule longer than 1 024
  bytes with `LimitsExceeded`.
- **The match index:** the list scanned grew linearly. At 512 rules a
  remove and add again took 3.7 µs. A hash map alone made both constant,
  but slowed a broadcast by 53 %. A list found by a hash map is constant
  at 0.44 µs, and a broadcast costs 4 % more than before.

---

## Input and hardware

The workstation the change was made on:

- an AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), 60 GiB, NVMe;
- Debian 13, Linux 6.12.121, Rust 1.100;
- the buses of the desktop session running on it: `dbus-daemon` 1.16.6,
  the session bus up for more than ten days with 96 connections;
- the code: decision 0228's tree, `6db0b0bfd`, before and with the change.

Other lanes built on the host while it was measured, at a load average of
6 to 10. So:

- each timing is the best of seven runs;
- each form was run three times, one after another;
- the table gives what the three agreed on, to within 3 %.

A first single run of the hash-map form at a load of 10 read 5.3 µs for
the broadcast. Rerun in the same conditions as the others, it read 3.6 µs.
The tables give the rerun.

## A session bus's peaks

`dbus-daemon` keeps peaks per connection in its `Debug.Stats` interface,
which the session bus opens to its user. The system bus refused it
(`Access denied`), so only the session bus is measured.

**The program,** run with `python3 -I`:

```python
import json, subprocess
def call(*args):
    out = subprocess.run(["timeout", "10", "busctl", "--user", "call",
        "org.freedesktop.DBus", "/org/freedesktop/DBus", *args, "--json=short"],
        capture_output=True, text=True).stdout
    return json.loads(out)["data"][0] if out else None
uniq = [n for n in call("org.freedesktop.DBus", "ListNames") if n.startswith(":")]
rows = []
for c in uniq:
    d = call("org.freedesktop.DBus.Debug.Stats", "GetConnectionStats", "s", c)
    if d:
        g = lambda k: d.get(k, {}).get("data", 0)
        rows.append((c, g("PeakOutgoingBytes"), g("PeakIncomingBytes"), g("PeakMatchRules"),
                     g("PeakBusNames"), g("PeakOutgoingFDs"), g("PeakIncomingFDs")))
for i, n in enumerate(["PeakOutgoingBytes", "PeakIncomingBytes", "PeakMatchRules",
                       "PeakBusNames", "PeakOutgoingFDs", "PeakIncomingFDs"], 1):
    print(n, [(r[0], r[i]) for r in sorted(rows, key=lambda r: -r[i])[:4]])
```

The longest rule came from `GetAllMatchRules`.

**The bus as a whole** (`GetStats`):

| What | Value |
|---|---:|
| Connections | 97 |
| Match rules | 1 094 |
| Peak match rules | 1 196 |
| Peak match rules per connection | 209 |
| Names | 186 |
| Peak names per connection | 19 |

**Per connection**, the four highest of each:

| What | Peaks |
|---|---|
| Bytes queued to it, outgoing | 530 141 (`gnome-shell`), 416 667, 45 752, 45 744 |
| Bytes queued from it, incoming | 530 141, 416 842 (`gnome-shell`), 73 463, 45 916 |
| Match rules | 209 (`gnome-shell`), 191 (`xdg-desktop-portal`), 53, 48 |
| Names | 19 (`gnome-shell`), 5, 3, 3 |
| Descriptors queued to it | 3, 1, 1, 1 |
| Descriptors queued from it | 1, 1, 1, 1 |

The longest of the 1 094 rules was 269 bytes.

## Calls waiting on the session bus

`dbus-daemon` keeps no peak of the calls a connection waits for: its
`GetConnectionStats` above has no such field. So the session bus was
watched as a monitor, on 2026-12-21, for 15 minutes:
`timeout 900 dbus-monitor --session --profile`, its lines read by the
program below with `python3 -I`. It counts each caller's calls not yet
answered, and forgets a call after 25 s, the default timeout of libdbus
and GDBus: a call that expects no reply is counted until then, so the
count is an upper bound.

```python
import sys
pending, count, peak = {}, {}, {}
calls = replies = 0
for line in sys.stdin:
    if line.startswith('#'):
        continue
    f = line.rstrip('\n').split('\t')
    if len(f) < 5:
        continue
    kind, ts, serial, sender, dest = f[0], float(f[1]), f[2], f[3], f[4]
    if kind == 'mc':
        calls += 1
        pending[(sender, serial)] = ts
        count[sender] = count.get(sender, 0) + 1
        peak[sender] = max(peak.get(sender, 0), count[sender])
    elif kind in ('mr', 'err') and len(f) >= 6:
        replies += 1
        key = (dest, f[5])
        if key in pending:
            del pending[key]
            count[dest] -= 1
    for key, t in list(pending.items()):
        if ts - t > 25:
            del pending[key]
            count[key[0]] -= 1
top = sorted(peak.items(), key=lambda kv: -kv[1])[:6]
print("calls", calls, "replies", replies, "peak outstanding per caller", top)
```

It printed:

```
calls 5 replies 5 peak outstanding per caller [(':1.122', 2), (':1.39', 2)]
```

The desktop was idle: five calls in 15 minutes, no caller waiting for
more than two at once. That is a floor, not a peak. It does not size a
budget below the system bus's 1 024: the session bus keeps 1 024, 512
times what was seen (decision 0240).

## The policies in use

Two things were read on this host:

- `/usr/share/dbus-1/system.conf`. Its default context denies every name
  (`<deny own="*"/>`) and grants `root` no exception for names.
- `/usr/share/dbus-1/system.d/*.conf`, every `<allow own=...>` with its
  enclosing `<policy>`:
  - 30 files allow 36 names;
  - 28 of the contexts are `user="root"`, one each are `avahi`, `colord`,
    `dnsmasq`, `geoclue`, `polkitd`, `rtkit` and `systemd-network`;
  - none allows a name to a group, none uses `own_prefix`, and none uses
    `own="*"`;
  - two files deny a name in the default context, a name that only its
    own user is then allowed.

## What the references refuse

A private `dbus-daemon` 1.16.6 ran on a socket of its own, with a session
configuration that allowed everything and lowered the per-connection
limits. Asked by `gdbus` for `AddMatch` with a rule of 1 118 bytes, it
answered:

```
GDBus.Error:org.freedesktop.DBus.Error.LimitsExceeded: Match rule text is 1118 bytes, maximum is 1024
```

The constant is `DBUS_MAXIMUM_MATCH_RULE_LENGTH 1024`, in
`/usr/include/dbus-1.0/dbus/dbus-protocol.h`.

The limits `dbus-broker` sets were read from its source, `bus1/dbus-broker`
main, in `src/launch/launcher.c`:

- per connection: 8 MiB of outgoing bytes (`main_max_outgoing_bytes`), 64
  outgoing descriptors and 256 match rules;
- per user: 64 connections;
- the launcher multiplies each per-connection figure by the connections
  per user, and charges the product to the user.

Its `src/bus/peer.c` handles a quota hit:

- on a reply, the receiver is disconnected (`diag_quota_queue_reply`);
- on a unicast call, the sender is refused (`PEER_E_QUOTA`);
- on a name or a match rule, the asker is refused (`NAME_E_QUOTA`,
  `MATCH_E_QUOTA`).

## The match index

**The program** was a test file of `atomos-bus` written for the
measurement and not committed. It was run with
`nice -n 19 cargo test --release -p atomos-bus --test scratch_match_bench -- --ignored --nocapture`.
It measures:

- adding n rules to one connection, beside 50 other connections of 16
  rules each;
- removing its last rule and adding it again, 20 000 times;
- removing all n;
- 2 000 broadcasts on a bus shaped like the session bus measured: 107
  connections of 11 rules each (1 177 rules), three of them on no sender,
  eight on one of 40 senders, and every connection holding a rule that
  matches.

```rust
use std::time::Instant;
use atomos_bus::broker::PeerId;
use atomos_bus::matches::Rules;
use atomos_dbus::matching::MatchRule;

#[test]
#[ignore = "measurement"]
fn measure() {
    for n in [16_usize, 128, 512] {
        let rules: Vec<MatchRule> = (0..n)
            .map(|i| MatchRule::read(&format!("type='signal',sender='org.s{}',interface='org.i',member='M{i}',arg0='x{i}'", i % 8)).unwrap())
            .collect();
        let mut best_add = f64::MAX;
        let mut best_remove = f64::MAX;
        let mut best_toggle = f64::MAX;
        for _ in 0..7 {
            let mut index = Rules::new();
            // 50 other connections with as many rules, so the bus is not empty.
            for other in 2..52_u64 {
                for rule in rules.iter().take(16) { index.add(PeerId::new(other), rule.clone()); }
            }
            let start = Instant::now();
            for rule in &rules { index.add(PeerId::new(1), rule.clone()); }
            best_add = best_add.min(start.elapsed().as_nanos() as f64 / n as f64);
            let last = rules[n - 1].clone();
            let start = Instant::now();
            for _ in 0..20_000 { assert!(index.remove(PeerId::new(1), &last)); index.add(PeerId::new(1), last.clone()); }
            best_toggle = best_toggle.min(start.elapsed().as_nanos() as f64 / 20_000.0);
            let start = Instant::now();
            for rule in &rules { assert!(index.remove(PeerId::new(1), rule)); }
            best_remove = best_remove.min(start.elapsed().as_nanos() as f64 / n as f64);
        }
        println!("MEASURE n={n} add={best_add:.0}ns remove-first-to-last={best_remove:.0}ns remove+add-last={best_toggle:.0}ns");
    }

    // A broadcast on a bus like the session bus measured: 107 connections,
    // 1 177 rules, most of them on a sender.
    let mut index = Rules::new();
    for peer in 1..=107_u64 {
        for i in 0..11_u64 {
            let text = if i < 3 { format!("type='signal',interface='org.i{i}',member='Changed'") } else { format!("type='signal',sender='org.s{}',member='M{i}'", (peer + i) % 40) };
            index.add(PeerId::new(peer), MatchRule::read(&text).unwrap());
        }
    }
    let message = atomos_dbus::message::Message::signal("/a", "org.i1", "Changed").unwrap();
    let mut best = f64::MAX;
    for _ in 0..7 {
        let start = Instant::now();
        let mut found = 0;
        for _ in 0..2_000 { found += index.recipients(&message, &[":1.5", "org.s7"]).len(); }
        best = best.min(start.elapsed().as_nanos() as f64 / 2_000.0);
        assert!(found > 0);
    }
    println!("MEASURE recipients session-like={best:.0}ns");
}
```

**The forms,** each the same `Rules` interface:

1. **The list**, before: each connection's rules in a `Vec`, scanned for
   the rule. The connections are in `BTreeMap`s.
2. **A hash map alone:** each connection's rules in a
   `HashMap<MatchRule, count>`.
3. **List and hash map, with the rule shared:** the list of
   `(Rc<MatchRule>, count)` and a `HashMap<Rc<MatchRule>, place>`.
4. **List and hash map, with the rule copied:** the list of
   `(MatchRule, count)` and a `HashMap<MatchRule, place>`. This is the one
   chosen. It moves the list's last rule into a removed rule's place and
   finds the moved rule's entry without copying it again.

A first trial with `HashMap`s by connection as well made the broadcast
2.3 times slower, at 5.3 µs. A hash lookup per candidate connection costs
more than a `BTreeMap`'s few integer comparisons. So every form keeps the
connections in `BTreeMap`s.

## Results

Times are per operation, in ns. "Remove, add" is removing the last rule
and adding it again.

| Form | Rules | Add | Remove | Remove, add | Broadcast |
|---|---:|---:|---:|---:|---:|
| 1, the list (before) | 16 | 135 to 142 | 106 to 112 | 203 to 206 | |
| | 128 | 333 | 159 to 161 | 997 to 1 000 | |
| | 512 | 990 to 1 039 | 502 to 540 | 3 685 to 3 869 | 2 341 to 2 361 |
| 2, a hash map alone | 512 | 280 to 283 | 235 to 237 | 301 to 306 | 3 547 to 3 751 |
| 3, list and map, rule shared | 512 | 355 to 357 | 264 to 273 | 376 to 381 | 2 586 to 2 595 |
| 4, list and map, rule copied (chosen) | 16 | 438 to 445 | 317 to 350 | 441 to 453 | |
| | 128 | 420 to 425 | 299 to 325 | 433 to 442 | |
| | 512 | 575 to 587 | 367 to 422 | 434 to 450 | 2 408 to 2 446 |

**Reading:**

- **The list grew with the rules.** At 512 rules, a remove and add took
  3.7 µs, 18 times as long as at 16. A connection that toggles a rule near
  its budget made the bus pay for every rule it holds.
- **A hash map alone made adding and removing constant, but a broadcast
  51 % to 60 % slower.** Its order loses the early exit at a connection's
  first matching rule, and iterating a hash table is slower than a vector.
  A broadcast is far more frequent than `AddMatch`.
- **Form 4 keeps both.** Adding and removing are constant, 0.43 to 0.45 µs
  however many rules. That is 8.4 times faster than the list at 512 rules,
  and 2.2 times slower at 16, where the rule's hashing and copy cost more
  than scanning 16 rules. A broadcast is 2 % to 4 % slower than before.
- **Form 3** saves the copy, so adding and removing are faster. But the
  shared rule's indirection costs a broadcast 10 %.
- **Form 4's cost** is one copy of each rule. At the budget that is 512
  rules of at most 1 024 bytes of text per connection.

**The broadcast's 2.4 µs** on a bus of 1 177 rules is the cost of running
through the candidates' rules: every connection here holds a rule of no
sender, so each one is a candidate. It is the same in every form.

## Addendum 2026-12-26: the connections each user holds

Block busquotas (decision 0240, amended 2026-12-26) caps the connections
one user may hold on a bus. What a desktop's buses hold per user was read
once, on 2026-12-26 at 16:47, on the same workstation, its desktop session
up and in use, by each bus's own list of its connections, with their
users, read-only:

```
for b in --system --user; do
  timeout 10 busctl $b list --no-pager --unique | awk 'NR>1 {print $4}' | sort | uniq -c | sort -rn
done
```

| Bus | Connections | Per user |
|---|---:|---|
| system (`dbus-daemon` 1.16.6) | 86 | the person at its seat 61, root 20, geoclue 2, polkitd, colord, avahi 1 each |
| session | 94 | the person 94 |

- **The system bus** holds about two thirds of its connections for the
  person: each of the desktop's programs that asks a system service
  something holds one. 61 sets the system bus's cap, 256, at 4.2 times
  that; `dbus-broker`'s 64 per user would leave 1.05 times.
- **The session bus** is one user's: its 94 connections (97 in the ten
  days above) set its cap, 2 048, at 21.8 times.
- **A reading, not a peak:** `dbus-daemon` keeps no peak of connections
  per user. The figures are of a desktop at work, and of a login's start
  no more than what it then holds; the caps' room over them is why.
