#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A recorded run of the time service, made into what tests/steering.rs replays.

Run from the crate's directory, with the log of a run of atomos-cli's
measurement test `clocked::the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures`
(measurements 0401 and 0414) and the file to write:

    python3 tests/fixtures/steering/make-fixtures.py <run.log> tests/fixtures/steering/virtual-clock-<run>.tsv

What the log holds and the fixture takes from it:

- every answer's measurement, as the synchronising process says it at
  debug into the diagnostic record of a machine whose image raises the time
  service's detail (decision 0352), which the test prints as journalctl's
  JSON, a record a line: `a time server's answer was recorded as measured`,
  its server, offset, round trip and moment in its fields
  `ATOMOS_TIME_SERVER`, `ATOMOS_TIME_RECORDED_OFFSET_NS`,
  `ATOMOS_TIME_RECORDED_ROUND_TRIP_NS` and `ATOMOS_TIME_RECORDED_AT_NS` --
  and every frequency the steerer made (`a frequency correction of the
  clock was made`, its `ATOMOS_TIME_FREQUENCY` `a frequency correction of
  <ppm> ppm`), each stamped by its `__MONOTONIC_TIMESTAMP`; in a log written
  before, the lines the process said in the journal (`<server> measured:
  offset <ns> ns, round trip <ns> ns, at <ns> ns since 1970`, `a frequency
  correction of <ppm> ppm made`), each stamped with the journal's monotonic
  time, a line without its stamp refused -- of the last process of the boot
  alone, which the looks watch, from its `keeping the clock from` line on --
  and the frequency it found at its start (`the clock's frequency correction
  was found at the start`, before that `a frequency correction of <ppm> ppm
  found at the start`); in a log written before the processes said that,
  the last one made before it started, which the kernel kept. A step of the clock in
  that process, which the time service never makes on a set clock
  (decision 0207), is refused: the frame below would not hold;
- each look: the world's time read before and after it, the machine's clock
  and the kernel's own clock (the stamp of a line written to `/dev/kmsg`),
  which the processor's counter keeps and nothing steers.

The reference is the world's time as a straight line of the kernel's own
clock, fitted by least squares over the looks whose two readings of the
world lie within 4 ms: the world's reading is the virtual clock in whole
milliseconds (measurement 0414 found its residual against that line flat
over the run), so the line reads the true time more closely than any one
reading does.

What it says on its standard output are measurement 0414's figures of the
run: how far the world's readings lie off the line, which tells whether
the reading drifts, and how far the clock as it was steered lay off it --
at the median, the 95th percentile and the most, and on the mean of each
forty looks, some ten minutes -- and how far the answers during the looks
read the clock off the line against their round trips: a least-squares
line through each answer's error by its round trip's excess over the
shortest of its source's last eight, the errors' means by excess, and
the mean error of the answers whose whole round trip took under 1.5 ms,
which RFC 5905 bounds by 0.75 ms against the servers' time; and where the
looks' brackets place the world's own time off the line (`placed`), and
the clock against that place.

Everything is moved into the frame of the clock left unsteered since the
first measurement: the steering's corrections since then -- the frequency
made, integrated over time from the one in force at the start -- are
added back to each measured offset and taken from each look's error, so
that a replay steers the clock anew from the same answers (`Sample` and
`Look` in tests/steering.rs). A line each, words apart by tabs:
`frequency`, `server <operator>` in the servers' order, then `sample` and
`look` lines in their moments' order.
"""

import json
import re
import statistics
import sys

SERVERS = [
    ("ptbtime1.ptb.de", 1),
    ("ptbtime4.ptb.de", 1),
    ("sth1.nts.netnod.se", 2),
    ("sth2.nts.netnod.se", 2),
    ("ntppool3.time.nl", 3),
    ("ntppool4.time.nl", 3),
]
"""The router's servers in the order its configuration names them, and the
operator each is of (1 PTB, 2 Netnod, 3 TimeNL)."""

NARROW = 4_000_000
"""The widest bracket of a look the reference is fitted over, in ns."""

ACCOUNT = 1_000_000
"""How far a reading of the world may be off its time, in ns: QEMU's
`x-query-jit` says how far the machine's clock is behind the host's in
whole milliseconds, divided toward nought, so a machine ahead of the host
is read up to a millisecond behind its time, and one behind the host up
to a millisecond ahead of it. Which, a look's `wall` says -- the host's
clock read at once after the world's: the world's time less it is how far
the machine is ahead."""

TRIMMED = 5
"""Which of the looks' bounds the place of the world's time is read at,
counted from the tightest: past the four most extreme, a reading of the
account that went back by milliseconds (measurement 0401) cannot set it."""

STAMP = re.compile(r"^\[\s*(\d+\.\d+)\]")
MEASURED = re.compile(
    r"atomos-time: (\S+) measured: offset (-?\d+) ns, round trip (-?\d+) ns, at (\d+) ns since 1970"
)
FREQUENCY = re.compile(r"atomos-time: a frequency correction of (-?[\d.]+) ppm made")
FOUND = re.compile(r"atomos-time: a frequency correction of (-?[\d.]+) ppm found at the start")
PPM = re.compile(r"^a frequency correction of (-?[\d.]+) ppm$")
RECORDED = "a time server's answer was recorded as measured"
MADE = "a frequency correction of the clock was made"
FOUND_AT_THE_START = "the clock's frequency correction was found at the start"
STEPPED = re.compile(r"atomos-time: the clock stepped by")
STARTED = re.compile(r"atomos-time: keeping the clock from")
LOOK = re.compile(r"^look (\d+) world (\d+) (\d+) host \d+ ms(?: wall (\d+))?")
RAW = re.compile(r"\[\s*(\d+)\.(\d+)\]")


def said_in_the_record(line):
    """The diagnostic record's entry `line` holds, as journalctl writes it
    in JSON, or None where it holds none."""
    if not line.startswith("{"):
        return None
    try:
        record = json.loads(line)
    except ValueError:
        return None
    return record if "MESSAGE" in record and "__MONOTONIC_TIMESTAMP" in record else None


def read(log):
    """The measurements, the frequencies made and the looks of `log`."""
    measured, frequencies, found, steps, looks, starts = {}, set(), set(), set(), [], []
    look = None
    for number, line in enumerate(open(log, encoding="utf-8", errors="replace"), 1):
        record = said_in_the_record(line)
        if record is not None:
            at, said = int(record["__MONOTONIC_TIMESTAMP"]) / 1e6, record["MESSAGE"]
            if said == RECORDED:
                measured[(record["ATOMOS_TIME_SERVER"], int(record["ATOMOS_TIME_RECORDED_AT_NS"]))] = (
                    at, int(record["ATOMOS_TIME_RECORDED_OFFSET_NS"]),
                    int(record["ATOMOS_TIME_RECORDED_ROUND_TRIP_NS"]))
            elif said in (MADE, FOUND_AT_THE_START):
                m = PPM.match(record["ATOMOS_TIME_FREQUENCY"])
                if not m:
                    sys.exit("make-fixtures.py: %s:%d: no frequency said" % (log, number))
                (frequencies if said == MADE else found).add((at, float(m[1]) * 1e-6))
            continue
        stamp = STAMP.match(line)
        if not stamp and (MEASURED.search(line) or FREQUENCY.search(line) or FOUND.search(line)):
            # Its moment is its stamp: a measurement or a frequency without
            # one cannot be placed, and the frame below would not hold.
            sys.exit("make-fixtures.py: %s:%d: a line of the steering without its stamp" % (log, number))
        if m := MEASURED.search(line):
            # The journal is printed twice, before and after the looks.
            measured[(m[1], int(m[4]))] = (float(stamp[1]), int(m[2]), int(m[3]))
        elif m := FREQUENCY.search(line):
            frequencies.add((float(stamp[1]), float(m[1]) * 1e-6))
        elif m := FOUND.search(line):
            found.add((float(stamp[1]), float(m[1]) * 1e-6))
        elif STEPPED.search(line):
            # A step said without its stamp counts as the last process's.
            steps.add(float(stamp[1]) if stamp else float("inf"))
        elif STARTED.search(line) and stamp:
            starts.append(float(stamp[1]))
        elif m := LOOK.match(line):
            look = {"world": (int(m[2]), int(m[3])), "wall": int(m[4]) if m[4] else None}
            looks.append(look)
        elif look is not None and line.startswith("clock ") and "." in line:
            seconds, fraction = line.split()[1].split(".")
            look.setdefault("clock", int(seconds) * 10**9 + int(fraction.ljust(9, "0")))
        elif look is not None and line.startswith("raw ") and (m := RAW.search(line)):
            look["raw"] = int(m[1]) * 10**9 + int(m[2].ljust(9, "0"))
    looked = [l for l in looks if "clock" in l and "raw" in l]
    return measured, sorted(frequencies), sorted(found), sorted(steps), looked, max(starts)


def spread(values):
    """The size of `values`, in s, said in ms: their median, 95th percentile
    and largest by magnitude, at the nearest rank."""
    ordered = sorted(abs(value) for value in values)
    rank = -(-len(ordered) * 95 // 100)
    return "%.2f ms at the median, %.2f at the 95th percentile, %.2f at the most" % (
        statistics.median(ordered) * 1e3, ordered[rank - 1] * 1e3, ordered[-1] * 1e3)


def account(look):
    """How far QEMU's account may have moved `look`'s readings off the
    world's time, (earlier, later) in ns: a machine ahead of the host --
    the world's second reading past the host's clock read after it -- is
    read up to ACCOUNT behind its time, one behind the host up to ACCOUNT
    ahead of it, and one within half of ACCOUNT of the host's either way.
    A look of a log written before the host's clock was printed with it
    is taken as ahead, as the world advances past the host's between
    looks."""
    if look["wall"] is None:
        return 0, ACCOUNT
    lead = look["world"][1] - look["wall"]
    if lead > ACCOUNT // 2:
        return 0, ACCOUNT
    if lead < -ACCOUNT // 2:
        return ACCOUNT, 0
    return ACCOUNT, ACCOUNT


def placed(looks, reference):
    """Where the world's own time lies off the line `reference` at the
    looks' marks, in s, by the intersection of their brackets: each mark
    was written after the world was read before the look and its clock
    read before the world was read after it, and each reading is the
    world's time moved by QEMU's account (`account`) -- so the world's
    time at a look lies between its first reading and its second, each
    moved as far as the account may have moved it. The bounds are the
    TRIMMED-th tightest of all looks' (the mark is written a little after
    the clock is read, which the upper bound leaves out). Says the
    interval and returns its middle, or None where the bounds cross."""
    said = [l for l in looks if l["wall"] is not None]
    behind = [l for l in said if account(l) == (ACCOUNT, 0)]
    print("the machine against the host's clock: %s" % (
        "%d of %d looks ahead of it, %d behind" % (
            sum(1 for l in said if account(l) == (0, ACCOUNT)), len(said), len(behind))
        if said else "not said in this log, ahead taken"))
    lows = sorted((l["world"][0] - account(l)[0]) / 1e9 - reference(l) for l in looks)
    highs = sorted((l["world"][1] + account(l)[1]) / 1e9 - reference(l) for l in looks)
    low, high = lows[-TRIMMED], highs[TRIMMED - 1]
    if low > high:
        print("the world's time off the line, by the looks' brackets: none, their bounds cross (%.2f > %.2f ms)" % (
            low * 1e3, high * 1e3))
        return None
    print("the world's time off the line, by the looks' brackets: %+.2f to %+.2f ms" % (low * 1e3, high * 1e3))
    return (low + high) / 2


def leaning(samples, looks, reference, steered):
    """Say how far the answers during `looks` read the clock off the line
    `reference`, against their round trips (the module's documentation)."""
    moments = [l["clock"] / 1e9 for l in looks]
    unsteered = [moment - reference(l) - steered(moment) for moment, l in zip(moments, looks)]
    held, answers = {}, []
    for at, name, offset, delay in samples:
        moment = at / 1e9
        last = held.setdefault(name, [])
        last.append(delay / 1e9)
        del last[:-8]
        if not moments[0] <= moment <= moments[-1]:
            continue
        after = next(index for index, look in enumerate(moments) if look >= moment)
        before = max(after - 1, 0)
        share = (moment - moments[before]) / (moments[after] - moments[before]) if after > before else 0.0
        line = unsteered[before] + (unsteered[after] - unsteered[before]) * share
        answers.append((delay / 1e9 - min(last), offset / 1e9 + steered(moment) + line, delay / 1e9))
    excess = [answer[0] for answer in answers]
    errors = [answer[1] for answer in answers]
    mx, my = statistics.fmean(excess), statistics.fmean(errors)
    slope = sum((x - mx) * (y - my) for x, y in zip(excess, errors)) / sum((x - mx) ** 2 for x in excess)
    print("the answers during the looks, %d: error %.2f ms %+.3f x the excess" % (
        len(answers), (my - slope * mx) * 1e3, slope))
    bins = [(0, 2), (2, 5), (5, 10), (10, 20), (20, 40), (40, 80), (80, 10_000)]
    print("their mean error by excess: %s" % "; ".join(
        "%d-%d ms %d, %.2f ms" % (low, high, len(chosen), statistics.fmean(chosen) * 1e3)
        for low, high in bins
        if (chosen := [e for x, e, _ in answers if low <= x * 1e3 < high])))
    short = [e for _, e, delay in answers if delay < 0.0015]
    if short:
        print("those of a round trip under 1.5 ms, %d: %.2f ms on the mean" % (len(short), statistics.fmean(short) * 1e3))


def main(log, written):
    measured, frequencies, founds, steps, looks, start = read(log)
    if any(stamped >= start for stamped in steps):
        sys.exit("make-fixtures.py: the clock was stepped after the last process started")
    samples = sorted(
        (at, name, offset, delay)
        for (name, at), (stamped, offset, delay) in measured.items()
        if stamped >= start
    )
    # The journal's monotonic stamps moved to the wall clock: the median of
    # the measurements' own moments less their lines' stamps.
    shift = statistics.median(
        at / 1e9 - stamped
        for (name, at), (stamped, _, _) in measured.items()
        if stamped >= start
    )
    # The last process says what it found just before it says it keeps the
    # clock; a log of before that word, the last frequency made before.
    said = [f for stamped, f in founds if stamped < start]
    made = [f for stamped, f in frequencies if stamped < start]
    found = said[-1] if said else made[-1] if made else 0.0
    changes = [(stamped + shift, f) for stamped, f in frequencies if stamped >= start]
    origin = samples[0][0] / 1e9

    def steered(moment):
        """The correction the recorded steering made from `origin` to `moment`, in s."""
        made, frequency, since = 0.0, found, origin
        for when, next_frequency in changes:
            if when > moment:
                break
            if when > since:
                made += frequency * (when - since)
                since = when
            frequency = next_frequency
        return made + frequency * max(0.0, moment - since)

    # The reference: the world's time as a line of the kernel's own clock.
    narrow = [l for l in looks if abs(l["world"][1] - l["world"][0]) < NARROW]
    base = narrow[0]["world"][0]
    xs = [(l["raw"] - narrow[0]["raw"]) / 1e9 for l in narrow]
    ys = [((l["world"][0] + l["world"][1]) / 2 - base) / 1e9 for l in narrow]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
    intercept = my - slope * mx

    def reference(look):
        """The world's time at `look` by the line, in s since 1970."""
        return base / 1e9 + intercept + slope * (look["raw"] - narrow[0]["raw"]) / 1e9

    residuals = [y - (intercept + slope * x) for x, y in zip(xs, ys)]
    errors = [l["clock"] / 1e9 - reference(l) for l in looks if l["clock"] / 1e9 >= origin]
    print("the world's readings off its line, over %d looks: %s" % (len(residuals), spread(residuals)))
    print("their mean off it over each forty: %s ms" % " ".join(
        "%.2f" % (statistics.fmean(residuals[at:at + 40]) * 1e3) for at in range(0, len(residuals), 40)))
    print("the clock off the line, over %d looks: %s" % (len(errors), spread(errors)))
    print("its mean off it over each forty: %s ms" % " ".join(
        "%.2f" % (statistics.fmean(errors[at:at + 40]) * 1e3) for at in range(0, len(errors), 40)))
    world = placed(looks, reference)
    if world is not None:
        print("the clock off the world's own time, the line moved by the brackets' middle: %s" % spread(
            [error - world for error in errors]))

    names = [name for name, _ in SERVERS]
    leaning(samples, looks, reference, steered)
    rows = []
    for at, name, offset, delay in samples:
        moment = at / 1e9
        rows.append((moment - origin, "sample\t%d\t%.6f\t%.9f\t%.9f" % (
            names.index(name), moment - origin, offset / 1e9 + steered(moment), delay / 1e9)))
    for look in looks:
        moment = look["clock"] / 1e9
        if moment >= origin:
            error = moment - reference(look)
            rows.append((moment - origin, "look\t%.6f\t%.9f" % (moment - origin, error - steered(moment))))
    with open(written, "w", encoding="utf-8") as out:
        out.write("# Made by make-fixtures.py from the log of a run of measurement 0414, beside it.\n")
        out.write("# The world's line: %.3f ppm against the kernel's clock, over %d looks.\n" % ((slope - 1) * 1e6, len(narrow)))
        out.write("frequency\t%.9e\n" % found)
        for _, operator in SERVERS:
            out.write("server\t%d\n" % operator)
        for _, row in sorted(rows):
            out.write(row + "\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
