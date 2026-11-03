# SPDX-License-Identifier: Apache-2.0
"""Whether an acceptance test's time is one of its own (Q-269, Q-286).

No fixed limit and no line beside a test: each test is held to what it took
before on this machine, in this tier -- the more runs, the better the measure.
What a test takes moves on purpose now and then: more asked of it, a
disturbance added. So the level a test is held to moves too, where three runs
in a row agree on another. A test is judged in the logarithm of its time,
where a run twice as slow is as far as one half as fast:

- its level: the median of its last LEVEL passing runs since its level last
  moved;
- its spread: the median of how far those lie from it, as a standard
  deviation would be had they been normal (1.4826 times it) -- never below
  this machine's own, pooled across every test, so that a test that happened
  to take the same time five times is not failed for a second more;
- a run more than FAILED spreads above its level, and a minute over it, fails;
- one more than SAID spreads above is said, and not failed;
- one of three runs in a row, each more than SAID spreads above the level
  before them and agreeing with each other within AGREED of its spreads,
  moves the level: it is said, and the three are the level from then.

A test is never failed for being quick. Fewer than FEWEST runs judge nothing.

Read on its standard input: a run's results, a line each -- the test, its
seconds, `ok` or `failed`. Said on its standard output, a line each: the
test, a verdict -- `new`, `ok`, `high`, `slow`, `moved` -- the result to keep
for the run, and the words. A failed test's time judges nothing: it is kept
as failed.

`--replay <history> <tier>` judges every run the history holds, in order, as
it would have been judged then, and says how many it would have failed.
"""

import math
import statistics
import sys

LEVEL = 20
FEWEST = 5
FAILED = 6.0
SAID = 3.0
AGREED = 3.0
MINUTE = 60.0
# Where this machine has too few runs to say its own spread: about a tenth.
UNSAID_SPREAD = 0.1
# The passing results a level is made of; `slow` failed the run.
PASSING = ("ok", "high", "moved")


def read(path):
    """The history: (when, tier, commit, seconds, result, test) a line."""
    out = []
    try:
        with open(path, encoding="utf-8") as history:
            for line in history:
                fields = line.rstrip("\n").split("\t")
                if len(fields) != 6:
                    continue
                when, tier, commit, seconds, result, test = fields
                # A line a run wrote with no time in it says nothing of how
                # long the test takes: it is passed over, not read as one.
                try:
                    taken = float(seconds)
                except ValueError:
                    continue
                out.append((when, tier, commit, taken, result, test))
    except FileNotFoundError:
        pass
    return out


def robust(values):
    """The median of `values`, and their spread about it."""
    middle = statistics.median(values)
    return middle, 1.4826 * statistics.median(abs(value - middle) for value in values)


def pooled(history, tier):
    """This machine's own spread, in the logarithm: of every passing run of
    every test from its test's median."""
    by_test = {}
    for _, at, _, seconds, result, test in history:
        if at == tier and result in PASSING:
            by_test.setdefault(test, []).append(math.log(seconds))
    away = []
    for logs in by_test.values():
        if len(logs) >= FEWEST:
            middle = statistics.median(logs)
            away.extend(value - middle for value in logs)
    if len(away) < 30:
        return UNSAID_SPREAD
    return robust(away)[1] or UNSAID_SPREAD


def runs_of(history, tier, test):
    """The test's runs in the tier, in order: its seconds and its result."""
    return [(seconds, result) for _, at, _, seconds, result, name in history
            if at == tier and name == test]


def level_of(runs):
    """The runs a test is held to: its passing ones since its level last
    moved -- the run that moved it and the two passing before it -- the
    last LEVEL of them, in the logarithm."""
    start = 0
    passing = [index for index, (_, result) in enumerate(runs)
               if result in PASSING or result == "slow"]
    for position, index in enumerate(passing):
        if runs[index][1] == "moved":
            start = passing[max(0, position - 2)]
    logs = [math.log(seconds) for seconds, result in runs[start:] if result in PASSING]
    return logs[-LEVEL:]


def judged(runs, seconds, floor):
    """The verdict on a run of `seconds` after `runs`, this machine's spread
    `floor`: the verdict, the result to keep, the words."""
    logs = level_of(runs)
    if len(logs) < FEWEST:
        return "new", "ok", f"{len(logs)} runs before, too few to judge by"
    middle, spread = robust(logs)
    spread = max(spread, floor)
    level = math.exp(middle)
    away = (math.log(seconds) - middle) / spread
    words = f"its level {level:.1f} s of {len(logs)}, {away:+.1f} spreads"
    if away <= SAID:
        return "ok", "ok", words
    # Three in a row above the level before them, agreeing: the level moved.
    before = [s for s, result in runs if result in PASSING or result == "slow"][-2:]
    three = before + [seconds]
    if (len(three) == 3
            and all((math.log(s) - middle) / spread > SAID for s in three)
            and max(map(math.log, three)) - min(map(math.log, three)) <= AGREED * spread):
        moved = statistics.median(three)
        return "moved", "moved", f"{words}: its level moved to {moved:.1f} s, as its last \
three runs agree"
    if away > FAILED and seconds - level > MINUTE:
        return "slow", "slow", f"{words}: no time of its own on this machine"
    return "high", "high", words


def judge(path, tier):
    history = read(path)
    floor = pooled(history, tier)
    for line in sys.stdin:
        test, seconds, result = line.split()
        if result != "ok":
            print(f"{test}\tfailed\tfailed\tfailed, which judges no time")
            continue
        verdict, kept, words = judged(runs_of(history, tier, test), float(seconds), floor)
        print(f"{test}\t{verdict}\t{kept}\t{words}")


def replay(path, tier):
    """Every run of the history judged as it would have been then."""
    history = read(path)
    seen = []
    counts = {}
    failed_runs = set()
    runs = set()
    for entry in history:
        when, at, commit, seconds, result, test = entry
        if at != tier:
            seen.append(entry)
            continue
        runs.add((when, commit))
        if result == "failed":
            seen.append(entry)
            continue
        verdict, kept, words = judged(runs_of(seen, tier, test), seconds, pooled(seen, tier))
        counts[verdict] = counts.get(verdict, 0) + 1
        if verdict == "slow":
            failed_runs.add((when, commit))
            print(f"slow\t{commit}\t{test}\t{seconds:.0f} s\t{words}")
        elif verdict == "moved":
            print(f"moved\t{commit}\t{test}\t{seconds:.0f} s\t{words}")
        seen.append((when, at, commit, seconds, kept, test))
    print(f"judged {sum(counts.values())}: {counts}; {len(failed_runs)} of {len(runs)} runs \
would have failed")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--replay"]:
        replay(sys.argv[2], sys.argv[3])
    else:
        judge(sys.argv[1], sys.argv[2])
