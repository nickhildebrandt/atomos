# SPDX-License-Identifier: Apache-2.0
"""The synproxyack lab's loop on the build VM itself, as the gates run the
claim (no guest, no tracing):

    python3 -I docs/measurements/0354-the-syn-proxy-s-probe-judged-by-the-tracker/synproxyack/hostloop.py <label> <runs> <at once> <test>...

Builds the filtering oracles, runs each named test <runs> times, <at once>
at a time (every test of the list per run), and keeps the output of every
red run and the synproxy/handed/connected lines of every run.
Outputs: lab-out/<label>/ in the block directory.
"""

import concurrent.futures
import json
import subprocess
import sys
import time
from pathlib import Path


def built():
    done = subprocess.run(["cargo", "test", "--locked", "-p", "atomos-modules", "--test", "filtering",
                           "--no-run", "--message-format=json"],
                          stdout=subprocess.PIPE, text=True, check=True)
    for line in done.stdout.splitlines():
        record = json.loads(line)
        if record.get("reason") == "compiler-artifact" and record.get("executable") \
                and record["target"]["name"] == "filtering":
            return record["executable"]
    raise SystemExit("no filtering test binary")


def main():
    label, runs, par, tests = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4:]
    out = Path.cwd() / "lab-out" / label
    out.mkdir(parents=True, exist_ok=True)
    binary = built()
    listed = subprocess.run([binary, "--list", "--ignored"], capture_output=True, text=True, check=True).stdout
    for test in tests:
        if f"{test}: test" not in listed:
            raise SystemExit(f"{test} not listed")

    def one(job):
        n, test = job
        began = time.monotonic()
        done = subprocess.run(["timeout", "300", binary, "--exact", test, "--include-ignored",
                               "--nocapture"],
                              capture_output=True, text=True)
        took = time.monotonic() - began
        text = done.stdout + done.stderr
        ok = done.returncode == 0 and f"test {test} ... ok" in text
        keep = [l for l in text.splitlines()
                if l.startswith(("synproxy: ", "handed on: ", "connected: ", "again: ", "tracked: "))]
        if not ok:
            (out / f"red-{n:04}-{test[:40]}.txt").write_text(text)
        return n, test, ok, done.returncode, took, keep

    jobs = [(n, test) for n in range(runs) for test in tests]
    reds = {test: 0 for test in tests}
    with open(out / "runs.txt", "w") as log, concurrent.futures.ThreadPoolExecutor(par) as pool:
        for n, test, ok, code, took, keep in pool.map(one, jobs):
            reds[test] += not ok
            log.write(f"{n} {test} {'ok' if ok else 'RED'} exit {code} {took:.1f}s | {' | '.join(keep)}\n")
            log.flush()
    # The next sync of the tree to the VM removes lab-out: say everything on stdout too.
    sys.stdout.write((out / "runs.txt").read_text())
    for red in sorted(out.glob("red-*.txt")):
        print(f"==== {red.name}")
        sys.stdout.write(red.read_text())
    print(f"@@hostloop {label} runs {runs} at once {par}: " + ", ".join(f"{t} red {r}" for t, r in reds.items()))


if __name__ == "__main__":
    main()
