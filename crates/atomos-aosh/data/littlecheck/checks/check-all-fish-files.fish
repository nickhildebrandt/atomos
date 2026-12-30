#RUN: fish=%fish %fish %s

set -l workspace_root (path resolve -- (status dirname)/../../../)
set -l fail_count 0
for file in (find $workspace_root/{etc,share,data} -name "*.fish")
    $fish -n $file; or set fail_count (math $fail_count + 1)
end

# No output is good output

# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: fish's
# benchmarks/ and build_tools/ are not taken, so the Shell's own etc/,
# share/ and data/ are read; and every file is read in every run, with no
# file of the run's time written into the source tree, so that the check's
# verdict depends on no earlier run (GPLv2 2(a) notice).
# And on 2026-12-29: the Shell's checks lie
# in its data/littlecheck/checks/ (what another crate reads of the Shell's
# lies in its data/, CONTRIBUTING section 5d rule 7), one directory deeper
# than fish's tests/checks/, so the Shell's root is three directories up
# (GPLv2 2(a) notice).
