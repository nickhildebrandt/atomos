# SPDX-License-Identifier: Apache-2.0
"""Lab: run one command, print its wall time in ns and its peak RSS in kB."""
import os, sys, time
start = time.perf_counter_ns()
pid = os.fork()
if pid == 0:
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, 1); os.dup2(devnull, 2)
    os.execv(sys.argv[1], sys.argv[1:])
_, status, usage = os.wait4(pid, 0)
elapsed = time.perf_counter_ns() - start
print(f"{elapsed}\t{usage.ru_maxrss}\t{os.waitstatus_to_exitcode(status)}")
