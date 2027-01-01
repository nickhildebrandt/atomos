# 0540 -- The Weather's memory in the desktop's QEMU test

**Date:** 2026-12-29
**Question:** What does the Weather hold once it has drawn its window and
idles alone in the session, on the desktop QEMU test's machine, and so
what is its budget beside the other apps' (measurement 0186)? And does
the session the image composes with the Weather and its forecast service
stay inside measurement 0193's shares?
**Answer:** **As much as the other apps: 132.1 and 130.1 MiB** of
proportional set size in two runs, median 131.1, idle on its welcome page,
drawing through Mesa's llvmpipe as every app of the test machine does --
the Clocks held 126.2 MiB and the Text Editor 131.7 MiB in the first run.
Its budget is 150 MiB: the largest run plus a tenth, rounded up to the
next 5 MiB, the rule of every app's row
(`crates/atomos-cli/tests/fixtures/desktop/memory-budgets.tsv`), which the
Weather's row joins when an image carries it: no image does yet, as the
Weather waits for its location service (roadmap M22.61, amended
2027-01-01). The
session with the Weather laid stays inside 0193's shares: idle, the
machine held 605.2 MiB (budget 770), the compositor's login session
143.6 MiB (250), the shell's parts 66.3 MiB (75). The forecast service is
no part of the person's session: a system service started by its socket
and its timer, in the workload's slice, ended a minute after its last
call, its own ceiling 96 MiB (decision 0206).

---

## Input

- **Tree:** develop `0812144e646` with the block sessioncompose staged
  (slice 1: the Weather and its forecast service carried).
- **Machine:** the desktop QEMU test's
  (`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`):
  3 GiB, two processors under KVM, QEMU's VGA, no GPU -- every app draws
  through Mesa's llvmpipe; the bounded fixture with ada's session.
- **Hosts:** atomos-build14, 2026-12-29, through `vm-qemu.sh`: the run
  that blessed the Weather's reference picture (first), and the run that
  held the test to it and to the budget (second).
- **Method:** the test's own (`acceptance::memory_budgets::an_app_s_memory`):
  each app started alone in ada's second login, its window drawn and
  still, then the proportional set size of its unit's processes, read
  from `smaps_rollup` as root.

## Results

| App | PSS (KiB) | PSS (MiB) | Budget (MiB) |
| --- | --- | --- | --- |
| atomos-archive-manager | 128,530 | 125.5 | 155 |
| atomos-calculator | 138,418 | 135.1 | 175 |
| atomos-camera | 139,042 | 135.7 | 175 |
| atomos-clocks | 129,312 | 126.2 | 160 |
| atomos-console | 135,880 | 132.6 | 170 |
| atomos-files | 142,899 | 139.5 | 180 |
| atomos-sound-recorder | 125,789 | 122.8 | 160 |
| atomos-system-monitor | 136,258 | 133.0 | 170 |
| atomos-system-settings | 139,756 | 136.4 | 175 |
| atomos-text-editor | 134,900 | 131.7 | 165 |
| **atomos-weather** | **135,323** | **132.1** | **150** |
| atomos-weather, the second run | 133,314 | 130.1 | 150 |

The session idle, no app: 605.2 MiB held (in use less the processors'
free lists), the compositor's login session 143.6 MiB, the shell's parts
66.3 MiB.

## Interpretation

The Weather is an app like the others: what it holds is the renderer's,
as 0186 found of every app, and its own code is a few MiB of it. Every
other app read 5 to 21 MiB below its row's median in the same run (the
rows rest on 0186's runs of an earlier session); the Weather's budget
rests on these two runs alone, so it is the tightest of the rows -- a run that
reads it above 150 MiB is a reason to measure it again over several runs,
not to raise it unread.

## Limits

Two runs, the other apps' in the first. The forecast service's memory is not read here: it does not run
while the Weather shows its welcome page, and its ceiling rests on its own
measurement (decision 0206, `atomos_forecasts_interface::ceilings`).
