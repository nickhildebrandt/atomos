# 0209 -- The portal's judgment on a starved session

**Date:** 2026-12-22
**Question:** The desktop QEMU test's portal scene was refused on a gate VM
at a load of 111 on 64 ("the judgment of :1.41's call took longer than
1000000 microseconds", lanes calccaret and wlproto). What does the
compositor's judgment of a privileged call (decision 0219) wait for, how
long does it take on an idle, a busy and a starved machine, and does the
bound of decision 0219 point 4 as amended -- half the caller's 25 s --
serve the portal's own unit and refuse a shadowed one by its unit, never
by time, where the old 1 s refused?
**Answer:** **A judgment takes milliseconds; a starved session stretches
it to seconds, at the bus's answer of the manager's name right after the
manager reloaded its units, and the old second refused those calls.**
- With the processor to spare, or the person's own programs busy, a
  judgment took 2.5 to 12 ms (50 pictures): the session's slices share the
  processor by weight, and a busy app does not starve the bus, the
  manager or the compositor.
- With `user.slice` held to 20 % of a processor -- every process of the
  person's starved at once, as on the gate VM of the record -- 3 of the
  10 calls made right after a `daemon-reload` waited 5.48 s for the bus's
  answer to `GetNameOwner` and were refused by the second. Under the new
  bound, at 20 % and at 10 %, 40 of 40 calls were served or refused by
  their unit.
- A manager stopped for 1.5 s as the unit calls: the judgment took
  1.500 s, the installed unit's caller was served, the shadowed one's
  refused by its unit (3 and 3).
- At 5 % the judgment waited 19.6 to 28.8 s for the bus's or the
  manager's answer; `busctl`'s own 25 s ran out in 9 calls, and the
  compositor took two pictures for callers that had given up -- a capture
  under that starvation takes seconds by itself. No bound of the
  judgment helps there.
- The measured image's drop-in under `/etc/systemd/user` refuses the
  portal's unit: shown with a drop-in at the same place, refused as "read
  from /etc/systemd/user/atomos-.service.d/lab.conf, not from under /usr"
  in all four runs.

## 1. What was run

The laptop's desktop image, built as the effect stage builds it from
block portaljudgment's tree on QA's joint top `e596247da`, booted in QEMU
with the acceptance test's hardware (`its_hardware`: 2 processors, 3 GiB,
VGA, software rendering) on two gate VMs, each a Standard_D64ads_v7: 64
processors (AMD EPYC 9V45), 251 GiB, kernel 6.12.122+deb13-cloud-amd64 --
atomos-build2 (lab A) and atomos-build12 (labs B to D; its load 100 on 64
when lab B began). The guest runs systemd 257 and Debian's `dbus-daemon`
as the person's bus.

The lab test (appended to `crates/atomos-cli/tests/qemu.rs` for its runs,
never committed) boots the machine, lays the acceptance test's stand-in
portal unit under `/usr/lib/systemd/user/atomos-portal.service` -- a
oneshot of `session.slice` running `busctl --user call
de.ts13.atomos.Compositor /de/ts13/atomos/Compositor
de.ts13.atomos.Compositor.Screenshot Area iiuub 0 0 640 400 false` -- and
then, ten times per condition, as `ada` over SSH:

```sh
# the shadow: the portal's name from a unit file in the home
mkdir -p "$HOME/.config/systemd/user" && cp /usr/lib/systemd/user/atomos-portal.service "$HOME/.config/systemd/user/" && systemctl --user daemon-reload && { systemctl --user start atomos-portal.service; cat "$XDG_RUNTIME_DIR/atomos-portal.said"; } ; rm "$HOME/.config/systemd/user/atomos-portal.service" && systemctl --user daemon-reload
# the installed unit
systemctl --user start atomos-portal.service; cat "$XDG_RUNTIME_DIR/atomos-portal.said"
```

The conditions, each set as root or as `ada`:

- the guest's own load, lab A: `systemd-run --unit=lab-load sh -c 'n=$(( $(nproc) * 4 )); for i in $(seq $n); do (while :; do :; done) & done; wait'` (in `system.slice`);
- the person's programs busy, lab B: the same as `systemd-run --user` (in her `app.slice`);
- the manager stopped, lab B: the unit's `ExecStart=/bin/sh -c "(sleep 1.5; kill -CONT $$MANAGERPID) & kill -STOP $$MANAGERPID; exec busctl ..."`;
- a starved session, labs C and D: `systemctl set-property --runtime user.slice CPUQuota=20%` (then 10 % or 5 %).

Lab C was built with `JUDGED_WITHIN` set to 1 s, the old bound, and lab
A was started so; a sync of the amended tree to the same VM while lab A
built may have given it 12 s, which no judgment of it came near either
way. Labs B and D were built with the amended 12 s. The compositor's journal lines (`took a
picture ... judged in`, `refused a call ...`) are the oracle; `busctl`'s
answer is what the caller saw.

## 2. The numbers

| Condition | Bound | Pictures | Shadow refused by its unit | Refused by time | Judged in |
|---|---|---|---|---|---|
| the session unthrottled, the gate VM at a load of up to 100 on 64 | 1 s, 12 s | 40 of 40 | 40 of 40 | none | 2.5 to 12 ms |
| the person's programs busy, four per processor in her `app.slice` | 12 s | 10 of 10 | 10 of 10 | none | 2.5 to 6 ms |
| her manager stopped for 1.5 s (`SIGSTOP`) as the unit calls | 12 s | 3 of 3 | 3 of 3 | none | 1.500 s |
| `user.slice` held to 20 % of a processor | 1 s | 10 of 10 | 7 of 10 | 3, each waiting 5.48 s for the bus's answer of the manager's name, just after the manager's reload | 3 to 90 ms |
| the same | 12 s | 10 of 10 | 10 of 10 | none | 3 to 73 ms |
| `user.slice` at 10 % | 12 s | 10 of 10 | 10 of 10 | none | 3 to 96 ms |
| `user.slice` at 5 % | 1 s | 7 of 10 received (9 taken) | 4 of 10 | 6, waiting 19.6 to 26.4 s for the bus's answer of the manager's name or 21.1 to 28.8 s for the manager's of the unit; `busctl`'s own 25 s ran out in 9 calls, and one caller was gone before the bus was asked | 3 to 200 ms |

Each call's judgment, in milliseconds where not said otherwise (the
compositor's journal):

- lab A, the guest's `system.slice` busy, 1 s: 3.601, 12.276, 3.657, 7.985, 7.464, 3.63, 5.599, 8.273, 3.952, 3.989;
- lab B, the gate VM at a load of 100 on 64, 12 s: 2.554, 2.513, 2.563, 2.588, 3.527, 2.57, 2.751, 2.497, 2.47, 2.56;
- lab B, the manager stopped 1.5 s: 1.500486 s, 1.500108 s, 1.500407 s;
- lab B, `app.slice` busy: 2.528, 2.499, 2.466, 6.015, 5.83, 2.759, 2.595, 2.707, 3.772, 2.962;
- lab C, unthrottled, 1 s: 3.156, 2.906, 3.32, 3.355, 3.053, 3.377, 3.345, 2.869, 2.973, 3.504;
- lab C, 20 %, 1 s: 3.651, 3.702, 3.083, 3.294, 3.472, 3.077, 3.233, 90.27, 88.13, 3.355; refused by time after 5.485209 s, 5.482147 s and 5.48562 s, each waiting for the bus's answer of the manager's name, asked 0 ns into the judgment;
- lab C, 5 %, 1 s: pictures 3.438, 197.675, 106.308, 197.703, 194.42, 4.534, 98.167, 198.4, 199.562; refused by time waiting 26.40114 s and 21.696013 s and 19.601279 s for the bus's answer of the manager's name, 21.102788 s, 28.798866 s and 24.598502 s for the manager's answer of the unit;
- lab D, unthrottled, 12 s: 3.561, 3.256, 3.665, 3.568, 3.28, 4.765, 4.189, 3.272, 3.289, 3.76;
- lab D, 20 %, 12 s: 5.347, 4.411, 4.556, 73.363, 3.689, 4.196, 4.296, 3.001, 3.344, 3.06;
- lab D, 10 %, 12 s: 3.448, 3.356, 92.475, 96.088, 3.357, 2.834, 91.729, 63.268, 3.332, 3.25.

The manager's `GetAll` of the unit, timed by `busctl` right after a
reload: 7.6 to 17.9 ms unthrottled, 75 to 103 ms at 20 %, 299 to 396 ms at
10 %, 700 to 902 ms at 5 %. Its reloads took 109 to 285 ms unthrottled
and 0.9 to 2.9 s at 10 %. `dbus-daemon` said nothing in the journal.

## 3. Conclusion

The second of decision 0219 point 4 was a guess at an idle machine's
speed, not a bound of liveness: it refused calls a starved session
answered within seconds, and on exactly the shadow the acceptance test
checks by its unit. The amended bound, half the caller's 25 s, served or
refused 106 of 106 calls by their unit up to a session held to a tenth of
a processor. Below that, at a twentieth, the caller's own patience runs
out first.
