# 0519 -- The fuzz stage all at once against admitted by the machine

**Date:** 2026-12-29
**Question:** The fuzz stage started one run of AFL for every target at
once -- 545 on this day -- and on atomos-build17 stood the host still from
05:30 to 05:33, and on atomos-build2 took the memory a QEMU run of another
lane held. What does each target's run get, in executions, and what does the
host go through, when the stage runs them through the run's one admission
(`atomos_ci::fuzzing`, REQ-CI-6174) -- as many at once as the processors,
each only where the host has its memory free, each for its share of the
campaign -- against all of them at once, on the same build, on the same
host? And what does a run of AFL hold, which the admission estimates a
target by where it never ran?
**Answer:** **Admitted, the host kept its memory in every round, and the
targets made more executions than all at once where the host was theirs
alone, fewer where other lanes' work shared it.** On atomos-build20, two
rounds each way on one build, all 545 targets, the stage given the host's
64 processors: 99.5 M executions admitted against 61.2 M all at once (1.63
and 1.62 a round; the median target 1.73 times its own); the admitted runs
got more of the processors (5,069 and 4,059 processor-seconds against 3,835
and 3,159) and made more of each (10,676 and 11,173 executions a
processor-second against 8,640 and 8,872). On atomos-build16, under the
block's final rule -- each target its share of the campaign on the host's
64 processors, 15 s, 48 at once as the stage is granted under `vm-run.sh`
and `vm-gate.sh` -- on a host other lanes held at a load of 118 when the
run was placed, the admitted runs got 3,591 processor-seconds against all
at once's 6,206 and made 0.55 times its executions (38.2 M against
68.9 M; 505 of 545 targets fewer, the median 0.55 times its own), at about
the same executions a processor-second (10,636 against 11,105): 48
runnable runs at nice 19 get less of a busy host than 545 do. Their runs
took 191 s against all at once's 128 s -- the 63 s the grant of 48 of 64
costs, within the 192 s the rule bounds them by. All at once, the host's
memory ran down to 42.9 GiB free on atomos-build20 and 41.5 GiB on
atomos-build13, its memory pressure to 68 % of the time fully stalled on
atomos-build13, and
a ticker at nice 19 missed its 50 ms tick 87 times by over 200 ms on
atomos-build20, by up to 849 ms; admitted, at least 150 GiB stayed free in
every round, but the pressure was not nil -- fully stalled up to 18.22 % of
the time on atomos-build21, 2.58 % on atomos-build2 -- and the ticker missed
a tick by over 200 ms in two of five admitted stages, by 273 ms and 209 ms.
The brief's test, no standstill over 200 ms beside the stage, is therefore
not met as written: the recorder ran at the run's nice 19, not at normal
priority, so a gap there may be a wait for a processor behind other lanes'
work as well as the host's standstill, and it was not run again at normal
priority. 59 targets of 545 made fewer executions admitted than all at once
over atomos-build20's two rounds, why not measured. A run of AFL held at
most 406 MiB that the kernel could not give back at once (median 333 MiB),
so a target never measured is admitted at 448 MiB. The runs also saved
crashes of five targets, two of them all at once as well: findings of the
product, not of the stage.

## Input

The tree of block fuzzsmokebound on `bac338b08a0` (its staged change, as
each run synced it), 545 targets under `fuzz/targets/`, their corpora under
`fuzz/corpus/`, 16,296 seeds. One instrumented build of every target per
host, as the stage builds it, with the debug information compressed (block
depdebuginfo's flag):

    RUSTFLAGS="-C target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib" \
      cargo afl build --manifest-path fuzz/Cargo.toml --target-dir fuzz/target-afl

The rounds on atomos-build13 and atomos-build2 were built without the
compression flag, which block depdebuginfo measured to change the programs'
size and about 3 % of the processor's time, not what a run holds.

## Hardware

Azure build VMs, each shared with other lanes' builds and tests as every
gate is: AMD EPYC 9V45, 64 logical processors, 251.7 GiB of memory
(`MemTotal` 263,914,204 kB), Debian 13, kernel 6.12.122+deb13-cloud-amd64;
cargo-afl 0.18.2 with AFL++ 4.40c. The hosts: atomos-build20 (the two
rounds of the answer), atomos-build16 (the round of the final rule),
atomos-build13, atomos-build2 and atomos-build21.
Each run's load average is in its row below: the hosts were never idle.

## Command lines

Each measurement ran as one command of the block's on the VM
(`vm-run.sh <worktree> -- bash fsb-measure/measure.sh <mode>`, under
`nice -n 19`, in the lane's own unit), the scratch script kept with the
block's report; what it ran:

- **All at once** (the stage before this block, its loop verbatim): the
  seeds measured by that stage's `ci/fuzz-seeds.py measure` (its AFL
  timeouts), then, in a scope of the person's own
  (`systemd-run --user --scope --slice-inherit -p Delegate=yes`), for every
  target in the background at once:

      AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_NO_STARTUP_CALIBRATION=1 AFL_FORKSRV_INIT_TMOUT=60000 \
        timeout 270 cargo afl fuzz -i fuzz/corpus/<target> -o <out>/<target> -t <its ms> -V 120 \
        fuzz/target-afl/debug/<target>

  started only once the host had 170 GiB available and a load below 128,
  waited for up to 15 minutes, and stopped by a guard if `MemAvailable`
  fell below 16 GiB (it never did).
- **Admitted** (this block): the whole stage, `cargo xtask ci fuzz`, with
  `ATOMOS_FUZZ_SECONDS` unset (120 s): the build again (fresh), the seeds
  measured, then `cargo xtask fuzzing run`: each target 15 s
  (`ceil(120 * 64 / 545)`), 64 at once at most, each admitted only where
  the host had free its estimate beside 4 GiB. On atomos-build20 and
  atomos-build21 the block's tree then took the processors available, 64,
  for both the share and the runs at once. On atomos-build2 an earlier
  rule took the 48 cores the driver grants the stage under `vm-run.sh`
  (`CARGO_BUILD_JOBS`, REQ-CI-358) for both: each target 11 s, 48 at once.
  The block's final rule, measured on atomos-build16: the share on the
  host's processors (`ATOMOS_CI_CORES` where told, else the processors
  available, 64), the runs at once on the grant, 48 -- each target 15 s,
  48 at once, in twelve rounds of 15 s at most.
- **The recorder:** a bash loop that forks nothing, waking every 50 ms
  (`read -t 0.05` on an empty pipe) and writing a line where the gap since
  its last wake passed 250 ms -- a standstill of over 200 ms -- with
  `MemAvailable`, `/proc/pressure/memory` and the load; every second the
  same as a tick. It ran at the run's nice 19, so a gap is the host's
  standstill or a wait for a processor behind other lanes' work; the
  memory pressure beside it tells which.
- **Processor time:** every second, `usage_usec` of the scope's `cpu.stat`
  -- all at once, the scope above; admitted, `atomos-fuzz-*.scope`, which
  holds the runs of AFL alone -- the last read before the scope ended.
- **The runs alone** (atomos-build16 only): the span the same scope was
  seen in by the ticker's one-second reads, its first to its last; the
  earlier admitted rounds kept the stage's wall alone, build and seeds
  with the runs. All at once, the runs are the round's wall.
- **Executions** of each target: `execs_done` of its `fuzzer_stats`; how
  each run ended, the status the stage keeps (`<target>.status` before,
  the first word of `<target>.done` admitted); what each run held, the
  third word of `<target>.done`, the most its control groups held that the
  kernel could not give back at once.
- **Crashes:** the inputs under each target's `default/crashes/`.

## Results

### The runs

| Host, run | Mode | Load at start | Wall (s) | The runs alone (s) | Processor (s) | Executions | Executions a processor-second | Gaps over 200 ms (longest) | Least `MemAvailable` (MiB) | Most `full avg10` | Most a run held (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| atomos-build20, round 1 | all at once | 100 | 146 | 146 | 3,835 | 33,135,455 | 8,640 | 81 (849 ms) | 43,941 | 33.18 | -- |
| atomos-build20, round 1 | admitted, 64 processors | 588 | 434 (the stage) | not kept | 5,069 | 54,114,575 | 10,676 | 0 | 159,825 | 1.35 | 393 |
| atomos-build20, round 2 | all at once | 123 | 136 | 136 | 3,159 | 28,026,001 | 8,872 | 6 (744 ms) | 63,069 | 8.72 | -- |
| atomos-build20, round 2 | admitted, 64 processors | 455 | 241 (the stage) | not kept | 4,059 | 45,350,566 | 11,173 | 1 (273 ms) | 200,676 | 0.09 | 365 |
| atomos-build21 | all at once | 68 | 128 | 128 | -- | 57,437,452 | -- | 0 | 75,614 | 24.45 | -- |
| atomos-build21 | admitted, 64 processors | 278 at the gap | 453 (the stage) | not kept | -- | 32,001,823 | -- | 1 (209 ms) | 203,553 | 18.22 | 354 |
| atomos-build2 | all at once | 121 | 133 | 133 | -- | 56,429,147 | -- | 0 | 68,764 | 51.31 | -- |
| atomos-build2 | admitted, 48 processors | -- | 401 (the stage) | not kept | -- | 41,708,914 | -- | 0 | 199,469 | 2.58 | 406 |
| atomos-build13 | all at once | -- | 145 | 145 | -- | 28,323,773 | -- | 14 (469 ms) | 42,516 | 68.26 | -- |
| atomos-build16 | all at once | 39 | 131 | 128 | 6,206 | 68,915,617 | 11,105 | 1 (2,967 ms) | 55,018 | 0.94 | -- |
| atomos-build16 | admitted, final rule: share on 64, 48 at once | 529 | 365 (the stage) | 191 | 3,591 | 38,191,544 | 10,636 | 0 | 154,099 | 0.70 | 365 |

A gap's length here is past the 50 ms tick: the recorder's 899 ms gap is a
standstill of 849 ms. An admitted round's load at its start is mostly the
load average of the all-at-once round just before it, which decays over
a minute; the all-at-once rounds started only below a load of
128. Every run of every target ended 0 in every round: no
run was cut, and no status 124 was seen. The admitted rows' wall is the
whole stage -- the build found fresh, 16,296 seeds measured, then the runs
-- and is not to be set against the all-at-once rows' wall, which is their
runs alone (on atomos-build16 the wall of 131 s held 128 s of runs); the
column beside it sets runs against runs, measured on atomos-build16 only.
There the admitted runs took 191 s, within the 192 s the final rule bounds
them by (twelve rounds of 15 s and a second each), and 63 s more than all
at once: the cost of running 48 at once where the share is counted on 64.
On the earlier admitted rounds the runs alone were not kept; given all 64
processors their bound is nine rounds of 15 s and a second each, 144 s.
On atomos-build2 an earlier rule counted the share on the cores the driver
grants, 48 -- three quarters of the VM's, as `vm-run.sh` sets
`CARGO_BUILD_JOBS` for cargo's builds -- so each target had 11 s, and the
executions fell to 0.74 of all at once, about the 48 of 64; the final rule
counts it on the host's 64. On atomos-build16 the 2,967 ms gap fell in the
all-at-once round before its runs held memory, with 186 GiB free and no
memory pressure (`full avg10` 0.00), the load 87: not the memory. On
atomos-build13 the first admitted run ended
143 before any target ran: `control-groups lay` refused a scope that held a
third process, a forked shell of the command substitution, which the stage
now replaces by the driver itself (`exec`).

### Each target, atomos-build20

Executions of every target, all at once and admitted, both rounds; the
ratio is of both rounds' sums; the most a run held, of both admitted
rounds; the crashes AFL saved, by round.

| Target | Before, round 1 | After, round 1 | Before, round 2 | After, round 2 | After / before, both rounds | Most held after (MiB) | Crashes saved |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `account_processes` | 32849 | 149140 | 91380 | 149922 | 2.41 | 333 | - |
| `analyse_graph` | 10576 | 82737 | 11971 | 21253 | 4.61 | 333 | - |
| `apply_layer` | 56570 | 108597 | 70904 | 118684 | 1.78 | 349 | - |
| `check_behaviour_catalogue` | 2861 | 9923 | 4492 | 14906 | 3.38 | 43 | - |
| `check_boot_entry` | 41231 | 103939 | 36233 | 88093 | 2.48 | 333 | - |
| `check_bounded_body` | 139726 | 173296 | 62141 | 105427 | 1.38 | 332 | - |
| `check_capture` | 9840 | 30760 | 15877 | 33323 | 2.49 | 27 | - |
| `check_ci_lists` | 8160 | 39502 | 32356 | 35438 | 1.85 | 348 | - |
| `check_clocks_records` | 69053 | 87850 | 53343 | 83123 | 1.40 | 349 | - |
| `check_conformance` | 166 | 643 | 243 | 857 | 3.67 | 42 | - |
| `check_dependency_rules` | 2808 | 5686 | 4046 | 12512 | 2.66 | 43 | - |
| `check_dmabuf_layout` | 148076 | 195024 | 52966 | 130931 | 1.62 | 332 | - |
| `check_dmabuf_params` | 100695 | 152312 | 46275 | 129367 | 1.92 | 332 | - |
| `check_edac_labels` | 107816 | 143579 | 69083 | 123985 | 1.51 | 332 | - |
| `check_giac_input` | 46349 | 145682 | 35277 | 124963 | 3.32 | 332 | - |
| `check_machine` | 11012 | 30409 | 14941 | 30033 | 2.33 | 38 | - |
| `check_moment` | 68082 | 105128 | 57991 | 119334 | 1.78 | 333 | - |
| `check_openssh_private_key` | 68846 | 118120 | 82180 | 106001 | 1.48 | 334 | - |
| `check_password` | 31594 | 87129 | 36353 | 68900 | 2.30 | 334 | - |
| `check_polkit_request` | 81755 | 85413 | 82358 | 83105 | 1.03 | 333 | - |
| `check_prefix` | 84227 | 173015 | 62952 | 127509 | 2.04 | 332 | - |
| `check_sealed_key` | 28649 | 98929 | 33013 | 94716 | 3.14 | 332 | - |
| `check_shm_buffer` | 82046 | 191223 | 63395 | 116293 | 2.11 | 332 | - |
| `check_specification` | 1852 | 9784 | 4608 | 13992 | 3.68 | 38 | - |
| `check_text_input` | 83594 | 172729 | 106619 | 160255 | 1.75 | 348 | - |
| `check_texture_upload` | 93520 | 165658 | 94210 | 135030 | 1.60 | 334 | - |
| `check_tsv_table` | 65909 | 130006 | 48956 | 106487 | 2.06 | 333 | - |
| `check_viewport` | 147399 | 180950 | 105828 | 164386 | 1.36 | 332 | - |
| `combine_multiprecision_numbers` | 15850 | 57814 | 13265 | 67843 | 4.32 | 28 | - |
| `decode_bzip2` | 30965 | 95385 | 57180 | 75416 | 1.94 | 342 | - |
| `decode_ccitt` | 12467 | 44041 | 33166 | 40767 | 1.86 | 357 | - |
| `decode_certificate` | 39519 | 67644 | 40611 | 71920 | 1.74 | 335 | - |
| `decode_dct_in_pdf` | 32442 | 60794 | 32573 | 55570 | 1.79 | 336 | - |
| `decode_deflate` | 69276 | 125824 | 60982 | 119208 | 1.88 | 349 | - |
| `decode_encrypted_key` | 75192 | 150565 | 75884 | 125038 | 1.82 | 335 | - |
| `decode_firmware_logo` | 75394 | 116642 | 74105 | 132495 | 1.67 | 348 | - |
| `decode_jbig2` | 27569 | 13290 | 12869 | 12786 | 0.64 | 37 | - |
| `decode_jpeg` | 22799 | 97700 | 45401 | 75381 | 2.54 | 336 | - |
| `decode_jpeg2000` | 7096 | 32540 | 2606 | 38962 | 7.37 | 334 | - |
| `decode_key` | 46402 | 85043 | 29803 | 69398 | 2.03 | 335 | - |
| `decode_pdf_filter` | 20461 | 78281 | 28080 | 74555 | 3.15 | 335 | - |
| `decode_picture_jpeg` | 23739 | 35015 | 15261 | 39530 | 1.91 | 334 | - |
| `decode_picture_png` | 6762 | 7632 | 10927 | 3211 | 0.61 | 31 | - |
| `decode_postscript_strings` | 31684 | 130474 | 63860 | 134496 | 2.77 | 333 | - |
| `decode_ppmd` | 2492 | 1234 | 1548 | 1271 | 0.62 | 29 | - |
| `decode_qr_symbol` | 108 | 225 | 62 | 511 | 4.33 | 28 | - |
| `decode_rar4` | 15920 | 63984 | 64698 | 52537 | 1.45 | 355 | - |
| `decode_rar5` | 19646 | 49984 | 35793 | 42752 | 1.67 | 338 | - |
| `decode_rar_parts` | 39482 | 65322 | 32365 | 62570 | 1.78 | 333 | - |
| `decode_s3_chunked` | 75360 | 38798 | 30127 | 67844 | 1.01 | 351 | - |
| `decode_scanned_page` | 23130 | 47482 | 29104 | 86921 | 2.57 | 337 | - |
| `decode_thumbnail` | 48942 | 106118 | 59078 | 77804 | 1.70 | 365 | - |
| `decode_xz` | 57550 | 149751 | 53580 | 89459 | 2.15 | 343 | - |
| `decode_zstd` | 67658 | 104227 | 56622 | 84765 | 1.52 | 353 | - |
| `derive_index` | 40430 | 106842 | 57885 | 110346 | 2.21 | 333 | - |
| `describe_camera` | 35370 | 96093 | 68756 | 93436 | 1.82 | 349 | - |
| `dial_pppoe` | 59713 | 101966 | 43070 | 69851 | 1.67 | 350 | - |
| `drive_acme_server` | 5530 | 3729 | 5313 | 3626 | 0.68 | 30 | - |
| `drive_clipboard_history` | 11651 | 28337 | 18701 | 20548 | 1.61 | 340 | - |
| `drive_compositor` | 439 | 4266 | 1452 | 5990 | 5.42 | 34 | - |
| `drive_data_control` | 10246 | 22418 | 16779 | 17207 | 1.47 | 337 | - |
| `drive_dbus_broker` | 7503 | 18070 | 10065 | 21974 | 2.28 | 333 | - |
| `drive_dhcp4_client` | 26984 | 71740 | 24450 | 76848 | 2.89 | 333 | - |
| `drive_fractional_scale` | 15956 | 30780 | 25483 | 26105 | 1.37 | 339 | - |
| `drive_launcher_entries` | 70631 | 121244 | 68670 | 80648 | 1.45 | 333 | - |
| `drive_migrations` | 2662 | 3004 | 4057 | 3891 | 1.03 | 30 | - |
| `drive_ntp_system` | 7975 | 8192 | 9331 | 9874 | 1.04 | 29 | - |
| `drive_pacing` | 9311 | 27490 | 16708 | 28265 | 2.14 | 337 | - |
| `drive_pointer_gestures` | 9297 | 29750 | 15190 | 14287 | 1.80 | 342 | after1 1 |
| `drive_pooler_engine` | 26597 | 115339 | 36310 | 78377 | 3.08 | 349 | - |
| `drive_presentation` | 14989 | 26809 | 16963 | 30284 | 1.79 | 338 | - |
| `drive_secret_service` | 18177 | 93439 | 50295 | 108601 | 2.95 | 335 | - |
| `drive_security_context` | 24589 | 32925 | 29350 | 38908 | 1.33 | 336 | - |
| `drive_selections` | 10997 | 21770 | 15771 | 28967 | 1.90 | 337 | - |
| `drive_session_lock` | 11264 | 29393 | 10353 | 30369 | 2.76 | 345 | - |
| `drive_session_management` | 10947 | 33626 | 21511 | 27708 | 1.89 | 352 | - |
| `drive_shell_desktop` | 38431 | 108859 | 32632 | 139541 | 3.50 | 333 | - |
| `drive_toplevel_tag` | 13853 | 26535 | 16503 | 28138 | 1.80 | 361 | - |
| `drive_viewporter` | 3912 | 22049 | 18049 | 32799 | 2.50 | 341 | - |
| `drive_xdg_activation` | 8705 | 27196 | 20914 | 30691 | 1.95 | 353 | - |
| `drive_xdg_shell` | 8301 | 35264 | 32099 | 34167 | 1.72 | 337 | - |
| `edit` | 44322 | 92290 | 40774 | 121552 | 2.51 | 335 | - |
| `escape_terminal_text` | 33148 | 76325 | 34064 | 62620 | 2.07 | 335 | - |
| `evaluate_expression` | 5130 | 9185 | 6075 | 6800 | 1.43 | 30 | - |
| `find_elf_section` | 110041 | 142450 | 60122 | 116976 | 1.52 | 332 | - |
| `follow_bluez_objects` | 64530 | 104325 | 44304 | 103487 | 1.91 | 349 | - |
| `follow_wayland_log` | 70903 | 78104 | 71681 | 106211 | 1.29 | 333 | - |
| `frame_link_response` | 464 | 1294 | 801 | 1709 | 2.37 | 27 | - |
| `hold_the_fixed_stack` | 64651 | 155408 | 50752 | 153225 | 2.67 | 333 | - |
| `hold_zfs_answers` | 46019 | 99607 | 51230 | 98011 | 2.03 | 333 | - |
| `judge_admission` | 61565 | 112535 | 50878 | 85320 | 1.76 | 335 | - |
| `judge_ci_times` | 83350 | 95382 | 45556 | 105419 | 1.56 | 333 | - |
| `judge_commit_message` | 18265 | 76796 | 44777 | 63312 | 2.22 | 337 | - |
| `judge_configure_options` | 6995 | 7287 | 5113 | 7168 | 1.19 | 29 | - |
| `judge_partial_answer` | 58228 | 110149 | 62222 | 113869 | 1.86 | 349 | - |
| `judge_proxy_heads` | 37692 | 92664 | 48430 | 123895 | 2.51 | 350 | - |
| `lex_sql` | 24253 | 81943 | 36205 | 113937 | 3.24 | 333 | - |
| `list_cargo_dependency_file` | 105118 | 85151 | 45221 | 84272 | 1.13 | 333 | - |
| `list_git_index` | 43943 | 136704 | 76037 | 117749 | 2.12 | 333 | - |
| `make_image_caches` | 17902 | 30371 | 24279 | 32416 | 1.49 | 333 | - |
| `match_text` | 28408 | 92389 | 43633 | 116937 | 2.91 | 333 | - |
| `merge_cargo_locks` | 81473 | 124355 | 53972 | 111856 | 1.74 | 334 | - |
| `merge_fold_sides` | 14615 | 33583 | 31845 | 19892 | 1.15 | 28 | - |
| `negotiate_ppp` | 103321 | 94555 | 33749 | 99340 | 1.41 | 333 | - |
| `open_quic_packet` | 30306 | 35930 | 27447 | 38041 | 1.28 | 335 | - |
| `paint_display_list` | 1381 | 1792 | 5196 | 2786 | 0.70 | 47 | - |
| `pin_grundschutz_catalogue` | 60442 | 153450 | 49526 | 95960 | 2.27 | 334 | - |
| `pin_release_content` | 61618 | 58569 | 40147 | 80196 | 1.36 | 351 | - |
| `read_access_record` | 55486 | 93878 | 73838 | 96533 | 1.47 | 333 | - |
| `read_accounts_line` | 90694 | 149917 | 46256 | 111151 | 1.91 | 333 | - |
| `read_acme_problem` | 56000 | 121772 | 61183 | 179834 | 2.57 | 333 | - |
| `read_acme_request` | 79561 | 94480 | 79149 | 97246 | 1.21 | 335 | - |
| `read_activation_token` | 48640 | 156813 | 96936 | 168570 | 2.24 | 332 | - |
| `read_administrator_key` | 87319 | 179624 | 56469 | 112488 | 2.03 | 335 | - |
| `read_administrator_list` | 300745 | 137346 | 59339 | 126121 | 0.73 | 334 | - |
| `read_allowed_skips` | 41931 | 128777 | 33395 | 143586 | 3.62 | 332 | - |
| `read_answer_line` | 71143 | 99920 | 32703 | 126347 | 2.18 | 348 | - |
| `read_app_memory` | 46803 | 138544 | 48930 | 124901 | 2.75 | 333 | - |
| `read_ar` | 103892 | 107120 | 73695 | 84388 | 1.08 | 348 | - |
| `read_archive_answer` | 82433 | 87131 | 81751 | 108451 | 1.19 | 349 | - |
| `read_arp_packet` | 56026 | 130568 | 92634 | 150285 | 1.89 | 332 | - |
| `read_audit_record` | 30971 | 113222 | 45153 | 84371 | 2.60 | 349 | - |
| `read_authenticode` | 51845 | 86251 | 30548 | 88659 | 2.12 | 333 | - |
| `read_authority_policy` | 34405 | 72334 | 36023 | 91399 | 2.32 | 334 | - |
| `read_authority_script` | 59275 | 96386 | 36335 | 100611 | 2.06 | 333 | - |
| `read_authority_subject` | 114189 | 108501 | 63701 | 92204 | 1.13 | 348 | - |
| `read_authority_table` | 21098 | 99070 | 42371 | 118565 | 3.43 | 338 | - |
| `read_autoconf_log` | 1478 | 1035 | 1403 | 1065 | 0.73 | 30 | - |
| `read_backup_list` | 46249 | 80585 | 56146 | 116722 | 1.93 | 334 | - |
| `read_backup_request` | 58569 | 95327 | 69348 | 110184 | 1.61 | 333 | - |
| `read_bench_readings` | 84866 | 101336 | 77241 | 138935 | 1.48 | 333 | - |
| `read_bench_timeline` | 62263 | 122707 | 49534 | 173386 | 2.65 | 333 | - |
| `read_bless_list` | 61151 | 115499 | 70041 | 104062 | 1.67 | 333 | - |
| `read_boot_count` | 85900 | 137420 | 71291 | 143624 | 1.79 | 333 | - |
| `read_brake_approval` | 39442 | 96342 | 66145 | 97775 | 1.84 | 334 | - |
| `read_brake_clock` | 69303 | 106659 | 59889 | 107641 | 1.66 | 333 | - |
| `read_brake_kept` | 99454 | 113802 | 83719 | 99750 | 1.17 | 333 | - |
| `read_brake_ledger` | 41439 | 110936 | 51684 | 116567 | 2.44 | 334 | - |
| `read_brake_limits` | 53934 | 124815 | 76414 | 116567 | 1.85 | 332 | - |
| `read_bss_ies` | 55290 | 112565 | 97503 | 135273 | 1.62 | 333 | - |
| `read_build_record` | 31623 | 25877 | 16555 | 67415 | 1.94 | 337 | - |
| `read_bus_controller` | 45724 | 76255 | 59546 | 88541 | 1.57 | 349 | - |
| `read_bus_policy` | 66968 | 118004 | 38417 | 146581 | 2.51 | 333 | - |
| `read_cache_manifest` | 156125 | 103990 | 79956 | 113348 | 0.92 | 333 | - |
| `read_cache_root` | 61767 | 83399 | 37901 | 96909 | 1.81 | 333 | - |
| `read_calculator_answer` | 67397 | 114585 | 65643 | 150523 | 1.99 | 332 | - |
| `read_calculator_question` | 63512 | 123088 | 60713 | 117651 | 1.94 | 332 | - |
| `read_canonical_json` | 73940 | 134984 | 50260 | 157312 | 2.35 | 333 | - |
| `read_capture` | 98327 | 117517 | 56737 | 94876 | 1.37 | 349 | - |
| `read_cargo_configuration` | 74968 | 89966 | 62834 | 94498 | 1.34 | 334 | - |
| `read_cargo_lock` | 21221 | 52284 | 30742 | 91991 | 2.78 | 333 | before1 2, after1 2, before2 4, after2 4 |
| `read_cargo_manifest` | 7291 | 13869 | 7065 | 15684 | 2.06 | 31 | - |
| `read_cargo_tree` | 36940 | 107020 | 49274 | 116226 | 2.59 | 333 | - |
| `read_catalogue` | 17827 | 30067 | 28248 | 43426 | 1.60 | 337 | - |
| `read_cbor` | 81777 | 117315 | 47303 | 127129 | 1.89 | 349 | - |
| `read_character_database` | 728 | 772 | 2199 | 953 | 0.59 | 29 | - |
| `read_ci_command` | 78720 | 98803 | 47133 | 97598 | 1.56 | 349 | - |
| `read_ci_host` | 86377 | 131407 | 27812 | 103409 | 2.06 | 333 | - |
| `read_ci_test_log` | 46074 | 123390 | 55945 | 85783 | 2.05 | 349 | - |
| `read_clock_record` | 72999 | 113696 | 53986 | 151607 | 2.09 | 332 | - |
| `read_cluster_authorities` | 54263 | 122726 | 52748 | 35821 | 1.48 | 336 | - |
| `read_cmake_cache` | 19715 | 27100 | 16732 | 38570 | 1.80 | 29 | - |
| `read_cmap` | 44930 | 121220 | 47240 | 102672 | 2.43 | 349 | - |
| `read_cmdline` | 36838 | 97542 | 38541 | 93288 | 2.53 | 333 | - |
| `read_cms` | 26688 | 221079 | 30790 | 163710 | 6.69 | 335 | - |
| `read_command_line` | 46757 | 104529 | 32546 | 127344 | 2.92 | 333 | - |
| `read_commit` | 25403 | 104220 | 55460 | 127327 | 2.86 | 335 | - |
| `read_composite_key` | 126508 | 122852 | 48234 | 143992 | 1.53 | 334 | - |
| `read_composite_signature` | 5280 | 8993 | 3073 | 2869 | 1.42 | 29 | - |
| `read_composition` | 26676 | 87926 | 40865 | 86519 | 2.58 | 335 | - |
| `read_conntrack_dump` | 49910 | 100939 | 60071 | 92764 | 1.76 | 348 | - |
| `read_console_link` | 46039 | 120086 | 90287 | 116000 | 1.73 | 333 | - |
| `read_console_location` | 41785 | 125367 | 52638 | 112458 | 2.52 | 333 | - |
| `read_console_process` | 197103 | 91346 | 73945 | 151470 | 0.90 | 333 | - |
| `read_console_request` | 100928 | 96293 | 66275 | 112123 | 1.25 | 348 | - |
| `read_console_title` | 61607 | 125877 | 76848 | 105332 | 1.67 | 332 | - |
| `read_content_range` | 64585 | 115679 | 57014 | 145000 | 2.14 | 333 | - |
| `read_continuous_tables` | 66341 | 117845 | 64527 | 123978 | 1.85 | 333 | - |
| `read_control_group_files` | 87877 | 136082 | 120355 | 95847 | 1.11 | 333 | - |
| `read_control_messages` | 34173 | 118328 | 35048 | 113073 | 3.34 | 333 | - |
| `read_control_paragraphs` | 70257 | 129125 | 35904 | 111983 | 2.27 | 333 | - |
| `read_country_table` | 45119 | 73717 | 63609 | 99718 | 1.60 | 349 | - |
| `read_coverage` | 34681 | 146810 | 62888 | 136222 | 2.90 | 332 | - |
| `read_coverage_answer` | 53046 | 108105 | 59179 | 97936 | 1.84 | 333 | - |
| `read_coverage_record` | 37092 | 115209 | 83214 | 126019 | 2.01 | 333 | - |
| `read_crate_list` | 75385 | 152278 | 60058 | 176002 | 2.42 | 332 | - |
| `read_crates_index` | 143206 | 142051 | 33740 | 151513 | 1.66 | 333 | - |
| `read_cryptography_audit` | 57004 | 117521 | 55632 | 121941 | 2.13 | 335 | - |
| `read_cursor` | 104421 | 134974 | 59852 | 158165 | 1.78 | 349 | - |
| `read_cyclonedx_document` | 35916 | 103148 | 23211 | 101796 | 3.47 | 338 | - |
| `read_db_document` | 71984 | 117737 | 35477 | 114603 | 2.16 | 333 | - |
| `read_dbus_address` | 76584 | 127752 | 57077 | 117198 | 1.83 | 333 | - |
| `read_dbus_authentication` | 36543 | 101258 | 56461 | 106029 | 2.23 | 348 | - |
| `read_dbus_match_rule` | 119628 | 105776 | 63840 | 87236 | 1.05 | 332 | - |
| `read_dbus_message` | 96115 | 65660 | 71576 | 66244 | 0.79 | 349 | - |
| `read_dbus_names` | 47894 | 104108 | 68143 | 97433 | 1.74 | 333 | - |
| `read_dbus_values` | 45260 | 110589 | 45161 | 141274 | 2.79 | 333 | - |
| `read_deb` | 59894 | 113302 | 39436 | 101268 | 2.16 | 336 | - |
| `read_deb_members` | 55638 | 128037 | 59536 | 149204 | 2.41 | 332 | - |
| `read_deps_inputs` | 30227 | 145440 | 26201 | 92789 | 4.22 | 335 | - |
| `read_device_attestation` | 92103 | 165296 | 32509 | 98874 | 2.12 | 333 | - |
| `read_dhcp4_datagram` | 6171 | 16265 | 10363 | 6329 | 1.37 | 332 | - |
| `read_dhcp4_message` | 60140 | 92162 | 75262 | 103891 | 1.45 | 348 | - |
| `read_dickey_log` | 8049 | 5000 | 6413 | 3374 | 0.58 | 44 | - |
| `read_directory_entries` | 73121 | 135834 | 49772 | 139350 | 2.24 | 332 | - |
| `read_dlopen_note` | 55711 | 105816 | 40943 | 129295 | 2.43 | 333 | - |
| `read_dns_answer` | 13874 | 105453 | 40420 | 26437 | 2.43 | 351 | - |
| `read_dns_frames` | 65315 | 121355 | 76928 | 95394 | 1.52 | 332 | - |
| `read_dns_message` | 38931 | 124863 | 62946 | 89172 | 2.10 | 349 | - |
| `read_dns_name` | 58296 | 106605 | 59378 | 133895 | 2.04 | 332 | - |
| `read_doc_model` | 48544 | 6907 | 45459 | 7185 | 0.15 | 37 | - |
| `read_document_scanner_draft` | 43048 | 97133 | 67401 | 97912 | 1.77 | 332 | - |
| `read_domain_search` | 256468 | 121627 | 122097 | 113374 | 0.62 | 333 | - |
| `read_dpkg_status` | 39147 | 119281 | 46856 | 106567 | 2.63 | 333 | - |
| `read_drm_events` | 63855 | 141099 | 69239 | 150830 | 2.19 | 348 | - |
| `read_drm_fdinfo` | 56362 | 98039 | 44819 | 94904 | 1.91 | 332 | - |
| `read_dyndns_answer` | 62355 | 121411 | 64417 | 77362 | 1.57 | 348 | - |
| `read_early_key` | 58742 | 106644 | 87340 | 139522 | 1.69 | 334 | - |
| `read_edid` | 235489 | 196819 | 61747 | 146420 | 1.15 | 332 | - |
| `read_edit_journal` | 36467 | 119782 | 41994 | 112650 | 2.96 | 334 | - |
| `read_editorconfig` | 70568 | 89716 | 32932 | 64470 | 1.49 | 333 | - |
| `read_effect` | 49732 | 113140 | 55319 | 60177 | 1.65 | 333 | - |
| `read_elf` | 17837 | 112628 | 24058 | 46477 | 3.80 | 350 | before1 2, after1 2, before2 2, after2 2 |
| `read_engine_reply` | 157129 | 107927 | 41532 | 96805 | 1.03 | 333 | - |
| `read_escl_capabilities` | 38855 | 111168 | 54383 | 102309 | 2.29 | 333 | - |
| `read_escl_location` | 72936 | 176801 | 53946 | 70554 | 1.95 | 333 | - |
| `read_escl_status` | 58389 | 104485 | 36195 | 108880 | 2.26 | 333 | - |
| `read_esp` | 75786 | 156536 | 27267 | 107529 | 2.56 | 351 | - |
| `read_etcd_answers` | 40401 | 122643 | 46985 | 108523 | 2.65 | 334 | - |
| `read_ethtool_message` | 56933 | 87203 | 52447 | 86854 | 1.59 | 348 | - |
| `read_event_log` | 23189 | 56146 | 36165 | 62372 | 2.00 | 350 | - |
| `read_exec_line` | 88726 | 81661 | 47493 | 94998 | 1.30 | 333 | - |
| `read_fanotify_events` | 120594 | 91683 | 81969 | 98481 | 0.94 | 332 | - |
| `read_feed_answers` | 63549 | 104951 | 106559 | 101742 | 1.22 | 333 | - |
| `read_file_action` | 98213 | 103286 | 81576 | 77517 | 1.01 | 334 | - |
| `read_file_uri` | 134850 | 118707 | 61681 | 101424 | 1.12 | 333 | - |
| `read_font` | 71920 | 91208 | 97749 | 80845 | 1.01 | 349 | - |
| `read_forecasts_answer` | 69540 | 86377 | 56043 | 109961 | 1.56 | 334 | - |
| `read_forecasts_call` | 65181 | 123830 | 50916 | 142809 | 2.30 | 333 | - |
| `read_forecasts_kept` | 31128 | 120185 | 51145 | 106586 | 2.76 | 333 | - |
| `read_forecasts_state` | 64869 | 99196 | 47330 | 120919 | 1.96 | 333 | - |
| `read_format_modifiers` | 69005 | 116518 | 127245 | 102289 | 1.11 | 332 | - |
| `read_frame_records` | 64370 | 166089 | 37493 | 117866 | 2.79 | 333 | - |
| `read_frame_trace` | 153411 | 102908 | 67001 | 103110 | 0.93 | 333 | - |
| `read_generic_netlink` | 52825 | 78238 | 44487 | 107192 | 1.91 | 348 | - |
| `read_giac_answer` | 15262 | 125022 | 41786 | 113183 | 4.18 | 333 | - |
| `read_git_listing` | 77713 | 101373 | 41443 | 78129 | 1.51 | 333 | - |
| `read_gitignore` | 22358 | 29376 | 20980 | 24715 | 1.25 | 27 | - |
| `read_go_build_information` | 3183 | 5072 | 4836 | 3437 | 1.06 | 34 | - |
| `read_go_symbols` | 748 | 617 | 784 | 542 | 0.76 | 27 | - |
| `read_gpu_metrics` | 65047 | 99735 | 60580 | 94034 | 1.54 | 349 | - |
| `read_grafana_dashboard` | 104148 | 69256 | 68015 | 77953 | 0.86 | 335 | - |
| `read_graph` | 32523 | 84040 | 39168 | 54417 | 1.93 | 333 | - |
| `read_hardware` | 35810 | 110551 | 63312 | 93656 | 2.06 | 349 | - |
| `read_hardware_interrupts` | 119458 | 99127 | 85623 | 97125 | 0.96 | 333 | - |
| `read_hardware_parts` | 91089 | 146589 | 63862 | 81081 | 1.47 | 348 | - |
| `read_hardware_record` | 61141 | 118159 | 49126 | 50159 | 1.53 | 333 | - |
| `read_http_chunks` | 56487 | 111131 | 68192 | 66309 | 1.42 | 333 | - |
| `read_http_head` | 28957 | 124291 | 61046 | 91654 | 2.40 | 332 | - |
| `read_http_request` | 34136 | 115929 | 60296 | 38162 | 1.63 | 349 | - |
| `read_http_response` | 41143 | 96300 | 54825 | 81264 | 1.85 | 333 | - |
| `read_http_trailers` | 39000 | 167204 | 63818 | 61486 | 2.22 | 333 | - |
| `read_hwmon_attributes` | 83973 | 136182 | 67025 | 69294 | 1.36 | 332 | - |
| `read_icc_profile` | 79490 | 70766 | 38712 | 4105 | 0.63 | 349 | - |
| `read_image` | 34953 | 133565 | 16635 | 14597 | 2.87 | 393 | - |
| `read_image_viewer_draft` | 76368 | 74994 | 56992 | 61662 | 1.02 | 333 | - |
| `read_image_viewer_style` | 88581 | 103020 | 49373 | 52881 | 1.13 | 349 | - |
| `read_index_entry` | 93006 | 159755 | 68643 | 87385 | 1.53 | 333 | - |
| `read_installation` | 50040 | 117713 | 39641 | 58564 | 1.97 | 333 | - |
| `read_instance_frames` | 70564 | 107540 | 41005 | 61495 | 1.52 | 332 | - |
| `read_interface_addresses` | 74248 | 94552 | 50544 | 65168 | 1.28 | 350 | - |
| `read_ipp_advertisement` | 22556 | 99647 | 51845 | 88748 | 2.53 | 349 | - |
| `read_ipp_answer` | 58074 | 109447 | 61517 | 84902 | 1.63 | 332 | - |
| `read_ipp_message` | 29147 | 107643 | 37814 | 92533 | 2.99 | 332 | - |
| `read_iregexp` | 43600 | 99213 | 80881 | 43798 | 1.15 | 333 | - |
| `read_isolation_settings` | 103284 | 117402 | 71985 | 50529 | 0.96 | 333 | - |
| `read_journal_catalogue` | 57146 | 110338 | 61582 | 107240 | 1.83 | 333 | - |
| `read_journal_entries` | 13059 | 30475 | 29206 | 12638 | 1.02 | 361 | - |
| `read_json` | 19129 | 146694 | 51985 | 49747 | 2.76 | 333 | - |
| `read_json_schema` | 90254 | 5514 | 42884 | 58072 | 0.48 | 342 | - |
| `read_jsonpath` | 53281 | 96536 | 82705 | 70406 | 1.23 | 333 | - |
| `read_kea_leases` | 81102 | 86944 | 41667 | 61437 | 1.21 | 332 | - |
| `read_kept_observation` | 75115 | 96588 | 42825 | 90309 | 1.58 | 333 | - |
| `read_kernel_announcements` | 116539 | 124153 | 67627 | 48430 | 0.94 | 350 | - |
| `read_kernel_configuration` | 4936 | 4647 | 4521 | 1915 | 0.69 | 35 | - |
| `read_kernel_uevent` | 34849 | 100179 | 73345 | 59480 | 1.48 | 348 | - |
| `read_key_capabilities` | 59863 | 117101 | 68643 | 92837 | 1.63 | 332 | - |
| `read_key_chord` | 64763 | 153532 | 45678 | 77668 | 2.09 | 332 | - |
| `read_key_file` | 43236 | 127265 | 63544 | 65242 | 1.80 | 349 | - |
| `read_keyboard_layout` | 2896 | 44444 | 45442 | 36388 | 1.67 | 333 | - |
| `read_keyring` | 19843 | 61979 | 37563 | 3921 | 1.15 | 335 | - |
| `read_keyring_configuration` | 45426 | 131645 | 56113 | 108758 | 2.37 | 349 | - |
| `read_kms_request` | 55886 | 108939 | 64970 | 37410 | 1.21 | 335 | - |
| `read_kubernetes_object` | 66741 | 128586 | 68024 | 70601 | 1.48 | 333 | - |
| `read_kubernetes_status` | 59887 | 131927 | 63860 | 82890 | 1.74 | 333 | - |
| `read_layer` | 48701 | 77482 | 29448 | 55393 | 1.70 | 349 | - |
| `read_lcov` | 107706 | 140589 | 46570 | 80537 | 1.43 | 333 | - |
| `read_leader_event` | 47827 | 138865 | 89588 | 88593 | 1.66 | 332 | - |
| `read_leak_search` | 34103 | 83084 | 52850 | 43318 | 1.45 | 333 | - |
| `read_ledger_checkpoint` | 66907 | 111429 | 25473 | 83489 | 2.11 | 334 | - |
| `read_ledger_tile` | 197753 | 159278 | 60317 | 66925 | 0.88 | 332 | - |
| `read_listen_fds` | 70248 | 98296 | 77354 | 85728 | 1.25 | 332 | - |
| `read_lldp_frame` | 92229 | 82963 | 43819 | 83948 | 1.23 | 348 | - |
| `read_load_option` | 50767 | 86092 | 49756 | 67690 | 1.53 | 348 | - |
| `read_location` | 41935 | 150741 | 58789 | 37222 | 1.87 | 333 | - |
| `read_location_answer` | 58186 | 134034 | 72270 | 67923 | 1.55 | 333 | - |
| `read_location_call` | 28903 | 111560 | 55921 | 86913 | 2.34 | 333 | - |
| `read_location_offset` | 158552 | 102880 | 100887 | 44479 | 0.57 | 332 | - |
| `read_location_settings` | 40464 | 114765 | 49576 | 46804 | 1.79 | 335 | - |
| `read_lock` | 52585 | 98219 | 55145 | 55432 | 1.43 | 334 | - |
| `read_locked_crates` | 53087 | 113474 | 56823 | 75973 | 1.72 | 333 | - |
| `read_login_call` | 40279 | 125565 | 55624 | 57886 | 1.91 | 333 | - |
| `read_login_reply` | 44980 | 120853 | 64611 | 60932 | 1.66 | 333 | - |
| `read_machine_ledger` | 81151 | 140819 | 58843 | 67675 | 1.49 | 348 | - |
| `read_machine_report` | 34376 | 96990 | 36960 | 37143 | 1.88 | 333 | - |
| `read_machine_times` | 45109 | 129769 | 41654 | 51312 | 2.09 | 332 | - |
| `read_make_database` | 10605 | 16721 | 19154 | 8785 | 0.86 | 31 | - |
| `read_manual_page` | 68643 | 129045 | 67785 | 53200 | 1.34 | 332 | - |
| `read_mdns_message` | 115545 | 72969 | 51333 | 26654 | 0.60 | 350 | - |
| `read_meminfo` | 59326 | 94844 | 60811 | 43087 | 1.15 | 333 | - |
| `read_meson_log` | 31263 | 66481 | 29067 | 62253 | 2.13 | 27 | - |
| `read_meson_options` | 22949 | 78243 | 50006 | 33391 | 1.53 | 336 | - |
| `read_metadata` | 62703 | 128180 | 74736 | 137590 | 1.93 | 354 | - |
| `read_metrics_record` | 56134 | 139098 | 46368 | 120828 | 2.54 | 333 | - |
| `read_mirror_setting` | 194297 | 120961 | 95339 | 80941 | 0.70 | 333 | - |
| `read_mo` | 70311 | 125498 | 51355 | 83106 | 1.71 | 348 | - |
| `read_model_snapshot` | 49101 | 112085 | 34530 | 87529 | 2.39 | 334 | - |
| `read_modinfo` | 118922 | 160872 | 73844 | 108556 | 1.40 | 333 | - |
| `read_module_tree` | 35716 | 8171 | 84266 | 101860 | 0.92 | 333 | - |
| `read_monitor_layouts` | 50437 | 111546 | 47685 | 83615 | 1.99 | 332 | - |
| `read_monitor_preferences` | 62927 | 100026 | 53156 | 85054 | 1.59 | 332 | - |
| `read_mountinfo` | 164588 | 136028 | 61987 | 64884 | 0.89 | 333 | - |
| `read_multiprecision_numbers` | 67234 | 96085 | 70012 | 79049 | 1.28 | 333 | - |
| `read_mutation_results` | 59101 | 138434 | 69605 | 107113 | 1.91 | 333 | - |
| `read_names` | 40788 | 141308 | 72069 | 144727 | 2.53 | 333 | - |
| `read_networks` | 28586 | 49429 | 67381 | 76778 | 1.32 | 334 | - |
| `read_nftables_table` | 148001 | 109927 | 70518 | 87272 | 0.90 | 348 | - |
| `read_nl80211_message` | 81744 | 93951 | 50940 | 72350 | 1.25 | 348 | - |
| `read_notification_record` | 61011 | 128324 | 57594 | 96776 | 1.90 | 348 | - |
| `read_npm_lock` | 66485 | 147608 | 57348 | 101707 | 2.01 | 335 | - |
| `read_ntp_packet` | 64271 | 115335 | 75904 | 84593 | 1.43 | 351 | - |
| `read_ntp_request` | 247043 | 117733 | 55449 | 91593 | 0.69 | 350 | - |
| `read_nts_key_exchange` | 73753 | 126392 | 79924 | 97907 | 1.46 | 349 | - |
| `read_nts_key_exchange_request` | 52311 | 111089 | 42696 | 70129 | 1.91 | 332 | - |
| `read_obsolete_list` | 20921 | 103976 | 65716 | 73586 | 2.05 | 333 | - |
| `read_open_descriptors` | 40064 | 96352 | 76419 | 63489 | 1.37 | 333 | - |
| `read_openraster` | 19528 | 45160 | 39237 | 23444 | 1.17 | 29 | - |
| `read_openraster_png` | 70770 | 131457 | 76047 | 103845 | 1.60 | 332 | - |
| `read_openraster_stack` | 47376 | 103498 | 59659 | 96445 | 1.87 | 333 | - |
| `read_openraster_svg` | 34412 | 89872 | 22038 | 80185 | 3.01 | 335 | - |
| `read_openssl_options` | 14368 | 48535 | 36453 | 40468 | 1.75 | 333 | - |
| `read_os_release` | 53149 | 128181 | 43704 | 98032 | 2.34 | 333 | - |
| `read_oscal_catalogue` | 244130 | 142661 | 57214 | 101973 | 0.81 | 333 | - |
| `read_osv_record` | 39247 | 103895 | 41556 | 104231 | 2.58 | 334 | - |
| `read_otlp_answer` | 61722 | 141541 | 52158 | 94759 | 2.07 | 332 | - |
| `read_otlp_metrics` | 56617 | 92158 | 61996 | 77235 | 1.43 | 332 | - |
| `read_otlp_request` | 269171 | 125278 | 57663 | 69430 | 0.60 | 332 | - |
| `read_packages_index` | 63325 | 102697 | 54142 | 59921 | 1.38 | 333 | - |
| `read_partition_table` | 17889 | 71449 | 49976 | 17830 | 1.32 | 333 | - |
| `read_password_attempts` | 186401 | 113920 | 52099 | 71943 | 0.78 | 332 | - |
| `read_password_blocklist` | 32608 | 67924 | 24048 | 57003 | 2.21 | 334 | - |
| `read_pdf_cross_reference` | 12490 | 22480 | 14117 | 22096 | 1.68 | 34 | - |
| `read_pdf_font` | 4795 | 10113 | 13733 | 3403 | 0.73 | 37 | - |
| `read_pdf_lab_manifest` | 66603 | 139432 | 78865 | 71424 | 1.45 | 332 | - |
| `read_pdf_object_stream` | 6830 | 37299 | 13904 | 6824 | 2.13 | 28 | - |
| `read_pdf_objects` | 32459 | 134067 | 49234 | 48593 | 2.24 | 349 | - |
| `read_pdf_revisions` | 23870 | 78704 | 26673 | 35168 | 2.25 | 333 | - |
| `read_pe` | 67195 | 147504 | 87083 | 64176 | 1.37 | 333 | - |
| `read_percent` | 53979 | 131233 | 51168 | 137155 | 2.55 | 332 | - |
| `read_permissions_history` | 113697 | 103189 | 51667 | 54376 | 0.95 | 333 | - |
| `read_permissions_table` | 66461 | 108349 | 42748 | 105044 | 1.95 | 333 | - |
| `read_pgwire_messages` | 90935 | 125097 | 118716 | 95942 | 1.05 | 348 | - |
| `read_pgwire_startup` | 169168 | 132112 | 41627 | 79415 | 1.00 | 348 | - |
| `read_picture_message` | 116383 | 154007 | 74267 | 73500 | 1.19 | 332 | - |
| `read_picture_metadata` | 81098 | 124668 | 52879 | 93223 | 1.63 | 349 | - |
| `read_pipewire_message` | 55496 | 140352 | 50357 | 66064 | 1.95 | 349 | - |
| `read_pipewire_param` | 84244 | 103573 | 65448 | 99841 | 1.36 | 349 | - |
| `read_pipewire_pod` | 95725 | 111303 | 65606 | 63760 | 1.09 | 349 | - |
| `read_places_table` | 15048 | 14693 | 1251 | 411 | 0.93 | 32 | - |
| `read_plan` | 70389 | 122922 | 49882 | 67299 | 1.58 | 336 | - |
| `read_plural_rule` | 45036 | 116953 | 62204 | 89679 | 1.93 | 333 | - |
| `read_png` | 78401 | 146200 | 51751 | 106834 | 1.94 | 333 | - |
| `read_po_catalogue` | 36401 | 117655 | 48740 | 64300 | 2.14 | 333 | - |
| `read_polkit_helper` | 22610 | 112728 | 78462 | 87337 | 1.98 | 333 | - |
| `read_pooler_rows` | 58393 | 111150 | 60727 | 67700 | 1.50 | 333 | - |
| `read_portal_input` | 38758 | 129894 | 52819 | 82214 | 2.32 | 333 | - |
| `read_position` | 351820 | 126456 | 53439 | 138534 | 0.65 | 333 | - |
| `read_postscript_tokens` | 50447 | 110651 | 59063 | 124341 | 2.15 | 332 | - |
| `read_power_call` | 42260 | 112457 | 69529 | 93607 | 1.84 | 333 | - |
| `read_power_supply` | 49411 | 114580 | 78397 | 106821 | 1.73 | 332 | - |
| `read_ppp_packet` | 57004 | 104181 | 61990 | 109342 | 1.79 | 332 | - |
| `read_pppoe_frame` | 81221 | 128316 | 54013 | 81847 | 1.55 | 348 | - |
| `read_print_directory` | 49192 | 102288 | 60421 | 103646 | 1.88 | 334 | - |
| `read_print_request` | 28639 | 109782 | 52573 | 89661 | 2.46 | 333 | - |
| `read_proc` | 126579 | 128598 | 105391 | 167134 | 1.27 | 349 | - |
| `read_proc_status` | 44852 | 117879 | 77274 | 105023 | 1.83 | 333 | - |
| `read_profile` | 29528 | 114018 | 51517 | 116983 | 2.85 | 334 | - |
| `read_project` | 16411 | 76143 | 19402 | 126040 | 5.65 | 339 | - |
| `read_project_vault` | 42927 | 130290 | 41258 | 78578 | 2.48 | 334 | - |
| `read_protection` | 59544 | 147520 | 81803 | 101296 | 1.76 | 332 | - |
| `read_provided_items` | 154543 | 87796 | 48616 | 146988 | 1.16 | 351 | - |
| `read_proxy` | 61269 | 96449 | 92412 | 134451 | 1.50 | 334 | - |
| `read_public_suffix_list` | 109356 | 148664 | 50078 | 85070 | 1.47 | 332 | - |
| `read_qr_code` | 2257 | 1982 | 2225 | 2123 | 0.92 | 29 | - |
| `read_quarantine_list` | 35210 | 92185 | 49112 | 47316 | 1.65 | 333 | - |
| `read_quic_handshake` | 33940 | 23672 | 27820 | 25975 | 0.80 | 335 | - |
| `read_rar` | 52697 | 57029 | 47586 | 101930 | 1.59 | 348 | - |
| `read_rar_headers` | 34105 | 99470 | 60940 | 82650 | 1.92 | 335 | - |
| `read_realtime_files` | 223203 | 128487 | 72010 | 97427 | 0.77 | 332 | - |
| `read_recipe` | 10582 | 13729 | 19717 | 13285 | 0.89 | 32 | - |
| `read_recipe_list` | 8397 | 8328 | 10084 | 4063 | 0.67 | 48 | - |
| `read_recovery_code` | 66661 | 122723 | 45310 | 69744 | 1.72 | 334 | - |
| `read_reference_rates` | 32958 | 154808 | 56975 | 61921 | 2.41 | 333 | - |
| `read_reflect_table` | 38317 | 105349 | 43435 | 68952 | 2.13 | 333 | - |
| `read_register_act` | 42046 | 97080 | 45317 | 58736 | 1.78 | 335 | - |
| `read_register_checkpoint` | 79589 | 117794 | 54692 | 109844 | 1.70 | 334 | - |
| `read_registry_answer` | 28049 | 133393 | 49245 | 86543 | 2.85 | 334 | - |
| `read_relations` | 63292 | 93465 | 77912 | 100888 | 1.38 | 332 | - |
| `read_release_file` | 76388 | 120390 | 66476 | 93930 | 1.50 | 332 | - |
| `read_release_index` | 46837 | 87154 | 64051 | 128908 | 1.95 | 333 | - |
| `read_release_statements` | 87109 | 140360 | 66537 | 135888 | 1.80 | 333 | - |
| `read_renewal_state` | 21037 | 64789 | 17257 | 39407 | 2.72 | 334 | - |
| `read_replication_generation` | 95539 | 158325 | 65662 | 97057 | 1.58 | 332 | - |
| `read_requirements` | 59732 | 91489 | 56104 | 42131 | 1.15 | 333 | - |
| `read_resolved_features` | 54234 | 106204 | 44049 | 71722 | 1.81 | 332 | - |
| `read_restore_order` | 47334 | 100280 | 59001 | 67949 | 1.58 | 333 | - |
| `read_result_id` | 48006 | 102057 | 56841 | 56568 | 1.51 | 332 | - |
| `read_resume_trace` | 30272 | 94239 | 48160 | 62357 | 2.00 | 333 | - |
| `read_rfkill_event` | 65994 | 137555 | 51277 | 163007 | 2.56 | 333 | - |
| `read_roadmap` | 36259 | 76915 | 59678 | 58398 | 1.41 | 333 | - |
| `read_rollout_record` | 29112 | 92801 | 87351 | 94726 | 1.61 | 333 | - |
| `read_route_netlink` | 106000 | 140184 | 55833 | 86920 | 1.40 | 350 | - |
| `read_ruleset` | 31603 | 110407 | 69751 | 79401 | 1.87 | 333 | - |
| `read_rust_manifest` | 99568 | 112910 | 34070 | 127726 | 1.80 | 333 | - |
| `read_rust_reach` | 12462 | 58647 | 35483 | 59752 | 2.47 | 349 | - |
| `read_s3_address` | 61109 | 74619 | 75093 | 85264 | 1.17 | 333 | - |
| `read_s3_bodies` | 33141 | 108327 | 74029 | 89031 | 1.84 | 333 | - |
| `read_s3_encoded_words` | 58676 | 108400 | 100995 | 79294 | 1.18 | 350 | - |
| `read_s3_etag` | 51064 | 120261 | 113380 | 126646 | 1.50 | 333 | - |
| `read_s3_range` | 138759 | 114355 | 56165 | 164866 | 1.43 | 333 | - |
| `read_s3_signature` | 32471 | 120499 | 46851 | 75518 | 2.47 | 334 | - |
| `read_sanitizer_finds` | 69920 | 113067 | 52385 | 91426 | 1.67 | 333 | - |
| `read_sanitizer_report` | 87033 | 116943 | 53076 | 107755 | 1.60 | 333 | - |
| `read_scanner_call` | 42785 | 114844 | 71519 | 78835 | 1.69 | 334 | - |
| `read_scanner_reply` | 51937 | 117798 | 52532 | 97940 | 2.07 | 333 | - |
| `read_sealed_object` | 2338 | 2851 | 13998 | 3511 | 0.39 | 32 | - |
| `read_search_names` | 10946 | 72158 | 42586 | 16312 | 1.65 | 333 | - |
| `read_search_usage` | 36815 | 63130 | 54467 | 79259 | 1.56 | 333 | - |
| `read_secret_store` | 68593 | 98883 | 71113 | 52936 | 1.09 | 348 | - |
| `read_secret_table` | 142236 | 115082 | 65335 | 89096 | 0.98 | 333 | - |
| `read_server_addresses` | 60728 | 107044 | 48571 | 65690 | 1.58 | 349 | - |
| `read_session` | 44420 | 129200 | 46574 | 70288 | 2.19 | 336 | - |
| `read_setting_lines` | 106957 | 134903 | 33536 | 110625 | 1.75 | 332 | - |
| `read_settings` | 63465 | 139490 | 63415 | 78935 | 1.72 | 333 | - |
| `read_settings_answers` | 24357 | 102818 | 49847 | 56788 | 2.15 | 334 | - |
| `read_settings_daemon_inputs` | 33799 | 162977 | 93277 | 115585 | 2.19 | 333 | after1 1 |
| `read_shipper_state` | 30292 | 128595 | 68068 | 79561 | 2.12 | 333 | - |
| `read_signer_request` | 128012 | 114728 | 87615 | 65695 | 0.84 | 333 | - |
| `read_smaps_rollup` | 81391 | 142953 | 76231 | 97746 | 1.53 | 332 | - |
| `read_socket_address` | 153796 | 149082 | 58535 | 88839 | 1.12 | 332 | - |
| `read_socket_diagnostics` | 40204 | 99560 | 63511 | 57129 | 1.51 | 349 | - |
| `read_sound_cards` | 59237 | 128940 | 57353 | 83749 | 1.82 | 333 | - |
| `read_ssdp_message` | 109055 | 107694 | 50234 | 71942 | 1.13 | 332 | - |
| `read_ssh_host_certificate` | 53755 | 88360 | 81845 | 92443 | 1.33 | 335 | - |
| `read_ssh_offer` | 65479 | 103022 | 37750 | 68974 | 1.67 | 332 | - |
| `read_ssh_signature` | 50056 | 100080 | 57436 | 76169 | 1.64 | 334 | - |
| `read_ssh_wire` | 223878 | 129566 | 53306 | 83860 | 0.77 | 332 | - |
| `read_starred` | 110628 | 104100 | 87862 | 105638 | 1.06 | 332 | - |
| `read_status_item` | 101648 | 156181 | 81081 | 118148 | 1.50 | 332 | - |
| `read_steer_message` | 183615 | 144037 | 52024 | 93845 | 1.01 | 334 | - |
| `read_supplicant_properties` | 48315 | 106665 | 77923 | 65206 | 1.36 | 348 | - |
| `read_system_calls` | 50225 | 120860 | 46123 | 80874 | 2.09 | 333 | - |
| `read_systemd_answers` | 48870 | 92499 | 38222 | 72453 | 1.89 | 348 | - |
| `read_sysusers` | 53515 | 86077 | 43429 | 101037 | 1.93 | 333 | - |
| `read_tar` | 57314 | 101875 | 73758 | 87319 | 1.44 | 333 | - |
| `read_tcp_segment` | 89002 | 113460 | 82654 | 85988 | 1.16 | 332 | - |
| `read_test_steps` | 36828 | 110690 | 44762 | 81545 | 2.36 | 333 | - |
| `read_threat_collection` | 46810 | 99141 | 56317 | 117262 | 2.10 | 334 | - |
| `read_threat_feeds` | 32276 | 123312 | 55161 | 106376 | 2.63 | 350 | - |
| `read_thumbnail` | 49550 | 130073 | 132003 | 100990 | 1.27 | 332 | - |
| `read_time_configuration` | 33513 | 101625 | 70854 | 65655 | 1.60 | 333 | - |
| `read_time_status` | 67062 | 100867 | 65283 | 59629 | 1.21 | 349 | - |
| `read_tool_list` | 65157 | 115863 | 54580 | 90825 | 1.73 | 333 | - |
| `read_toolchain` | 7331 | 4717 | 6137 | 2663 | 0.55 | 43 | - |
| `read_toolchain_file` | 238222 | 125408 | 72889 | 55251 | 0.58 | 332 | - |
| `read_tpm_floor` | 48091 | 82207 | 30264 | 47608 | 1.66 | 334 | - |
| `read_tpm_key` | 33741 | 100287 | 66578 | 67440 | 1.67 | 336 | - |
| `read_tpm_public` | 69083 | 143608 | 66283 | 79931 | 1.65 | 348 | - |
| `read_traffic_declaration` | 79108 | 106660 | 113707 | 86648 | 1.00 | 333 | - |
| `read_trash_info` | 62880 | 107422 | 45308 | 68277 | 1.62 | 332 | - |
| `read_type1` | 4642 | 5571 | 7057 | 3937 | 0.81 | 34 | - |
| `read_udev_event` | 75693 | 114346 | 64719 | 95394 | 1.49 | 333 | - |
| `read_unbound_control_reply` | 73428 | 185633 | 78601 | 68874 | 1.67 | 332 | - |
| `read_unit_presets` | 37550 | 77601 | 29192 | 63198 | 2.11 | 335 | - |
| `read_update_manifest` | 39599 | 133435 | 48225 | 119319 | 2.88 | 335 | - |
| `read_update_prefix` | 95794 | 114611 | 49788 | 72979 | 1.29 | 333 | - |
| `read_upstream_version` | 59180 | 113658 | 54710 | 81768 | 1.72 | 333 | - |
| `read_uri_reference` | 45732 | 118836 | 61110 | 112215 | 2.16 | 333 | - |
| `read_usb_descriptors` | 78379 | 122272 | 64119 | 98226 | 1.55 | 332 | - |
| `read_user_directories` | 117344 | 93481 | 40145 | 72577 | 1.05 | 332 | - |
| `read_v8_coverage` | 39748 | 124645 | 67419 | 91611 | 2.02 | 333 | - |
| `read_variables` | 77867 | 122540 | 36501 | 70749 | 1.69 | 332 | - |
| `read_varlink_message` | 52927 | 142611 | 60489 | 123697 | 2.35 | 333 | - |
| `read_varlink_stream` | 53269 | 142510 | 56667 | 50978 | 1.76 | 333 | - |
| `read_vault` | 47600 | 101570 | 37781 | 108030 | 2.45 | 334 | - |
| `read_verity_identifier` | 119506 | 124290 | 55025 | 52910 | 1.02 | 332 | - |
| `read_verity_parameters` | 57993 | 126816 | 59369 | 88121 | 1.83 | 332 | - |
| `read_versions` | 156000 | 108869 | 67570 | 65722 | 0.78 | 333 | - |
| `read_vulnerability_feeds` | 94166 | 102116 | 22052 | 61746 | 1.41 | 336 | - |
| `read_wake_request` | 57478 | 116016 | 81081 | 97210 | 1.54 | 348 | - |
| `read_watch_state` | 70687 | 117253 | 59621 | 77712 | 1.50 | 332 | - |
| `read_wave_plan` | 41134 | 114606 | 70958 | 92518 | 1.85 | 334 | - |
| `read_waveform` | 77563 | 110373 | 61533 | 128458 | 1.72 | 332 | - |
| `read_wayland_protocol` | 8320 | 9977 | 12139 | 110739 | 5.90 | 335 | - |
| `read_weather_forecast` | 12820 | 48479 | 44280 | 147597 | 3.43 | 333 | - |
| `read_weekly_time` | 48052 | 164941 | 74165 | 104488 | 2.20 | 349 | - |
| `read_window_layouts` | 161750 | 109257 | 57937 | 127852 | 1.08 | 334 | - |
| `read_wireguard_device` | 57635 | 112290 | 75936 | 97801 | 1.57 | 332 | - |
| `read_world` | 63843 | 126577 | 73277 | 117095 | 1.78 | 333 | - |
| `read_world_clock` | 90146 | 109310 | 74065 | 171867 | 1.71 | 333 | - |
| `read_xdp_attachment` | 44510 | 102805 | 42404 | 91942 | 2.24 | 333 | - |
| `read_xdp_object` | 184316 | 110817 | 56811 | 94870 | 0.85 | 339 | - |
| `read_xml` | 36043 | 106479 | 32669 | 132236 | 3.47 | 333 | - |
| `read_yaml` | 32269 | 102027 | 33580 | 50399 | 2.31 | 349 | - |
| `read_zip` | 41788 | 91800 | 31742 | 88716 | 2.45 | 27 | - |
| `reckon_retry_after` | 239995 | 95925 | 64673 | 94420 | 0.62 | 333 | - |
| `reflect_mdns` | 187144 | 98834 | 72677 | 112345 | 0.81 | 349 | - |
| `reflect_ssdp` | 11878 | 49840 | 33393 | 75471 | 2.77 | 333 | - |
| `relay_push` | 28054 | 93270 | 62928 | 104570 | 2.17 | 335 | - |
| `render_operator_template` | 22627 | 112110 | 39751 | 100275 | 3.40 | 338 | - |
| `render_template` | 92012 | 124530 | 15694 | 63846 | 1.75 | 355 | - |
| `repair_esp` | 24337 | 59965 | 32587 | 46364 | 1.87 | 32 | - |
| `resolve` | 37007 | 125073 | 55569 | 134659 | 2.81 | 333 | - |
| `scan_hidden_names` | 59587 | 103580 | 72285 | 120846 | 1.70 | 332 | - |
| `scan_modeline` | 44253 | 106377 | 40317 | 152259 | 3.06 | 349 | - |
| `scan_secrets` | 78322 | 95993 | 75938 | 118157 | 1.39 | 337 | - |
| `scrub_edid` | 125819 | 134637 | 49702 | 138931 | 1.56 | 333 | - |
| `serve_archive` | 2401 | 16407 | 2363 | 8519 | 5.23 | 350 | - |
| `state_revision` | 220929 | 106927 | 85845 | 134333 | 0.79 | 333 | - |
| `substitute_variables` | 46001 | 94570 | 27492 | 112585 | 2.82 | 354 | - |
| `survey_kernel_tables` | 82217 | 103923 | 66087 | 110230 | 1.44 | 332 | - |
| `verify_detached` | 32753 | 7655 | 17958 | 36203 | 0.86 | 29 | - |
| `verify_s3_request` | 183648 | 90251 | 63812 | 119885 | 0.85 | 336 | - |
| `verify_signed` | 10739 | 38961 | 16230 | 41234 | 2.97 | 351 | - |
| `write_btrfs` | 10606 | 29233 | 18391 | 5253 | 1.19 | 333 | - |

### The crashes

Inputs AFL saved, each run of the target again outside AFL on a build VM
(`fuzz/target-afl/debug/<target> < <input>`, `RUST_BACKTRACE=1`):

| Target | Saved | Outside AFL |
| --- | --- | --- |
| `read_elf` | all at once and admitted, every round (2 each) | panics: `targets/read_elf.rs:79`, `left: Err(NotObject)`, `right: Err(NotProgram)` |
| `read_cargo_lock` | all at once and admitted, atomos-build20 (2 and 4 each) | not run again |
| `decode_zstd` | admitted, atomos-build2 (1); a 300 s run of the three alone (2) | panics: `targets/decode_zstd.rs:93`, `Damaged { ... "Data corruption detected" }, but not in pieces` |
| `drive_pointer_gestures` | admitted, atomos-build2, -build20 and -build21 (1 each); the 300 s run (1) | ends 0: what AFL's persistent runs carried before the input, not the input alone |
| `read_settings_daemon_inputs` | admitted, atomos-build20, round 1 (1) | not run again |

## Reading

All at once, the runs took the host's memory -- on atomos-build20 the 545
of them took 132 GiB, from 175 GiB free down to 43, some 250 MiB a run --
and the host stood still: 81 gaps of up to 849 ms in that round, 14 of up
to 469 ms on atomos-build13. And they were not given the processors
evenly: of the same targets on the same build, the most starved made a
seventh of the executions all at once that it made admitted, as the
scheduler handed 545 processes 64 processors. Admitted, the host kept its
memory free (150 GiB at the least in every round), and its memory pressure
stayed lower than all at once on the same host, but not nil: 18.22 % of the
time fully stalled at its most on atomos-build21, beside the other lanes'
work there. The ticker missed a tick by over 200 ms in two admitted stages
of five (273 ms on atomos-build20 at a memory pressure of 0.09 %, 209 ms on
atomos-build21); the recorder ran at nice 19, so these are standstills or
waits for a processor, which the recorder cannot tell apart, and the
brief's test of no standstill over 200 ms is not met as written.

Where the host was the stage's own -- atomos-build20, its load the stage's
-- each target had a processor of its own for its share; a processor-second
gave a quarter more executions (why, not measured), and the runs got more of
the processors in all: 1.63 times the executions in the same campaign.
Where other lanes' work held the host, the runs get the processors only in
the measure the scheduler gives 48 processes at nice 19 among the others,
where all at once 545 took a larger part: on atomos-build16 the admitted
runs got 0.58 of the processor time all at once got, at the same
executions a processor-second, and made 0.55 of its executions; on
atomos-build21, its load four times higher between the two runs, 0.56.
Each run is given its share of the clock, not of the processor, so on a
busy host a target is fuzzed less than all at once fuzzed it: whether the
stage should take its share by the processor time its runs got (the clock
it then needs is not bounded beforehand) is left to the owner of the
stage, with the block's report.

What a short run pays as a long one does is its start -- AFL's own and its
fork server's, before the first execution -- which is a larger part of a
15 s share than of 120 s. 59 targets made fewer executions admitted than all
at once over atomos-build20's both rounds, `read_doc_model` 7,000 a round
against 47,000; whether their start is what they lose was not measured here
(`fuzzer_stats` says when a run began, not when it first executed), and is
left open with the block's report. No target was cut at its share and
150 s: every run ended 0, as AFL ends a run it was given `-V` for, so the
124 the brief named was not seen in any of these runs.

## Conclusion

The fuzz stage runs its targets through the one admission: no more at once
than the cores the driver grants the stage (REQ-CI-358), each only where the
host has its estimate free beside 4 GiB -- but for a run started when none
runs, which takes whatever is free -- each target its share of the
campaign counted on the host's processors (REQ-CI-6174), so a grant below
the host's processors gives no target less of the clock and lengthens the
runs instead: 63 s on atomos-build16, 48 of 64. The host keeps its memory
in every round. Where the host is the stage's own, the targets make more
executions than all at once; where other lanes' work holds it, fewer, as
a share of the clock is not a share of the processor (the Reading). A
target never measured is admitted at 448 MiB, above the 406 MiB the most
demanding run held; every run's most is kept for the next. Checked again
when the runs' memory or the targets' number changes by a quarter, the
hosts change kind, or the share is taken by the processor's time.
