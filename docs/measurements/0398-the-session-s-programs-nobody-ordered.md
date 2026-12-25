# 0398 -- The session's programs nobody ordered, and GStreamer's registry

**Date:** 2026-12-25
**Question:** Which programs run in a person's desktop session that no
module of atomos declared (dependencyaudit item 19, roadmap M22.292), why
does GStreamer's helper `gst-plugin-scanner` run there, and what would a
plugin registry made before the session change -- in GStreamer's start, in
the programs it starts, and in the elements it offers?

**Answer:** **Two, seen on a booted desktop.** Debian's
`filter-chain.service` runs a fourth PipeWire process for the person, by a
link of Debian's under `/etc/systemd/user` that no module names; and
`gst-plugin-scanner`, which an app's GStreamer starts as its child while
the person has no registry -- the image carries none, and each person's
GStreamer makes its own in her home, after which the helper no longer
runs. **A registry made beforehand takes GStreamer's start from about
305 ms to about 6.7 ms of wall-clock time and starts no helper** (on a
build VM, its host's 267 plugins copied to `tmpfs`; 24.1 ms in the one
start on the host's own directory). **But a registry made where the
machine has no graphics device lacks GStreamer's VA-API elements:** its
`va` plugin, which the test's image carries, registered no element on a
machine without a render node. A registry made in the build sandbox,
which has no devices, would hold none.

---

## Method

**The booted desktop.** The desktop image of the tree at `3dc1339456`,
booted by the media stack's QEMU test
(`desktop_session::a_desktop_session_plays_and_records_sound_through_its_card`,
`its_hardware`: two processors, an Intel HD Audio card, a `bochs-drm`
screen) with two probes of the lane's that are not part of the
repository, both on atomos-build18, 2026-12-25. Root, over SSH:

- read every process whose owner is `ada` -- its ID, `readlink
  /proc/<pid>/exe`, the third field of `/proc/<pid>/cgroup`, its arguments
  -- three times: after she logged in, after the test's sound had played
  and recorded, and after a call `StartServiceByName` for the Sound
  Recorder, which answered 2, already running;
- listed `/etc/systemd/user` (`find -printf '%p -> %l'`),
  `/usr/lib/systemd/user`, the presets under
  `/usr/lib/systemd/system-preset` and `/usr/lib/systemd/user-preset`,
  PipeWire's and WirePlumber's shipped configuration and anything under
  `/etc/pipewire` and `/etc/wireplumber`, and `ada`'s `~/.cache`;
- then, three rounds: `ada`'s registry removed in the first round only,
  her Sound Recorder's unit restarted by her service manager
  (`systemctl --user restart app-de.ts13.atomos.SoundRecorder.service`),
  and every 10 ms for 30 s each process whose name begins
  `gst-plugin-sca` read with its parent and control group; her
  registry's time and size before and after.

**The registry.** On atomos-build10 (the first form of the program, run
`atomos-strayprograms-run-20261225T173054-2438752`) and atomos-build19
(its second form, run `atomos-strayprograms-run-20261225T175218-3494502`),
with the host's GStreamer 1.26.2 of
Debian 13 (`libgstreamer1.0-0` 1.26.2-2; base and good 1.26.2-1+deb13u3,
bad 1.26.2-3+deb13u4, PipeWire's 1.4.2-1, GTK 4's 0.13.5-1): 267 plugins;
the test's image carries 270 files in its plugin directory. A program of
the lane's on `gstreamer-rs` 0.25 (17 lines, its second form 25), built
`--release`, which
prints the wall-clock time of `gstreamer::init` (`Instant` around it), the
registry's plugins and element factories, and, in its second form, the
element factories of the plugins `va`, `v4l2codecs` and, by a name the
registry does not know, `v4l2` (the good set's plugin is named
`video4linux2`, so that lookup found nothing and the plugin was not
read). The plugin
directory copied file by file with its times (`cp -p`) into `$d/p`, in
the order of the files' names, or in the reverse order; `$d` a directory
of `mktemp -d` under `/tmp`, which is `tmpfs` there; `$L` the program:

```text
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/cold.bin $L    # each time after rm -f $d/cold.bin; five times
cp $d/cold.bin $d/fwd.bin
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/fwd.bin $L     # five times
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/fwd.bin GST_REGISTRY_UPDATE=no $L    # five times
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/c3.bin strace -f -qq -e trace=execve -o $d/cold.trace $L
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/fwd.bin strace -f -qq -e trace=execve -o $d/w.trace $L
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/fwd.bin strace -f -qq -c -e trace=%file $L
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/fwd.bin GST_REGISTRY_UPDATE=no strace -f -qq -c -e trace=%file $L
touch $d/p/libgstcoreelements.so
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/fwd.bin strace -f -qq -e trace=execve -o $d/t.trace $L
# the directory laid again in the reverse order of the names, then
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/rev.bin $L
# laid again in the forward order, then
GST_PLUGIN_SYSTEM_PATH_1_0=$d/p GST_REGISTRY=$d/fwd2.bin $L
cmp $d/fwd.bin $d/rev.bin; cmp $d/fwd.bin $d/fwd2.bin
# the second form, $L2, on the host's own plugin directory, then once more with its registry kept:
GST_REGISTRY=$d/r.bin $L2
GST_REGISTRY=$d/r.bin strace -f -qq -e trace=execve -o $d/t $L2
grep -a -o '/dev/dri\|renderD\|/dev/video\|/dev\b\|LIBVA_[A-Z_]*\|/usr/lib/x86_64-linux-gnu/dri' $d/r.bin | sort | uniq -c
```

**The machines.** The project's build VMs, one size
(`~/tcc/atomos-coordination/build-vms.md`: Azure Standard_D64ads_v7 Spot,
64 vCPU, 251 GiB); read on both machines of the registry runs,
atomos-build10 and atomos-build19: an AMD EPYC 9V45, kernel
6.12.122+deb13-cloud-amd64, Debian 13; `/tmp`, where `$d` lies, is
`tmpfs` on both. The builds are on the VMs' local NVMe (`/srv/work`).
Shared with other runs (load per core 0.01 at the first registry run's
start). Neither has a `/dev/dri` or a `/dev/video*`.

## Results

**On the booted desktop**, the same 27 processes of `ada`'s each of the
three times, each by its declaring module:

| Processes | Unit or scope | Declared by |
| --- | --- | --- |
| `atomos-compositor`, and `(sd-pam)` | `session-c13.scope` | the desktop module's session unit |
| `atomos-shell` close-dialog, overview, panel, switcher | `user-<uid>-session.slice/atomos-shell-*.service` | the desktop module |
| `atomos-session-manager` | `atomos-session-manager.service` | the desktop module |
| the ten apps | `app.slice/app-de.ts13.atomos.*.service` | the desktop module |
| `atomos-secret-service` | `session.slice/atomos-secret-service.service` | the desktop module (decision 0242) |
| `systemd --user`, and `(sd-pam)` | `user@<uid>.service/init.scope` | logind, for a session of class `user` |
| `dbus-daemon --session` | `session.slice/dbus.service` | `dbus-user-session`, which the desktop module lays |
| `pipewire`, `wireplumber`, `pipewire-pulse` | `session.slice/<unit>` | the media module (decision 0220) |
| **`pipewire -c filter-chain.conf`** | **`session.slice/filter-chain.service`** | **none: Debian's link `/etc/systemd/user/default.target.wants/filter-chain.service`** |
| `sshd-session`, `sleep infinity` | `session-7.scope` | the test's own login |

- Debian's links under `/etc/systemd/user` also enable `pipewire.socket`,
  `pipewire-pulse.socket` and `ssh-agent.socket` (the last listening, no
  program behind it). `00-atomos.preset` (system scope) names no PipeWire
  unit; nothing lies under `/etc/pipewire` or `/etc/wireplumber`.
- No other filter chain: neither `pipewire.conf` nor `pipewire-pulse.conf`
  names `filter-chain`; WirePlumber's `node/software-dsp.lua` loads
  `libpipewire-module-filter-chain` only for a node its
  `node.software-dsp.rules` name, and no file of the image names a rule
  (`wireplumber.conf` lays the component, `wireplumber.conf.d` holds only
  `alsa-vm.conf`).
- `ada`'s `~/.cache/gstreamer-1.0/registry.x86_64.bin`, 1,341,603 bytes,
  was written in the minute she logged in (16:31 by the guest's clock),
  while her session started its apps, the Camera and the Sound Recorder
  among them, both of which start GStreamer; which process scanned then
  was not seen.
- **Her registry removed, the Sound Recorder restarted:**
  `gst-plugin-scanner` ran as the child of `atomos-sound-recorder` (its
  parent's program), in the app's own unit
  (`app.slice/app-de.ts13.atomos.SoundRecorder.service`), and a registry of
  1,341,603 bytes was written. **Restarted twice more with it kept:** no
  helper ran in either 30 s, and the registry's time stayed the same.
- The plugin file read (`libgstcoreelements.so`) has the time 0
  (1970-01-01), as the image's files have (the build's
  `SOURCE_DATE_EPOCH`).

**GStreamer's start**, `gstreamer::init`, wall-clock milliseconds, each
start:

| Registry | Starts | Each | Helper started | Calls on files |
| --- | ---: | --- | --- | ---: |
| none | 5 | 326.4, 305.6, 302.6, 305.2, 304.8 | `gst-plugin-scanner`, once | -- |
| made beforehand | 5 | 6.8, 6.9, 6.7, 6.7, 6.5 | none | 331 |
| made beforehand, `GST_REGISTRY_UPDATE=no` | 5 | 5.9, 5.9, 5.9, 5.8, 5.9 | not traced | 23 |
| made beforehand, one plugin's time changed | 1 | 51.4 | `gst-plugin-scanner`, once | -- |
| none, the files laid in the reverse order | 1 | 313.1 | not traced | -- |
| none, the host's own directory (second form) | 1 | 299.2 | not traced | -- |
| made beforehand, the host's own directory (second form) | 1 | 24.1 | none | -- |

- The registries made from one directory laid twice in the same order
  (`fwd.bin` and `fwd2.bin`, `cmp`): the same bytes. Made from the same
  files laid in the reverse order: 1,419,507 bytes against 1,419,510,
  different from byte 81.
- **Device plugins:** with no render node and no video device, the `va`
  plugin (`libgstva.so`, the bad set) and `v4l2codecs` registered no
  element. The registry holds the strings `/dev/dri` and `renderD` twice
  each, `/dev` three times, and `LIBVA_DRIVER_NAME`, `LIBVA_DRIVERS_PATH`
  and `/usr/lib/x86_64-linux-gnu/dri` once each -- searched over the whole
  file, so not tied here to a plugin's entry; the `LIBVA_` variables and
  the render nodes are VA-API's. On a machine with a graphics processor
  its registry holds `vah264dec`, `vah265dec`, `vavp9dec` and `vaav1dec`
  (decision 0220's laptop check): no control run with a render node was
  made here. The good set's `video4linux2`, which makes its
  memory-to-memory codec elements per device too, was not read (its
  lookup above used a wrong name).

## Reading

- **`filter-chain.service`** is the per-person service manager's, and goes
  with every unit of that manager Debian enables, once the block that makes
  a person's programs units of the system manager lands: it leaves them
  out of the images by construction, with a claim that every unit file
  under the per-person unit directories is systemd's own (01-sessionunits
  item 1; D-20261223-0822). Until then it runs. What that block derives
  from upstream's `pipewire.service` reads `pipewire.conf`, which names no
  filter chain; this is read from the shipped configuration, as the
  system unit is not built yet.
- **The helper runs because nothing makes the registry** decision 0111
  presumes. Each person pays the scan once, at her first GStreamer use --
  at the login, where her apps start it -- and again where a plugin's file or a
  dependency it declares changes: with the image's files at time 0, a
  plugin an image update changes is noticed by its size alone (not
  measured).
- **A registry made at build time would hold no VA-API element.** The
  build sandbox has no render node, so the `va` plugin registers nothing
  there. With `GST_REGISTRY_UPDATE=no` the machine would then never offer
  a VA-API element: not the decoders decision 0220's laptop check reads,
  nor the JPEG decoder and `vapostproc` the Camera takes first (decision
  0223), nor the encoders it chooses first (decision 0330). Without it,
  GStreamer would see the render node, scan the plugin again by the
  helper, and fail to save the result in a registry the image holds
  read-only -- at every start (GStreamer's design, read from its
  registry's dependency check; not measured here). So the registry belongs
  where the devices are: the plan (roadmap M22.292, a departure from
  decision 0111's premise) is to make it on the machine by a declared and
  confined unit, once the render and video nodes exist and before any
  session, and again when such a node arrives, and to have every session
  read it with `GST_REGISTRY_UPDATE=no`. That runs no
  program in the build sandbox (CONTRIBUTING §15.18).
- **The 6.7 ms** are of a copy on `tmpfs`; on the host's own directory
  the one start with a registry took 24.1 ms. Either way the helper did
  not start.
- **Its bytes** follow the order the plugin directory is read in
  (`gst_registry_scan_path_level`), which on `tmpfs` is the reverse of the
  order the files were made in and on ext4 the order of their names'
  hashes (measurement 0107): a registry made on the machine is the
  machine's state, not the image's, and is no part of a repeatable build.
- **Not measured:** the times on the test laptop; whether a render node's
  time, set anew at every boot, changes the `va` plugin's dependency (and
  so starts the helper at the first use after each boot); a scan in an
  app's own process (`GST_REGISTRY_FORK=no`).

## Raw lines

The probes' output (`qemu-probe.log`, `qemu-probe2.log`), the registry
runs (`registry-lab.log`), the lane's two programs (`lab_registry.rs`,
`lab_registry2.rs`) and the probes' code (`media.rs.probe`,
`probe2.diff`) are in the lane's logs of 2026-12-25 (`strayprograms-lab`),
kept beside the repository, not in it.
