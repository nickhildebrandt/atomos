# 0232 -- A device provider against a sound server its socket starts

**Date:** 2026-12-23
**Question:** Does `GStreamer`'s `pulsedeviceprovider`, started while the
sound server's socket listens and the server itself does not run yet --
as the person's manager holds `pipewire-pulse.socket` from
`sockets.target` and starts `pipewire-pulse` on the first connection
(systemd.socket(5), `Accept=no`) -- wait for the server and start, so
that the microphones (`atomos-microphones`) need one start and no retry
(makeshift B1-18, the owner's decision of 2026-12-23 07:20; roadmap
M22.300)? And what does the provider do when the server ends after it
started?
**Answer:** **The start waits for the server its own connection starts,
and succeeds: the microphone was listed 20.6 ms after the start.** With
no socket at all the start is refused after 15.6 ms, and a server that
fails as it is started is refused 15.3 ms after the start, so no start
hangs; one start is enough, and the two-second retry was removed. **A
server that ends after the start is not seen at all:** the provider posts
no message on its bus, keeps its list (the microphones still listed, a
recording still offered), and a second start in the same process is
handed that list without a connection, until every follower has stopped;
only a start after that connects anew. That gap is open in M22.300, its
proposed carrier 02-mediarecipes' move to PipeWire's own provider.

**Amended 2026-12-27** (block sessionunits; D-20261223-0822): the
person's manager holds no `pipewire-pulse.socket` any more; the PulseAudio
server is `pipewire-pulse@<uid>.service`, a unit of the system's manager
started with the person's first login. The answer's premise -- the socket
listens before any app's provider starts -- is kept by order instead:
the session's unit, whose compositor starts every app, wants the person's
PulseAudio server and starts after the server's start. The server says
no readiness (upstream's unit is `Type=simple`, and PipeWire 1.4.2 sent
no `READY=1` as `Type=notify`), so the order is of its start alone. A
provider started with no socket is still refused within 16 ms, so the one
start rests on the margin between the socket's bind and the session's
first clients, **measured on the booted desktop** (below, "The margin
after the socket unit"): in four boots the socket is bound 142 to
249 ms after the server is executed, the compositor is executed 21 to
89 ms *before* that bind -- the order holds the compositor to the
server's execution, not to its socket -- and the compositor's first
client, a part of the shell, starts 604 to 682 ms after the bind, its
first app 1034 to 1133 ms after it: some forty times the provider's
16 ms, and between two and a half and four and a half times the
server's own time to its socket. A margin on this hardware,
not a guarantee: a machine on which the PulseAudio server takes longer
to its socket than the compositor to its first client loses it, which
only a readiness the server says (or a socket held before it, as the
person's manager held one) would close.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build`, AMD EPYC 9V45, 64 vCPUs,
  Linux 6.12.122 (Debian 13 cloud kernel), load per core 0.25 at the run.
- **Packages (Debian 13):** `gstreamer1.0-pulseaudio` 1.26.2-1+deb13u3,
  `libgstreamer1.0-0` 1.26.2-2, `libpulse0` 17.0+dfsg1-2+b1, `pipewire`
  1.4.2-1, `systemd` 257.13-1~deb13u1.
- **The socket's holder:** `systemd-socket-activate --listen <dir>/native`,
  systemd's own implementation of the activation protocol: it binds and
  listens, says `Listening on <path> as 3.`, waits for the first
  connection and executes the server in its own process with
  `LISTEN_FDS=1` and `LISTEN_PID` its own, as a socket unit with
  `Accept=no` does. Only the variables named by `--setenv` (and `TERM`,
  `PATH`, `USER`, `HOME`) reach the server.
- **The server:** `pipewire -c <dir>/pipewire.conf`, the configuration of
  the Sound Recorder's window test (`tests/window/sound_server.rs`,
  `CONFIGURATION`): the native protocol, a dummy driver, the default
  metadata, one source `atomos_test_microphone` (a null audio sink of the
  class `Audio/Source/Virtual`), and `libpipewire-module-protocol-pulse`
  at `unix:<dir>/native`, which takes the handed socket (it looks it up
  among `LISTEN_FDS` by its path). No session manager, no bus.
- **The client:** the process-wide `pulsedeviceprovider`, its `server`
  property set to `unix:<dir>/native`, started by
  `atomos_microphones::Microphones::start` on a worker thread, as the
  Sound Recorder and the Camera start it. Times are the process's
  monotonic clock from the run's first line, read on the main context.

## Command

The cases ran as one window test of the Sound Recorder's, added for the
run and removed after it (the window test that stayed proves case B on
every gate), on `atomos-build`, from a checkout of the block's tree:

```
cargo test -p atomos-sound-recorder --test window -- sound_server --nocapture
```

Its body, written here for the test's helpers as they stayed (`Told`
in place of the run's own function that set the provider's server), to
add to `tests/window/sound_server.rs` and the harness's list to take the
measurement again:

```rust
fn measured() {
    gstreamer::init().unwrap_or_else(|error| panic!("{}", said(&error)));
    gstreamer::log::set_threshold_from_string("pulse*:6", true);
    let epoch = std::time::Instant::now();
    let stamp = move |what: &str| eprintln!("MEASURE {:>8.3} ms {what}",
        epoch.elapsed().as_secs_f64() * 1000.0);
    // A: no socket at all.
    let told = Told::server(Path::new("/nonexistent-atomos/native"));
    let provider = told.0.clone();
    let absent = atomos_microphones::Microphones::new();
    stamp("A start, no socket");
    absent.start(SESSION.provider);
    until("A refusal", || absent.unavailable().is_some());
    stamp(&format!("A refused: {:?}", absent.unavailable()));
    absent.stop();
    // B: the socket listening, nothing behind it.
    let mut server = SoundServer::listening();
    let _told = Told::server(&server.socket());
    let microphones = atomos_microphones::Microphones::new();
    stamp("B start, socket listening, nothing behind it");
    microphones.start(SESSION.provider);
    until("B", || microphones.listed() || microphones.unavailable().is_some());
    stamp(&format!("B listed={} found={:?} unavailable={:?}",
        microphones.listed(), microphones.found(), microphones.unavailable()));
    // C: the server ends after the start; every bus message stamped.
    let bus = provider.bus();
    bus.add_signal_watch();
    let handler = bus.connect_local("message", false, move |values| {
        let message = values.get(1).and_then(|v| v.get::<gstreamer::Message>().ok());
        eprintln!("MEASURE {:>8.3} ms bus message: {:?}",
            epoch.elapsed().as_secs_f64() * 1000.0,
            message.map(|m| format!("{:?} {:?}", m.type_(), m.structure())));
        None
    });
    let changes = std::rc::Rc::new(std::cell::Cell::new(0));
    microphones.connect_changed({ let changes = changes.clone();
        move |_| changes.set(changes.get() + 1) });
    stamp("C kill the server");
    let _ = server.child.kill();
    let _ = server.child.wait();
    spin(std::time::Duration::from_secs(3));
    stamp(&format!("C after 3 s: changes={} listed={} found={:?} unavailable={:?} \
        provider.devices={} started={}", changes.get(), microphones.listed(),
        microphones.found(), microphones.unavailable(), provider.devices().len(),
        provider.is_started()));
    // D: a server listening again behind a new socket.
    let back = SoundServer::listening();
    let _told_back = Told::server(&back.socket());
    spin(std::time::Duration::from_secs(3));
    stamp(&format!("D after 3 s: changes={} found={:?}", changes.get(), microphones.found()));
    // E: a second follower while the first follows.
    let second = atomos_microphones::Microphones::new();
    second.start(SESSION.provider);
    until("E", || second.listed() || second.unavailable().is_some());
    stamp(&format!("E second: found={:?} unavailable={:?}", second.found(), second.unavailable()));
    // F: every follower stopped, one started anew.
    second.stop();
    microphones.stop();
    let third = atomos_microphones::Microphones::new();
    third.start(SESSION.provider);
    until("F", || third.listed() || third.unavailable().is_some());
    stamp(&format!("F anew: found={:?} unavailable={:?}", third.found(), third.unavailable()));
    third.stop();
    bus.disconnect(handler);
    bus.remove_signal_watch();
}

/// Runs the default context for `long`, whatever happens meanwhile.
fn spin(long: std::time::Duration) {
    let context = glib::MainContext::default();
    let until = std::time::Instant::now() + long;
    while std::time::Instant::now() < until {
        context.iteration(false);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
```

The server's lines were printed after case B (`MEASURE server: ...`);
for case D the second server's lines were printed with each stamp.

## Raw numbers

The run of 2026-12-23 09:36 (UTC+1), `atomos-build`, unit
`atomos-microphonestart-run-20261223T093633-4089751`:

```
MEASURE    0.039 ms A start, no socket
MEASURE   15.601 ms A refused: Some(NoSoundServer)
MEASURE   19.801 ms B start, socket listening, nothing behind it
MEASURE   40.427 ms B listed=true found=[Found { name: "atomos_test_microphone", description: "Test Microphone", channels: None, default: true, monitor: false }] unavailable=None
MEASURE server: Listening on /tmp/atomos-sound-RaA4RZ/native as 3.
MEASURE server: Communication attempt on fd 3.
MEASURE server: Execing pipewire (pipewire -c /tmp/atomos-sound-RaA4RZ/pipewire.conf)
MEASURE   40.574 ms C kill the server
MEASURE 3041.955 ms C after 3 s: changes=0 listed=true found=[Found { name: "atomos_test_microphone", ... }] unavailable=None provider.devices=1 started=true
MEASURE 6049.469 ms D after 3 s: changes=0 found=[Found { name: "atomos_test_microphone", ... }] server said ["Listening on /tmp/atomos-sound-6VnH7E/native as 3."]
MEASURE 6064.947 ms E second: found=[Found { name: "atomos_test_microphone", ... }] unavailable=None server said ["Listening on /tmp/atomos-sound-6VnH7E/native as 3."]
MEASURE 6075.261 ms bus message: Some("DeviceAdded Some(GstMessageDeviceAdded { device: (GstDevice) (GstPulseDevice) pulsedevice2 })")
MEASURE 6085.567 ms F anew: found=[Found { name: "atomos_test_microphone", ... }] unavailable=None server said ["Listening on ...", "Communication attempt on fd 3.", "Execing pipewire (pipewire -c /tmp/atomos-sound-6VnH7E/pipewire.conf)"]
```

No bus message came between C and E; the only one of the run is F's
`DeviceAdded`. (`channels: None`: the measured source had no
`audio.channels` property; the window test's source has one, as
WirePlumber's ALSA nodes do.)

The run before it, the same morning on `atomos-build`, gave case B' by
accident: the server's runtime directory was set on
`systemd-socket-activate` itself and did not reach the server, which
ended at once (`name pipewire-0 is not an absolute path and no runtime
dir found`, `failed to create context`):

```
MEASURE   19.133 ms B start, socket listening, nothing behind it
MEASURE   34.441 ms B listed=false found=[] unavailable=Some(NoSoundServer)
```

| Case | What | Result |
| --- | --- | --- |
| A | no socket | refused, 15.6 ms after the start |
| B | socket listening, server not running | the provider's connection starts the server; listed 20.6 ms after the start |
| B' | socket listening, the started server fails | refused, 15.3 ms after the start |
| C | the server killed after B | no bus message in 3 s; list kept; provider still started |
| D | a server listening again (a new socket) | nothing; list kept |
| E | a second follower while the first follows | the same list, no connection made |
| F | every follower stopped, one started anew | connects, `DeviceAdded`, a fresh list |

## Conclusion

- One start of the provider is enough where the socket listens before
  the app starts: the start's connection is taken by the socket, the
  server started behind it answers, and the start returns once it has --
  in some 20 ms here. A refusal comes back as fast whether the socket is
  missing or the server fails, so a start never waits on a server that
  will not come. The microphones' retry is not needed for the late
  server, and was removed (M22.300).
- The order the conclusion rests on is the session's: `sockets.target`
  before every app's unit. A unit order that broke it would leave the
  microphones unlistable until the window opens again; a claim on a booted
  desktop that holds the order is 00-sessioncompose's (the coordinator's
  ruling of 2026-12-23).
- `pulsedeviceprovider` does not follow its server's end (cases C to E):
  its context's state callback only wakes its own loop. A provider that
  follows the end -- removing its devices on the connection's end and
  listing them again when the server is back -- is required of whatever
  replaces it; cases C to F are the test it has to pass.

## The margin after the socket unit (2026-12-27)

**Hardware:** the media stack's QEMU test machine (`its_hardware`: two
processors, an Intel HD Audio card, a `bochs-drm` screen), booted on
build VMs; systemd 257, PipeWire 1.4.2; the desktop image of the block
sessionunits as staged on develop b39b29f31df6.

**Command**, [as a QEMU test is run](README.md#running-a-records-commands):

```
cargo test --locked -p atomos-cli --features qemu \
    --test qemu -- --exact \
    desktop_session::a_desktop_session_plays_and_records_sound_through_its_card --nocapture
```

Its step `her_pulse_server_listens_before_her_session_s_first_client`
(`crates/atomos-cli/tests/acceptance/media.rs`), the first after her
session is on the seat, reads as root: the PulseAudio server's
`ExecMainStartTimestamp` on both clocks and the session's unit's (the
compositor's), from the system's manager over the bus; the time the
server's socket `/run/user/<uid>/pulse/native` was last modified, which
`bind` sets as it makes the socket, put on the monotonic clock by the
server's two stamps, which holds where the wall clock was not stepped
between the server's start and the bind: the step reads PID 1's lines
that the time was changed, and refuses a run with one between them; and each process of the person's with its start (the
22nd field of its `stat`, in clock ticks since the boot, 1/100 s) and its
control group. The compositor's clients are the shell's parts, units of
the system's in her session slice, and her apps, in her own manager's
`app.slice`. The step holds the bind before the first of them on every
run of the test.

| Run | Server's start to its socket | Socket to the compositor's start | Socket to the shell's first part | Socket to the first app |
|---|---|---|---|---|
| QEMU 12 | 248.7 ms | -89.0 ms | 682 ms | 1052 ms |
| QEMU 13 | 244.2 ms | -36.3 ms | 652.8 ms | 1132.8 ms |
| QEMU 14 | 141.6 ms | -21.1 ms | 603.8 ms | 1033.8 ms |
| QEMU 15 | 217.5 ms | -26.4 ms | 663.9 ms | 1123.9 ms |

A process's start is read to 10 ms, the socket's time to the coarse
clock `tmpfs` stamps with, a few milliseconds.
