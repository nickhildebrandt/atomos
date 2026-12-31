# 0332 -- atomos-pipewire: atomos's one client of PipeWire's native protocol

**Date:** 2026-12-24 · **Status:** amended 2026-12-29 (D-20261229-1411, D-20261229-1411-2: atomos-media-policy in WirePlumber's place, one way to every device); accepted 2026-12-24 (the lane
pipewireaccess1's, within the owner's permission decision 0274 and its
roadmap row M22.175; implementation details are the lane's, decided and
reported; amended 2026-12-29 by the owner's ruling D-20261229-0241-2:
the person's sound, and calls that never wait) · **Paragraphs:** §3,
§5, §7 · roadmap M22.175 (amended 2026-12-24), M22.732 · **Builds on:**
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md),
[0223](0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md),
[0241](0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md),
[0220](0220-the-media-stack-is-a-module-of-its-own.md) ·
[Q-593](../QUESTIONS.md#settled) ·
[specification](../specification/pipewire.md) ·
**Amended by:** D-20261229-1411 and D-20261229-1411-2 (the owner,
2026-12-29: atomos's own session policy in WirePlumber's place, its one
binding of SPA's plugins granted, and one way to every device -- the
amendment below; [specification](../specification/media-policy.md))

## Context

Decision 0274 puts every sensitive resource behind one decision that every
mediator asks. For the microphone and the camera the mediator is whatever
sets a PipeWire client's permissions: PipeWire itself decides nothing of
the person's consent; it holds, for each client, a permission per global
(read, write, execute, metadata, link), and a client without read on a
node does not see it. M22.175 asks for "the PipeWire access agent for the
microphone, and the camera's node permissions set and dropped live". So
something of atomos's must speak to the person's PipeWire as its manager:
read the registry -- the clients, nodes, ports and links, with their
properties -- and read and set a client's permissions, live.

Two ways were weighed (the brief's step 0):

- **(a) A crate of atomos's own**, `atomos-pipewire`: PipeWire's native
  protocol, version 3, over the Unix socket, in Rust, on atomos-syscall's
  descriptors -- SPA's POD read and written, the messages and their footer,
  and a synchronous client on one thread on poll(2), with no GLib and no
  executor. The access agent (part 2, `08-pipewireaccess`) and the
  portal's camera are its users.
- **(b) WirePlumber's access hook**: the session manager every desktop
  image already runs (decision 0220) sets a new client's permissions from
  Lua scripts (`access/access-default.lua`, `access-portal.lua`), and its
  D-Bus plugin (`module-portal-permissionstore`) asks the portal's
  PermissionStore whether an app may have the camera.

## Decision

**(a).** atomos speaks PipeWire's native protocol through
`atomos-pipewire`, its one client of it, and through no other: no binding
of libpipewire, and no policy in WirePlumber's scripts. WirePlumber stays
the session manager -- devices, routing, defaults -- and sets no
permission atomos's consent decides.

Why not (b):

1. **It answers to the wrong store.** WirePlumber's hook asks
   `org.freedesktop.impl.portal.PermissionStore`, which decision 0274
   replaces with the one permission service; there is no Varlink client in
   WirePlumber to ask that service, and no way for its scripts to tell the
   service when a use begins and ends (0274 point 7, the indicator and the
   history, read from the graph).
2. **It reads what the person may write.** WirePlumber reads its
   configuration and scripts from the person's own `$XDG_CONFIG_HOME` and
   `$XDG_DATA_HOME` first; anything running as the person could put a
   script there that grants every client everything. Decision 0274 says
   never a grant from anything a person may write. Pinning its search path
   away would be a patch on another program's policy engine, not a design.
3. **It runs as the person.** A mediator the person's processes can signal
   or replace by the configuration above is what 0274's threat model
   refuses ("a compromised mediator ... never widens a grant"); the agent
   built on (a) is a system unit in the person's slice (D-20261223-0822)
   that holds the manager's socket, and nothing of the person's writes its
   policy.
4. **It adds code outside Rust**: a Lua interpreter's policy, and for the
   Varlink call a WirePlumber module in C -- a C library's binding the
   owner's rule of 2026-12-22 20:36 (D-20261222-2036) reserves to his
   choice, for no gain over (a).

Why (a) and not a binding of libpipewire either: decision 0241 measured
libpipewire's client at 3.4 to 4.1 ms and 6.1 to 6.6 MiB with seven modules
and three SPA plugins loaded into the process and 447 `unsafe` lines
(measurement 0172), and it puts a C parser of what the daemon sends -- and
through the daemon what any client names itself -- into the mediator's
process. The crate here has no `unsafe` (`#![forbid(unsafe_code)]`), and
every byte the daemon sends is read by a bounded, checked reader that is
fuzzed (CONTRIBUTING §7). **No cost measurement was taken in this
block** -- neither this crate's time and memory nor WirePlumber's: the
choice rests on the reasons above, and the cost on measurement 0172's
figures for libpipewire. What was proven is function, not cost: the
client works against PipeWire 1.4.2 started by the tests -- its registry
equals `pw-dump`'s listing, and permissions it sets on a second client
take effect, read back by `pw-cli` and seen by that client.

### What the crate is

1. **SPA's POD, all 19 types**, read and written as `spa/pod/pod.h` and
   `builder.h` lay them out: sizes exact, elements filling their body,
   padding read over and written as zeros; nested at most 32 deep and
   at most 16 MiB long (the 24 bits a header's size has). A reader of any
   bytes, read or refused, never a panic.
2. **Messages** as `protocol-native` frames them: the header's four words,
   the payload, and the footer -- whose registry generation is read and
   told, and whose other opcodes are passed over as the daemon passes them.
3. **Strings are bytes.** A string, and a property's value, is carried as
   the bytes that came before the one zero that ends it (`Text`), never
   refused for not being UTF-8: another client's name cannot end the
   agent's connection. A string whose body holds another zero is refused,
   where SPA's reader stops at the first and passes over the rest: two
   readings of one string are never left to differ.
4. **Strict on what the daemon writes, not ended by what clients chose.**
   A frame that breaks the layout, and an event of the core, the registry
   or a client not of its shape, end the connection for good, and every
   later call says so; libpipewire skips an event it cannot parse. A
   node's, a link's or a port's events carry PODs other clients chose --
   a link's format copies through every property either side added to its
   formats (`spa/pod/filter.h`) -- so one of those that does not read is
   handed on as `Event::Unreadable` -- its footer read all the same, found
   past the length the payload's header says, since the daemon tells each
   registry generation once -- and the connection goes on: a confined
   app cannot end the access agent's connection by the format it offers.
   An event for a proxy the client released is passed over, as the daemon
   may send one before it takes the release; fields an event carries past
   those of its version are passed over, as libpipewire passes them; and a
   footer is read as the daemon reads one, an unreadable one passed over.
   A generation lost so is not harmless: the daemon passes over, without a
   word, a permission for a global made after the generation the client
   told -- a revocation too. So the generation is read from every footer
   that comes whole, beside an unreadable payload too, and a caller that
   must know what a client holds reads its permissions back.
5. **Ids reused are never taken for the ones before.** The client tells
   the daemon, in the next message's footer, the highest registry
   generation it has read, once. So a permission set for an id the daemon
   has given to a newer global since is refused by the daemon rather than
   set on that newer global -- the guard against reuse of a global's id,
   which for a mediator is a security property. A proxy's id is reused
   too, once the daemon gives it back: each proxy carries a serial in its
   handle, a call through a handle whose proxy is gone ends as `Gone`
   before anything is sent, and a bind waits for its sync, so that the
   daemon's refusal of a global gone meanwhile is the bind's error. A
   call's refusal is matched by its sequence, said of its proxy or -- the
   proxy gone before the daemon read the call -- of the core.
6. **A sync ends at its own `Done`**: the core's, of its own sequence. The
   daemon sends a client with no registry yet a `Done` of no object and
   sequence 0 whenever a global is made (`global.c`), which a match by
   sequence alone takes for the first sync's.
7. **Bounds of the connection**: at most 64 descriptors waiting (the
   daemon's own bound is 28 a message); permissions read 1024 at a time,
   each page taken only of the index asked; every wait bounded by the
   caller's deadline, also while the daemon never stops sending; half a
   message written ends the stream. `Hello` is sent with
   version 4, as libpipewire sends it, though `protocol.dox` says 3.
8. **One thread, poll(2)**: the connection is a descriptor the caller polls
   with its other ones; nothing spawns a thread, and nothing but tests
   runs an external program. The socket is reached through the directory's
   descriptor (`/proc/self/fd/N/<name>`, CONTRIBUTING §5d rule 40), so
   that a long runtime directory and a moved one are no matter.

## Consequences

- Part 2 (`08-pipewireaccess`) builds the access agent on this crate: the
  restricted socket's clients held until the decision, their node
  permissions set and dropped live, each use told to the permission
  service. Whether WirePlumber's own access scripts are then turned off
  for that socket is part 2's to settle, with the agent in place.
- The portal's camera (M22.44) sets its node permissions through the same
  crate, not through WirePlumber's portal hook.
- What the crate does not speak -- streams, the node's and port's methods
  beyond their information, metadata, the factories -- is not built: an
  interface is added when a user needs it, with its tests and its fuzzing.
- Two fuzz targets hold the readers: `read_pipewire_pod` and
  `read_pipewire_message`.

## Amended 2026-12-29: the person's sound, and calls that never wait

The owner's ruling D-20261229-0241-2 makes this crate the one client of
PipeWire for the person's sound as well
([decision 0241](0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md),
amended the same day). This amendment moves the settings daemon onto
it; the Settings, `atomos-pulseaudio`'s one caller left, move in
03-pipewirestream, which ends that crate. Two parts were added:

- **Posted calls** (REQ-PIPEWIRE-16). A program whose loop waits on
  other descriptors too -- the settings daemon's `poll(2)`; the
  Settings' GLib loop from 03-pipewirestream on -- may not be held by a
  daemon that hangs. A
  connection started with `Connection::start` connects, greets and asks
  for its registry without waiting; bind, enumerate, set a parameter,
  set a metadata key, sync and release are posted, queued behind what
  waits and written as the socket takes it, the program waiting for
  writing too while `wants_write` says so. What is queued is bounded
  (`MOST_QUEUED`, 1 MiB): a daemon that reads nothing ends the
  connection (`Error::Backlog`), never the program's memory. The
  waiting calls stay for the access agent and the policy, whose waits
  are their own.
- **The sound** (`sound`, REQ-PIPEWIRE-17 and -18): the graph of what a
  person hears and records read whole into one model -- the session's
  sinks and sources, cards with their profiles and routes, what plays
  and records, the defaults -- each parameter read anew when its serial
  turns and replaced at the sync after its enumeration, as
  `pipewire-pulse`'s manager replaces it; and each change a person makes
  written as `pipewire-pulse` writes it. The volume's scale is libpulse's
  cubic one (`channels`), so the levels shown are the ones GNOME's and
  libpulse's programs show. The streams a program plays or records
  itself are no part of it: they are the stream module's.

## Amendment (2026-12-29): atomos's own session policy, and one way to every device

The owner decided (D-20261229-1411, 14:11): "PipeWire stays, controlled by
atomos's own policy in Rust; WirePlumber, GLib and Lua go", and granted the
one crate that binds PipeWire's C plugin interface (SPA) for the sound
cards, "complete, stable, fast, safe, its unsafe code in that crate alone".
And (D-20261229-1411-2): "One owner for each thing in media: PipeWire is
the one way to every microphone, loudspeaker, camera and screen, for
atomos's programs and for the browser alike; atomos's media library reads,
writes, decodes, encodes and edits media and never opens a device. No
second way beside it."

So this record's "WirePlumber stays the session manager" falls. What
stands in its place:

1. **The session manager is `atomos-media-policy`**, a program of atomos's
   own in Rust, a unit of the system manager in the person's session slice
   (D-20261223-0720-3, D-20261223-0822), its rules compiled into it and read
   from no file the person may write -- this record's reason 2 against
   WirePlumber's scripts, met. It hosts each sound card's device, names its
   nodes as WirePlumber names them, keeps the person's profiles, routes and
   volumes, writes the effective defaults beside the person's choice in the
   `default` metadata, links every stream and moves it when its node goes,
   and suspends what stands idle.
2. **It hosts the cards in its own process** -- the one place a plugin of
   another author's is loaded into a program of atomos's, which decision
   [0311](0311-no-plugins-and-no-webassembly.md) otherwise refuses, by the
   owner's grant D-20261229-1411 --, through ALSA's card plugin
   (ACP, `api.alsa.acp.device`) loaded by `atomos-spa`, the binding the
   owner granted -- as WirePlumber does -- and exports each card's device to
   the daemon through `client-device`, making the card's nodes through the
   daemon's `adapter`. The spike's other way, the daemon hosting the cards
   itself through `spa-device-factory` (roadmap M22.619), was measured and
   read and does not do: the nodes a device hosted in the daemon makes have
   no name and no description, and no client can give them one (PipeWire
   1.6.12, `impl-device.c` `device_add_object`, `alsa-acp-device.c`
   `emit_node`); PipeWire's PulseAudio server then calls every sink
   "unknown" and finds no default by name; and such a device dies with the
   client that made it (`module-spa-device-factory.c`, no
   `object.linger`) -- the mediapolicy lane's report of 2026-12-28.
3. **atomos-pipewire stays the one client of the protocol**: the policy,
   the access agent (08-pipewireaccess), the settings daemon and the
   Settings (D-20261229-0241-2, the lane pipewireonly), the compositor's
   screen casts and atomos Media's streams (03-pipewirestream) speak it, and
   no program of atomos links libpipewire. The binding to SPA reaches the
   cards' plugin and nothing of the protocol.
4. **The access agent's question, as the images stand**: with no
   WirePlumber, no access script of its sets a permission, and the policy
   grants none. 08-pipewireaccess's restricted socket and agent are not on
   the line yet (no image has a `pipewire-0-apps`): the person's daemon
   runs Debian's `pipewire.conf`, whose `module-access` stands in its legacy
   mode (`/usr/share/pipewire/pipewire.conf`, the module's arguments left
   commented out), so that every client on `pipewire-0` is given its
   permissions whole at once and plays with no manager granting it -- the
   policy's acceptance claim
   `a_client_on_the_programs_socket_plays_with_no_manager_granting_it`
   holds it, and fails where the socket is put in `default` mode with
   nobody granting. No app account exists yet, so no rule by uid is
   needed. Once 08-pipewireaccess lands, its restricted socket and agent are
   the one way a confined app reaches a node, and its agent, not the
   policy, grants.

### Who does what (D-20261229-1411-2)

| what | who | how |
| --- | --- | --- |
| a sound card's device: its control device, mixer, jack detection, UCM | `atomos-media-policy` | ALSA's card plugin (ACP) through `atomos-spa`, in the policy's own process |
| a sound card's PCM, playing and recording | PipeWire's daemon | the card's nodes, made by the policy through the daemon's `adapter` |
| a Bluetooth headset's device, and BLE-MIDI's enumeration | `atomos-media-policy`, once it loads BlueZ's plugin, which `atomos-spa` names and does not build yet (D-20261229-1411) | none until then: with WirePlumber gone, no sound endpoint and no BLE-MIDI enumeration is registered with BlueZ (roadmap M22.20) |
| profiles, routes, volumes and mute of a card; a stream's volume kept | `atomos-media-policy` | the card's `Profile` and `Route`, the person's choices kept in its state directory |
| which sink and source are the defaults | `atomos-media-policy` | the `default` metadata: the person's choice (`default.configured.*`) read, the effective one written |
| where a stream goes, and its ports laid out | `atomos-media-policy` | links through the daemon's `link-factory`; `PortConfig` in the target's channels |
| a program's volume slider, the Settings' and the shell's | atomos-settingsd and the Settings through `atomos-pipewire` | the card's route or the node's `Props`, as PipeWire's PulseAudio server writes them |
| resampling to the graph's rate | atomos Media: libswresample in its worker (04-samplerateconversion), so that PipeWire converts nothing for atomos's own programs; a foreign program's stream: PipeWire's adapter (`audioconvert`) | one conversion per stream, never two |
| mixing within one app (an editor's tracks, a player's sound) | atomos Media | in f32, at the playback's rate (05-mediaengine2) |
| mixing between apps | PipeWire's daemon | the graph |
| a camera's formats | `atomos-pipewire`'s stream's offers (03-pipewirestream) | the camera's node, through the Camera portal's remote |
| a camera's node: V4L2's device found, its node made | `atomos-media-policy` (the coordinator's ruling of 2026-12-29 on the review, point 2) | each capture device the kernel announces or sysfs lists (`video4linux`), that udev's database says captures (`ID_V4L_CAPABILITIES`), while the person may open its file and the session is at its seat's screen: one node of SPA's V4L2 source asked of the daemon's `spa-node-factory`, named as WirePlumber names it, the plugin running in the daemon; taken away as the device, the access or the seat goes (REQ-MEDIAPOLICY-16, REQ-MEDIAPOLICY-19). `atomos-spa` is not widened: D-20261229-1411 grants it for the sound cards alone, and the policy opens no video device |
| a camera behind an image signal processor: libcamera's device | nobody in 1.0, unless a machine of the hardware scope needs it (the same ruling) | no machine the repository names needs it: the test laptop's camera is a UVC one on `uvcvideo` (measurement 0184), which V4L2's plugin serves. A laptop of the scope's families (D-20261227-1240, normal and business laptops) whose sensor sits behind Intel's IPU6 -- the kernel keeps `VIDEO_INTEL_IPU6` -- would need libcamera; none is named, and whether one must be is the coordinator's to rule |
| a camera's or a screen cast's picture linked to the stream that shows it | `atomos-media-policy` | the stream's `target.object`, else the video source of the highest priority (REQ-MEDIAPOLICY-15) |
| a picture's rotation and colour | atomos Media's renderer | -- |
| reading, decoding, encoding, writing media | atomos Media (`atomos-media`, decision 0399) | it opens no device and knows no sound card |
| the screen | the compositor | a node of its own through `client-node` (screencast2) |

No program but PipeWire's daemon and the policy opens `/dev/snd`, and no
program but PipeWire's daemon opens `/dev/video*`.

### Where develop still breaks it, and what removes it

| place | what it does | removed by |
| --- | --- | --- |
| atomos-camera `src/devices.rs` | GStreamer's `pipewiredeviceprovider` and `pipewiresrc` for the picture | 03-pipewirestream (the stream) and uiportcamera2 (the port), then 09-gstreamerexit |
| atomos-camera `src/devices.rs:206-231` | its microphone by `pulsesrc`, its sound by `pulsesink`: the PulseAudio protocol | 03-pipewirestream and uiportcamera2 |
| atomos-sound-recorder `src/devices.rs` | records by `pulsesrc`, plays by `autoaudiosink` | uiportrecorder1 and uiportrecorder2 on 04-mediaengine1 |
| atomos-microphones `src/provider/` | lists the microphones by the PulseAudio protocol's names for `pulsesrc` | uiportmicrophones (04-mediaengine1's addendum) |
| atomos-clocks-alarms' bell, the Clocks' preview | GStreamer's playback | uiportclocksalarms (07-uiportclocksalarms), uiportclocks3 |
| atomos-system-settings' meter and speaker test | `atomos-pulseaudio` | 03-pipewirestream (pipewireonly's amendment of 0241) |
| Chromium | the PulseAudio protocol through PipeWire's PulseAudio server | 08-browsersound (held, after 03-pipewirestream) |
| atomos-hardware-harness `claims/sound.rs` | lists `/dev/snd`'s names on the test laptop (reads names, opens none) | no break: a test tool of the laptop, no program of an image |
