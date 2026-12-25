# 0241 -- The Settings speak the PulseAudio protocol themselves, and read a person from accountsservice

**Date:** 2026-12-21 · **Status:** amended; accepted (decided in the block of
roadmap M22.75, M22.78, M22.128 and M22.129 and reported; the
accountsservice package on the desktop image is a question to the owner,
below; amended 2026-12-24 by decision 0340: the avatar chooser held back,
pending the owner's ruling; amended 2026-12-29 by the owner's ruling
D-20261229-0241-2: PipeWire's native protocol through `atomos-pipewire`) ·
**Amends:** [0217](0217-atomos-system-settings-and-its-page-to-service-map.md)
· **Amended by:** [0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md), the owner's D-20261224-1329-4 (2026-12-24) · [measurement 0172](../measurements/0172-the-settings-sound-client.md) ·
Q-593, Q-483, Q-043 · roadmap M22.75, M22.78, M22.128, M22.129

**Amended 2026-12-25** (lane ntpswitch; [decision 0207](0207-the-time-service.md) as amended 2026-12-24, D-20261224-1329-4): point 4's timedated, asked as the page opens and at each minute's start, is gone. The page follows the time service's own interface, `de.ts13.atomos.Time`, by `Watch`, which answers at once and again at each change, and so asks nothing on a timer: "Synchronised" where the service says the clock is synchronised -- set from sources that met the quorum, which the kernel says too -- and "Not synchronised" where it is unset or in holdover, or, with the line "Nothing this machine reaches can set the clock", where nothing can set it; where the service does not answer, or refuses this account, the row says so in decision 0217's sentence -- the time service's server refuses no call, and a connection over its account's share, which it ends unanswered, is said as no answer. The page draws only its own clock again at each minute's start. The owner decided that programs learn the clock's state through the time service's interface, never a file; the reason point 4 gave for the kernel's word -- one signal whichever service keeps the clock -- fell with chrony, as the time service is the one that keeps it.

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155):** "chrony today" and "chrony now" below are history: the time service keeps the clock on every machine, and its steerer alone clears the kernel's `STA_UNSYNC`, the signal this page read until the amendment of 2026-12-25 above.

## Context

Decision 0217 left four rows of the Settings' map open. The Sound page
needed its client chosen first -- a binding of libpipewire, or PipeWire's
`PulseAudio` server -- and measured; the Users page needed its owner
chosen -- accountsservice or atomos Identity (Q-483); the Date & Time page
was to show the clock's synchronisation from the service that owns the
clock; the Keyboard page was to name the layouts in the person's language.

What the machine has: every desktop image carries PipeWire, WirePlumber
and PipeWire's own `PulseAudio` server (`pipewire-pulse`), one sound stack
(Q-593, the rulebook R18.7), and the Sound Recorder already lists its
microphones over that protocol (decision 0143). GNOME Settings' Sound
panel, on GNOME's main branch today, speaks the same protocol through
`libgvc` and libpulse. The clock is set by the time service alone, over NTS
(Q-243; chrony today, atomos's own time service of roadmap M5.133 as it
lands), which clears the kernel's `STA_UNSYNC` once its sources agree.

## Decision

1. **Sound speaks the `PulseAudio` native protocol to `pipewire-pulse`,
   with a client of atomos's own.** The protocol's packets are written and
   read by `atomos-pulseaudio`, a crate of its own -- the descriptor, the
   tagstruct, authentication at version 35 without shared memory, the
   client's name, the subscription to sinks, sources and the server, the
   server's defaults, the device lists, and the volume, muting and default
   requests -- and spoken over GIO on the main loop by
   `atomos-system-settings::pulse`, one queue and one writer, a volume not
   yet written replaced by a later one of the same device where it is the
   last request waiting. The queue holds 64 requests at most, a server
   that reads none of them ending the connection; the socket is read below
   the priority of the window's drawing, and a reply to nothing asked
   breaks the protocol, so that a server cannot hold the window. Neither libpulse
   nor libpipewire is linked. Measurement 0172: 0.83 ms and 1.8 MiB against
   libpulse's 2.4 ms, 4.9 MiB, eight codec libraries and 514 `unsafe` lines
   in its binding, and libpipewire's 3.4 to 4.1 ms, 6.1 to 6.6 MiB, seven
   modules and three SPA plugins loaded into the process and 447 `unsafe`
   lines plus generated bindings; ours has none, and adds no C parser of
   what the server sends to the Settings' process. What the server sends is
   bounded (a payload of 1 MiB at most, checked before it is read), fuzzed,
   and held to PipeWire 1.4.2's own server by a test. The protocol is the
   one GNOME's `libgvc` speaks, and the one decision 0143 lists the
   microphones by, so the names the Settings and the Recorder show are the
   same.
2. **What the Sound page shows**, upstream's two groups: the output and the
   input, each the device chosen -- the server's default; every sink, and
   every source but a sink's monitor -- and its volume, a button that mutes
   and a scale to 100 percent, the balance of the channels kept as
   `pa_cvolume_scale` keeps it; the button is upstream's -- its icon the
   level's, pressed it unmutes, raises a silent device to a quarter or
   mutes, and a muted device's scale stands at nothing until it is moved,
   which unmutes it. Choosing a device sets the server's
   default, which WirePlumber keeps. A direction without devices says
   upstream's "No Output Devices" or "No Input Devices". Every event of the
   server asks the state again, once more after the queries in flight, so
   that a device that comes or goes is shown at once. A server that is not
   there, does not answer within ten seconds or refuses the client
   (`PA_ERR_ACCESS`) is said as decision 0217 says it, and followed again
   with its waits; a change the server refuses is said in a toast.
3. **Users reads the person from accountsservice**: `FindUserByName` of the
   account the Settings run as, then the person's `RealName`, `UserName` and
   `IconFile`, followed as accountsservice says they change. accountsservice
   reads a person from the C library's name service -- `/etc/passwd`, which
   the configuration's `users` module writes, or Identity's persons where
   Identity is switched on (Q-483) -- so one reader serves both, and it
   keeps the picture outside the home, where the login and lock screens
   read it before a home is open. Identity is not chosen: it is a service of
   the fleet, not of every machine, it has no interface on the desktop and
   no picture of a person, and it reaches the machine through the name
   service accountsservice reads already. The name is shown read only, with
   a line saying where it is set: a person's name is the configuration's
   or Identity's, never one machine's (accountsservice's `SetRealName`
   would write `/etc/passwd`, which the image owns). The picture is shown
   by AdwAvatar: a regular file only, read bounded to 1 MiB on the main
   loop, a PNG or a JPEG only -- what accountsservice and GNOME write; no
   other of gdk-pixbuf's loaders is handed it -- refused as its size is
   read where a side is over 4096 pixels, and decoded at the avatar's
   size; the initials where there is none, it
   cannot be read, or it is GNOME's own picture of the initials, as
   upstream leaves that one to the avatar.
4. **The clock's synchronisation is the kernel's word, as timedated reports
   it**: `org.freedesktop.timedate1`'s `NTPSynchronized`, the property
   `timedatectl` reads, asked as the page opens and at each minute's start
   (timedated says no change of it). It is the one signal every time
   service of atomos sets -- chrony now, roadmap M5.133's service as it
   lands, which names the kernel's flag "the signal" -- so the page needs
   no change when the service changes. The row is upstream's "Automatic
   Date & Time", read only, "Synchronised" or "Not synchronised", its line
   saying the clock is kept over NTS; "Unknown" where timedated does not
   answer.
5. **Layout names are xkeyboard-config's own translations**, bound as
   libgnome-desktop binds them: the domain `xkeyboard-config` from the
   machine's catalogues (`/usr/share/locale`, xkb-data's, which every image
   keeps), each English name of XKB's list looked up in it.

## Amended 2026-12-22

- **The protocol's crate.** Once ci1 lifted the freeze of 2026-12-21, the
  protocol left the Settings' model for `atomos-pulseaudio` (roadmap
  M22.136): the protocol without a socket, one job, a leaf of the
  dependency table. It ports no code -- it writes the wire format read from
  `PulseAudio`'s and `PipeWire`'s sources -- and so carries atomos's own
  Apache-2.0, which the desktop's GPL crates and atomos's own may link
  alike. Each user brings its connection on its own loop: the Settings'
  GIO connection stays in the program, and the shell's volume in the quick
  settings (M22.12) is the crate's second user.
- **Every request within the deadline.** The ten seconds of decision 0217
  bound each request after the connection opens, not only the opening: the
  connection keeps when each unanswered request was sent, and a watchdog
  ends its reading half once the oldest has waited longer, so that a
  server that hangs with the page open is said not to answer.
- **The picture opened once.** The person's picture, and XKB's list, are
  opened `O_NONBLOCK` through atomos-syscall and asked what was opened
  (`fstat`): a pipe swapped in between asking and opening can no longer
  hold a read.
- **The recording apps' sources.** The Sound Recorder and the Camera list
  microphones through `atomos-microphones`, `GStreamer`'s
  `pulsedeviceprovider` beside the `pulsesrc` they record with, not through
  `atomos-pulseaudio`: decision 0266 says why. (Superseded 2026-12-28:
  see the amendment of that day.)

## Amended 2026-12-24

- **The picture decoded in the decode helper** (roadmap M22.291;
  archreview-r20 R20-21; decisions 0235 and 0247). Point 3 had the picture
  decoded by GdkPixbuf's C loaders in the Settings' own process -- a PNG
  or a JPEG only, refused at a side over 4096 pixels. A picture a person
  chose may come from anywhere, and decision 0235 has no C decoder read an
  untrusted image: the Settings now read the file as before -- opened once,
  `O_NONBLOCK`, a regular file of at most a mebibyte, on the main loop --
  and hand what they read to `atomos-picture-loader` as a copy in a memory
  file sealed against every change (`Loader::start_copied`, decision 0247
  amended the same day), on GIO's pool of threads; the frame comes back
  fitted into the avatar's square in sRGB, held by `atomos-picture`'s
  client to the request and its memory's seals, and becomes a GDK memory
  texture of the same samples. The services' deadline (ten seconds)
  bounds the helper too. The formats and the bounds are the helper's own:
  the list of a PNG and a JPEG and the 4096 pixels leave the Settings, as
  the reason for them -- a huge picture decoded whole in the Settings'
  process -- is gone; a picture the helper refuses, does not finish in
  time, or crashes on leaves the initials, said once in the journal, and
  the Settings go on.
- **GNOME's picture of the initials** is still the avatar's to draw, as
  upstream: told by its first text of the keyword `source` before the
  first `IDAT` being `gnome-generated` -- where and how GdkPixbuf takes a
  picture's options, the first of a keyword kept -- walked by the one
  reader of a PNG's framing (`atomos-png`, decision 0251) in the Settings'
  model (`users::generated`), without a helper. A compressed text is
  passed over, as no inflater runs in the Settings' process, and the walk
  ends at a chunk the reader refuses; GNOME writes the mark uncompressed,
  and either narrowing can only show GNOME's own picture of the initials.
- **One decode at a time.** A picture said while another is decoded is
  decoded once that one ends, the last said winning: pictures are shown
  in the order they were said, and a burst of accountsservice's changes
  starts one helper, not one each.
- **The desktop image carries the decode helper** at
  `/usr/libexec/atomos/atomos-picture-loader`, beside Files's thumbnailer,
  as `atomos_config::schema::desktop::PICTURE_LOADER`.
- **GdkPixbuf's, GDK's and GTK's decoders are refused in every crate**: a
  check of class S (decision 0279) of rule R22.16 -- 26 rows of the owner
  table, `ci/owners.tsv`, written into `clippy.toml`'s
  `disallowed-methods` -- refuses their functions that decode a file, a
  stream or bytes, each named and shown to decode by a test of the kit;
  a test reading a reference picture of its own is granted it by its row.
  What no path reaches -- a file set as a property, a loader made as any
  GObject, a pasted or dropped picture, a file's icon -- the table names
  as not refused; atomos uses none of them today. Decision 0247's
  amendment of the same day records it for every program.

## Open

- **accountsservice on the desktop image.** The desktop module does not
  carry it yet: roadmap M12.1 keeps it, "confined and cut", as part of the
  shell's rows. Until it is there the Users page says that its service does
  not answer. A question to the owner, with the recommendation to install
  it with the desktop now, confined as M12.1 says.
- **The time service's own detail.** The service of roadmap M5.133 writes each
  source's part -- its operator, whether it agrees, why it is not reached
  -- to `/run/atomos-time/status` (since 2026-12-30 it says them over its
  interface, `de.ts13.atomos.Time`, and writes no record: decision 0207 as
  amended). Once that service is on develop, the
  Date & Time page can show it below the synchronisation: roadmap
  M22.135.

## Consequences

- The Settings reach the person's `PulseAudio` socket,
  `$XDG_RUNTIME_DIR/pulse/native`; the apps' confinement (M22.3) gives the
  Settings that socket and nothing else of PipeWire's.
- No volume above 100 percent, no ports, profiles, balance, level meters,
  test or alert sounds in this slice: the port record lists them as
  departures and the roadmap as M22.137.
- The Users page writes nothing; a picture chosen by the person waits for
  the avatar chooser, roadmap M22.138. *(Amended 2026-12-24 by
  [decision 0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md):
  users are shown and never changed in the Settings, so the chooser is
  held back, its row dropped only when the owner rules so, and the page shows the picture accountsservice keeps, or
  the initials; whether a person may still choose their own picture is
  asked of the owner in the block's report.)*

## Amended 2026-12-24: the protocol's second user is the settings daemon

The shell's volume in the quick settings (roadmap M22.12) reaches the
sound server through the settings daemon, not a connection of its own:
the daemon is the session's one client of it for the desktop's parts that
are no app, and serves the volume to the shell over the session bus
([decision 0215](0215-the-settings-daemon-without-glib.md), amended the
same day, says why). So the crate's second user is `atomos-settingsd`, its
connection on the daemon's own `poll(2)` loop -- "each user brings its
connection on its own loop" stands -- and the shell links neither the
crate nor a sound library. The crate gained what the daemon reads: the
source outputs (`Request::Recordings`, `recordings`), whose applications
show the input's slider, the subscription's events named by the caller
(`Events`), and a device's active port and form factor, which say
headphones.

## Amended 2026-12-25: the rest of the Sound page, and the page's own streams

Roadmap M22.137 builds the rest of upstream's Sound page over the same
protocol and the same connection, still without libpulse or libpipewire
in the Settings' process. The crate gained the cards and their profiles
and ports (`cards`), the applications' streams (`streams`, the sink inputs
beside the source outputs, which replace `recordings`), their volumes and
muting, a sink's or source's port, a card's profile, and the channel map
with libpulse's balance, fade and position arithmetic (`channels`),
reimplemented from its documented behaviour. A stream's volume not yet
written is replaced by a later one of the same stream, as a device's is.

Two kinds of stream are the page's own, on its one connection: a meter --
one record stream per direction of the device shown, a mono float at
25 Hz whose fragments the server reduces to their peak, as upstream's
level bar asks for it (an output's through its monitor, `<sink>.monitor`,
not keeping the output awake) -- and the speaker test, a playback stream
of one channel at the position tested, written as the server asks for
it, drained and closed. The test's sound is a second of pink noise made
by the model, not upstream's spoken names from Ogg Vorbis files: those
need a Vorbis decoder, and GSound or a GStreamer sink would load libpulse,
which point 1 keeps out. A meter's audio is read as the server sends it,
bounded as every packet, and the page shows each direction's last peak.
A stream's opening and its drain are held to a bound of the page's own
rather than to the connection's ten seconds of point 2: the server
answers them once the session manager has linked the stream and once its
sound has played, which says nothing of whether the server is there.
The page's bound is ten seconds as well (`Sources::linked`); once it has
passed, the journal says so, the page says that the meter or the test
could not start, and a late answer is taken -- the stream it opened
closed by the channel it names -- so that a session manager that hangs
leaves the page following the server, and no opening waits for ever. An
opening whose reply cannot be read drops that stream alone, closed by its
channel where the reply names it, never the connection. The page knows
its own streams by the index the server gave its client as it named
itself, as every stream's listing names its client, never by the
`application.id` a program gives itself, which any program can take;
the shell's input indicator filters no stream, and shows the microphone
in use while the Settings' meter records it.

Volume above 100 percent is not built: the owner's ruling D-20261224-0550
(point 3) removes over-amplification from the desktop. The alert sounds'
chooser waits until a program of the session plays an alert sound
(roadmap M22.437); until then the settings portal says `event-sounds`
false to the apps that ask it, as sandboxed apps do -- an app outside a
sandbox reads the key through GSettings itself.

## Amended 2026-12-28: the crate lists the entries a person chooses (roadmap M22.723; block soundnames)

The crate's two users each offered a choice of device of their own: the
Sound page each usable port of a device as an entry, the settings daemon
each sink by its raw description. Clarity round 3 (root D1) asked one
device be one entry with one name in both, so the listing moved into the
crate both link, `choices`: each device a person may choose, or each of
its usable ports where it has two or more, keyed by the device's name and
its port's, and the requests choosing one asks -- the port, then the
device as the default, as `gvc_mixer_control_change_output` asks them.
The names are the desktop's one presentation of a sound device,
`atomos-device-presentation`, a leaf without a toolkit, so the crate is
no longer a leaf of the dependency table: it links that one crate, which
links nothing of the sound. The connection stays each user's own; the
daemon reads the cards as the page does ([decision
0215](0215-the-settings-daemon-without-glib.md), amended the same day).

The same day the Sound Recorder and the Camera became its third user
(decision 0266, amended 2026-12-28, the coordinator's ruling 3 (B) on the
block's review): `atomos-microphones` follows the sources over the
protocol on a read-only connection of its own and names each source by
`choices` at its active port, in `pulsedeviceprovider`'s place. The
point of the amendment of 2026-12-22 that kept the apps on that provider
falls with it.

Laid on the amendment of 2026-12-29 below (cut 9): the settings daemon
speaks `atomos-pipewire`, so it lists and names its entries by the same
rule on PipeWire's own model (`atomos_settingsd::sound::choices`), each
card's description, form factor and bus path read by `atomos-pipewire`
from the card's properties, and a port chosen is written as the card's
route; `atomos-microphones` calls `atomos-pulseaudio` beside the
Settings until 03-pipewirestream moves them and ends it.

## Amended 2026-12-29: one client of PipeWire, its own protocol

The owner's ruling D-20261229-0241-2: PipeWire stays, atomos builds no
sound server of its own, and one client speaks to it --
`atomos-pipewire` ([decision 0332](0332-atomos-pipewire-the-one-native-protocol-client.md),
amended the same day); `atomos-pulseaudio` is to leave. What this
amendment lands: the settings daemon off `atomos-pulseaudio`, onto
`atomos-pipewire`; the Settings are the crate's one caller left, and
03-pipewirestream moves them and ends it. Point 1's protocol is
replaced, not its reasons: neither libpulse nor libpipewire is linked,
what the daemon sends is bounded and fuzzed by `atomos-pipewire`'s
readers, and the client is held to PipeWire's own daemon by a test.

- **The settings daemon** speaks the native protocol on its `poll(2)`
  loop: `pipewire-0` in the person's runtime directory, reached through
  the directory's descriptor; every call posted, none waited for
  (`atomos_pipewire::sound::session`), so a daemon that hangs never holds
  the daemon's other work; the sound read whole -- sinks, sources, cards
  with their profiles and routes, streams, and the `default` metadata --
  and each parameter read anew when its serial turns, as PipeWire says a
  parameter changed. A change is written as `pipewire-pulse` writes it: a
  device's volume and muting through its card's active route, kept (the
  route's `save`), where it has one, else its node's `Props`; a default
  as the session manager's configured key (`default.configured.audio.sink`,
  JSON naming the node), which WirePlumber follows and keeps. A session
  is judged hung by no answer within ten seconds since its last answer,
  not since the first thing asked, as each change and each reading anew
  adds to what is waited for.
- **The Settings' Sound page** moves the same way, in 03-pipewirestream's
  first part (the coordinator's ruling, 2026-12-29 05:30): its program
  and model, its two level meters and its speaker test, then
  `atomos-pulseaudio` deleted with its fuzz choice. The meters and the
  test are audio streams of the page's own; on `atomos-pipewire` a
  stream is the stream module that screencast2 begins and
  03-pipewirestream extends to sound -- never a second one. Until then
  the page keeps `atomos-pulseaudio`, and no other crate may take it up
  but the apps' microphones (the amendment of 2026-12-28 above): the
  direction table names the Settings and `atomos-microphones` as its only
  callers.
- **What it costs** ([measurement 0533](../measurements/0533-the-settings-daemon-s-sound-client-base-against-change.md),
  base against change on PipeWire 1.4.2): at rest the daemon's sound
  wakes as seldom as before, never in 60 s; a slider's drag takes as many
  rounds and as much processor time; the client's code is about 330 KiB
  more in the daemon's memory, the anonymous memory the same.
- **A write answered late.** On PipeWire 1.4.2 a `Props` set on a node
  a client made through the `adapter` factory is answered only about
  thirty seconds later (measured 2026-12-29 by `atomos-pipewire`'s own
  test; a node of the daemon's configuration answers at once):
  `node_set_param` holds the calling client busy, reading nothing more
  of it, until the node's sync. WirePlumber makes a real card's nodes
  through that factory, so a device's volume written to its node --
  one with no route -- may meet it; the settings daemon would then end
  the session after ten seconds without an answer and open another.
  Whether a real card meets it is measured in QEMU with WirePlumber
  (03-quicksettingsqemu).
- **What a machine without a session manager shows.** PipeWire applies
  no `Props` written to a node it gave no route (measured 2026-12-24 and
  2026-12-25 above, and again 2026-12-29 by `atomos-pipewire`'s own
  test: a second client enumerates 1.0 after the write). The build
  machines carry no WirePlumber, so their tests hold each write to the
  daemon's answer -- no refusal before the sync that follows it -- and
  the level read back is the QEMU case's, on a machine where WirePlumber
  runs (follow-up brief 03-quicksettingsqemu).
- **Who still speaks `PulseAudio`.** `pipewire-pulse` stays in the
  default session for the programs that link libpulse -- Chromium's
  audio, the Camera's and the Sound Recorder's GStreamer plugins
  (decision 0266) and foreign programs in a development environment
  (decision 0298); the browser's sound on `atomos-pipewire` and
  `pipewire-pulse` only where a development environment needs it are a
  follow-up brief of this block's (browsersound).
