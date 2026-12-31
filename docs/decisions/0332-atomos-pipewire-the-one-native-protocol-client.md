# 0332 -- atomos-pipewire: atomos's one client of PipeWire's native protocol

**Date:** 2026-12-24 · **Status:** accepted 2026-12-24 (the lane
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
[specification](../specification/pipewire.md)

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

## Amended 2026-12-27: a client node, and a video stream produced (M22.81, block screencast2)

The client makes a client node through the daemon's `client-node` factory
(`Core::CreateObject`) and speaks its interface, version 6, as
`impl-client-node.c` and `protocol-native` lay it out
(`client_node`, REQ-PIPEWIRE-14): its update, its port's update and its
activity sent, every one of its twelve events read, bounded -- 64
buffers, 16 metadata, 64 blocks -- and memory named by an id the daemon
added (`AddMem`, at most 1024 kept) or a descriptor the message carries.
On it, `stream::Producer` produces raw video of one size, RGBx or RGBA,
from 1 to 16,384 pixels a side (`MOST_SIDE`, a frame's bytes counted in
32 bits as SPA's chunks count them),
as a follower of the graph's driver (REQ-PIPEWIRE-15): woken by its
node's eventfd, it marks itself awake, takes back each buffer a consumer
took, hands on the newest frame written since the last cycle, marks
itself finished and wakes the nodes it is to wake, counting each down as
`trigger_target_v1` of PipeWire 1.4's `private.h` does, so that the graph
goes on without the daemon. Its buffers are the port's, which every link
shares, and each link has its own area of the buffer it holds; a frame
written while every buffer is held is dropped, never waited for. Memory
the daemon shares -- the activations, the areas, the buffers -- is mapped
and reached through `atomos-syscall`'s `SharedMapping` alone -- only a
file sealed against shrinking (`F_SEAL_SHRINK`, which PipeWire adds to
every memory it shares, `PW_MEMBLOCK_FLAG_SEAL`) and only within its
size, so that no page past its end is touched (`SIGBUS`) --, in bounds,
every word the daemon or another node may write meanwhile read and changed
atomically as they change it -- the driver's id in its position among
them --, each run split as PipeWire lays it out into the disjoint areas of
bytes and of words of each size the one mapping call of
`atomos-syscall-process`'s `raw` module makes, so that no byte is reached
in two sizes (CONTRIBUTING §3, SC-19; the coordinator's ruling of 2026-12-27,
12:25, unsafe code the coordinator's own call by Nick, 2026-12-27 15:26,
D-20261227-1526-33). Its tests' daemon is PipeWire's own on a runtime
directory of the test's (`atomos_testkit::pipewire::daemon`), and their
consumer the testkit's viewer (`atomos_testkit::pipewire::Viewer`), both
shared with the compositor's tests. The compositor's screen casts are its
first user (decision 0219, amended 2026-12-27); the portal's consumers (block
03-pipewirestream) extend this producer to consumers, never a second
stream module.

- **A follower, not a driver.** Mutter's stream drives its graph at the
  rate its frames come. A follower of the daemon's driver (`node.want-driver`)
  is woken at the graph's quantum and hands on a frame only where one is
  new: the same frames, no clock of the client's own; a driver is a later
  choice where a measurement asks for it.
- **The buffers written in turn.** A link's area names a buffer as given
  back once its consumer *took* it: the daemon's input mix of a
  libpipewire consumer copies the area and leaves its id
  (`impl-port.c`, `schedule_mix_input`), and the consumer's own
  recycling never reaches the producer. PipeWire's own producer hands
  out the buffers given back in the order they were (`stream.c`, its
  `dequeued` queue); so does this one, the buffer after the last written
  first. Writing the first free buffer instead wrote the next frame into
  the one `pipewiresrc` still held -- it refused it, "not recycled", and
  that frame and every later one in the same buffer were lost: found by
  the compositor's stream test, where a window drew anew 20 s after its
  first picture.
- **A message read whole is taken in past a deadline.** A wait that ends
  as nothing more came still takes in every whole message the connection
  had read already: the socket does not say again that it came, and a
  program that waits on it would wait for good (found by the compositor's
  stream, whose node's id came in the same read as the sync's end).
- **Not yet: one thread for every stream.** The compositor runs every
  stream on one thread of its own (`atomos-compositor`'s `streams`), and
  making a node waits for the daemon -- up to twice `ANSWERED_WITHIN`, 6 s
  each -- so a node being made holds every other stream's cycle that long.
  A thread for each stream, or a node made without waiting, is M22.81's.
- **Not yet: a second consumer's buffers.** A second link to the node
  hands its port buffers anew (`PortUseBuffers`), and they take the place
  of the first link's and of what each consumer holds
  (`stream::Producer`'s slots), so a buffer one consumer still holds may
  be written for the other. Buffers kept per link, or a second use refused
  while one is held, come with the consumers of block 03-pipewirestream,
  whose part of this producer it is; until then it stays in M22.81's row.
