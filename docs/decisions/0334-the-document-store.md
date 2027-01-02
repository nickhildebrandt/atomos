# 0334 -- The document store: a FUSE view per app, mounted with no privilege and handed over detached

**Date:** 2026-12-24 · **Status:** accepted 2026-12-24 by the
coordinator's ruling of the first fix round: the view handed over
detached and attached by the sandbox helper, in place of the drafted
helper interface (below); M22.3's amendment read as below, with the
portal's guard a prerequisite of the helper's attach; a caller's
descriptors told by a bounded worker. The store's own half is built
(roadmap M22.43, its first slice; the rest in M22.343 and M22.344) ·
**Amended** 2026-12-31 (the coordinator's rulings on `AddNamed`, on
path descriptors and on reuse): a confined app's name looked up beneath
the directory's own descriptor, a name there already refused, a new one
held to the file the store made; a confined app's path descriptor
proving nothing; a document reused granting no `grant-permissions` not
held already · **Amended** 2026-12-24 (fileservicegrants, laid after
the rulings of 2026-12-31, which hold its other points): `AddFull`
names each descriptor once ·
**Paragraphs:** §3, §5, §12 ·
Q-592 · builds on [decision 0227](0227-the-portal-front-end-is-atomos-s-own.md),
[decision 0216](0216-a-peer-s-identity-by-its-pidfd.md) and
[decision 0274](0274-one-permission-model-one-store-two-ways-to-grant.md)

**Amended 2027-01-01** (block oneopener, roadmap M22.845): a document's
directory, asked by the path the kernel says it is at, is opened from the
root name by name with `O_NOFOLLOW` on every name
(`atomos_syscall::fs::open_absolute`), and its name beneath the directory
held (`open_beneath`), never by `openat2`, which the `RestrictSUIDSGID=`
of the store's unit answers `ENOSYS`.

## Context

The owner decided on 2026-12-20 (Q-592, P4) that atomos has its own
portal front end *and document store* in Rust, with the caller's identity
from the bus and not from `.flatpak-info`. A confined app sees none of the
person's files; when the person gives it one -- picks it in the file
chooser, drops it on its window, opens it with it -- the app is handed a
*document*: the file seen at `$XDG_RUNTIME_DIR/doc/<id>/<name>` in a file
system that reaches that file and nothing else. Toolkits speak the
Documents portal, `org.freedesktop.portal.Documents`, unchanged (GTK, Qt,
Chromium, Firefox). Roadmap M22.43 asks for it with "FUSE in each app's
namespace, ... each app seeing only its own documents with no setuid
`fusermount3`".

xdg-document-portal serves one FUSE file system for every app, mounted at
the person's `$XDG_RUNTIME_DIR/doc` through the setuid `fusermount3`,
each app's part under `by-app/<id>` bound into Flatpak's sandbox, the app
told by `.flatpak-info`, and its table a GVDB file in the person's home.
None of that fits atomos: no setuid program (§12), no `.flatpak-info`
(0227), and no grant in a file the person's processes may write (0274).

Two recorded texts bear on where the file system may be. Roadmap M22.3's
amendment of 2026-12-21 (decision 0227) says the sandbox "mounts no FUSE
file system for an app", and 0227 keeps the portal free of FUSE's hangs
because M22.3 gives no app FUSE. Read with M22.43 they mean: an app never
mounts FUSE itself and holds no `/dev/fuse`; the store's own file system,
served by the store, is the store's. The sandbox helper's interface for
the store was drafted in the queued brief 04-appconfine1 (item 6): the
view's `$XDG_RUNTIME_DIR/doc` a bind of a *shared* directory on the
host's side, so that the store mounts into it from outside.

## Decision

**One program, `atomos-document-store`, beside the portal front end.** It
owns `org.freedesktop.portal.Documents` and its one object
`/org/freedesktop/portal/documents` on the person's session bus, and
answers on one thread over `atomos-dbus`'s synchronous client, as
`atomos-portal` does. It is not part of `atomos-portal`: a file on a file
system that hangs stalls whoever reads it, and the store's own stall --
a document on a dead NFS mount -- must not stall Settings with it. It
does reach whoever then reads a view, and a process that asks about a
descriptor of a view: `atomos-portal` among them, when an app hands its
Trash a file of its view (see "What this changes", below). It serves the Documents
portal at version 3, whose methods it serves whole: `GetMountPoint`,
`Add`, `AddNamed`, `AddFull`, `AddNamedFull`, `GrantPermissions`,
`RevokePermissions`, `Delete`, `Lookup`, `Info`, `List`. Introspection
names exactly those and `de.ts13.atomos.DocumentStore.Mount` (below).

**A document is a name in a directory held open.** The directory is held
by a descriptor opened when the document is made, with no link followed
on the way (`openat2`, `RESOLVE_NO_SYMLINKS`); documents of one directory
share one descriptor. Whatever is reached through the document is the
name's regular file at the moment it is reached:

- opened with no link followed and nothing reached outside the directory
  (`RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`, `O_NOFOLLOW`);
- first as a path alone, its type checked, and only that inode opened
  again with the flags asked -- a device or a pipe put at the name is
  never opened as one;
- made, where a document names a file not yet there (`AddNamed`), only
  exclusively (`O_EXCL`), and only under the document's own name.

A file saved by being written anew and renamed over the name, as editors
save, is the document still; a directory renamed takes its documents
along; a link, a directory or a device put at the name is refused
(`EACCES`), never followed.

**Amended 2026-12-31 (the coordinator's ruling on `AddNamed`): a
confined app's new name is the file the store made, and no other.** A
name a confined app gives for a file not there yet is granted as a new
file in that directory alone: the store makes it, exclusively, when the
app first makes it through its view, and holds the document to that
file by device and inode, the file held open so that no other file
takes its inode; a file the store did not make, found at the name --
somebody else's made first, or renamed over the app's own --, voids the
document for good, reaching nothing. A save by rename is the document
still where the host named it, not where a confined app did (REQ-DOC-14).

**Made from a descriptor, never a path a caller says.** The caller hands
over a descriptor of the file (`Add`, `AddFull`) or of a directory and a
name in it (`AddNamed`, `AddNamedFull`). The store asks the kernel where
the descriptor is (`/proc/self/fd`) and holds the name there to the same
file by device and inode, as the portal's Trash does (0227); a name that
is another file by then is refused. Version 3 makes documents of regular
files alone.

**Amended 2026-12-31 (the coordinator's ruling on `AddNamed`): a
confined app's name is looked up by the directory's descriptor, and only
a new one is granted.** For a confined app the name is looked up beneath
the directory's own descriptor (`openat2`, `RESOLVE_BENEATH`, no link
followed), never by the path read from `/proc` in the store's namespace,
which names the document alone. A name that is there already -- a file,
a link, anything -- is refused; the app hands over the file's own
descriptor instead (`Add`) and is granted no more than that descriptor
proves. The host's `AddNamed`, and the file chooser's, which speaks for
the person, stay as they were. A confined app's `AddNamed` whose
directory's `/proc` path does not lead to the directory it handed is not
refused: the document reaches the directory by its descriptor alone,
`Lookup` finds no document by that path, and `Info` and `List` show the
host the path as it was read (what a host may do with it is
03-docstoreperson's).

**A caller's descriptors are told by a worker, bounded by a deadline.**
What a descriptor is -- its status, the path its link names, its
directory opened again -- only its file system can say, and a file system
may never answer: a dead NFS mount, a FUSE server that stopped, or a file
system stacked over one of the store's own views, such as an overlay
whose lower layer is a view, which an app with user namespaces of its own
may mount (Chromium's own profile lends it nested user namespaces,
Q-579). Asked on the store's one thread, any of them would stop every
view and the bus, and a stacked view would wait on that very thread for
ever. So each `Add` call's descriptors -- each descriptor the call
carries named at most once, `AddFull`'s array refused where it names one
twice or one the call does not carry (amended 2026-12-24,
fileservicegrants: a repeated index was bounded by nothing, so that one
descriptor could be told as many times as the array is long; one past
those carried the bus's reading refuses already, and the store refuses
it again) -- are told by a worker thread of their own
(`atomos_document_store::inspection`), and the store goes on
answering everything -- the view a worker may be waiting on among it --
and answers the call once the worker has. A call whose worker has not
answered within 5 seconds is refused with `Failed`, saying its files did
not answer; the worker, which nothing can take out of the kernel's wait,
is left, counted, and said in the journal when it ends. At most 64 workers
wait at once, left ones among them, 4 of one caller's: a caller whose
files never answer stops only its own further calls.

**A file of a view is the document it is.** A descriptor of a file of any
view -- an app handing on what it was given, a portal forwarding what an
app gave it -- is told by its file system's device number, read from the
kernel's own copy of the file's status (`statx`, `AT_STATX_DONT_SYNC`),
which asks the view nothing. It is answered with the document's id, the app the call names granted what it
asks as `GrantPermissions` would let the caller; a view's directory makes
no document. Nor does a close of a descriptor of a view wait for the
store: every file is opened with `FOPEN_NOFLUSH`, since otherwise the
bus broker, closing its copy of an app's descriptor it passed on, would
wait for the store while the store waits for the broker's answer about
the caller -- measured: the store's own test of a view's file handed back
hung so until the flag was set.

**Who asks, by the unit it runs in.** A caller on the bus is told as the
portal tells it (0227, 0239): the bus hands over its pidfd
(`atomos_dbus::connection::Connection::credentials`, the one reading of
`GetConnectionCredentials`' answer), and `atomos-peer` reads its unit. An
app's own unit is that app, anything else where apps run is refused, and
every other process of the person's is the host.

- **The host** may make documents and grant any app any permission, take
  any back, delete, look up by path, ask where a document is and list an
  app's.
- **A confined app** is granted, on a document it makes, what its own
  descriptor proves -- `read` through one that reads, `write` through one
  that reads and writes, a path descriptor as the kernel lets the person
  through it, as the Trash judges one -- and `grant-permissions` beside
  them, and `delete` where it asked for a document of its own rather than
  to reuse one, as xdg-document-portal grants them: a document reused may
  be another's, which it must not delete from under it. **Amended
  2026-12-31 (the coordinator's rulings):** a path descriptor (`O_PATH`)
  of a confined app's, of a file or of a directory, proves neither
  reading nor writing and is refused, saying to hand over one opened for
  reading, or for reading and writing; the host's proves as before. A
  new name in a directory the app holds for reading alone is granted
  reading alone, until the host grants writing: an app that writes a new
  file makes it itself and hands over that file's own descriptor, opened
  for reading and writing, with `Add` -- the refusal says so too. A
  document reused grants `grant-permissions` only to an app that held it
  already, and an app may always give up its own entry. Both depart from
  xdg-document-portal, which grants `grant-permissions` on a reused
  document and asks it of an app taking back its own entry: a second app
  reusing a document can neither take the first app's grant back nor
  pass it to a third. The app an
  `AddFull` names is granted what the call asks, bounded as
  `GrantPermissions` bounds it. It grants another app only what it holds,
  and only with `grant-permissions`; it takes back its own always,
  another's only with `grant-permissions`; it deletes only with `delete`;
  and it may not look up, ask about or list: those tell of files outside
  it. A call of several files is refused whole: every document it made is
  deleted again, and every grant it added -- on a document it reused, or
  on the document a file of a view is -- taken back, so that the table is
  as it was before the call.

**A view per app, told by its connection.** Each app's file system is a
FUSE connection of its own, which the store makes for it at its sandbox
helper's call (`Mount`): every request on that connection is that app's,
so the store never reads which process sent a request. The view holds,
at its root, a directory for each document the app holds a permission on,
named by the document's id, and in it the document's one file under its
own name; nothing of another app's and nothing beside the file. Its root
and a document's directory are `0500`, `0700` where the app may write the
document, its file `0400` or `0600` as granted. Nothing else changes the
tree: no directory, link, rename or removal, no extended attribute, no
mode and no owner (`EPERM`).

**Mounted with no privilege, handed over detached.** Before its first
thread the store enters a user namespace of its own, in which the person's
user and group are themselves and nobody else is, and a mount namespace of
its own (`atomos_document_store::mount::enter`). FUSE is a file system a
user namespace may mount: there the store holds `CAP_SYS_ADMIN` over
nothing but its own namespace, and every other capability it lets go, so
that it reads and writes the person's files as the person, never past
their permission bits; it sets `no_new_privs`, and makes itself not
dumpable, so that no other process of the person's traces it or reaches,
through its `/proc/<pid>/fd`, the directories it holds open. That holds
though the namespace it entered is the person's: the kernel asks the
capability for an undumpable process in the namespace its program was
executed in, and the store's is the machine's, its own made after its exec
([who may trace a process](../modules/hardening.md#who-may-trace-a-process)).
For each view it opens
`/dev/fuse` and makes the file system with the kernel's mount interface
(`fsopen`, `fsconfig`, `fsmount`) as a mount attached nowhere -- nosuid,
nodev, noexec, `default_permissions`, no `allow_other` -- and hands its
descriptor over: `de.ts13.atomos.DocumentStore.Mount() -> h`, answered to an
app's unit alone. The app's sandbox helper attaches it at
`$XDG_RUNTIME_DIR/doc` in the view's mount namespace (`move_mount(2)`,
over which the helper holds the capability), before the app runs. So
nothing mounts in the machine's mount namespace, no program is setuid,
the store never enters an app's namespaces, and the app mounts nothing
and holds no `/dev/fuse`. The kernel lets the person's processes into the
file system, and nobody else, not even the machine's root.

**A permission taken back ends what it gave.** Every request asks the
table again, so a descriptor opened before is refused at its next request
the moment the call returns. What the kernel keeps -- a name, a file's
pages -- it is told to drop (`FUSE_NOTIFY_INVAL_ENTRY`,
`FUSE_NOTIFY_INVAL_INODE`); until the kernel has taken that notice, a page
it already holds is read from its cache without a request. The kernel
takes such a notice only under the lock of the directory or the pages it
names, which a request waiting for the store's answer may hold; so the
notices are written by a thread of their own, and the one thread that
answers never waits on one (libfuse warns of the same deadlock). The
window is the notifier thread's turn, not a timeout; closing it would take
reading past the page cache (`FOPEN_DIRECT_IO`), which costs every app's
reads and shared mappings.

**Bounds**, so that no app takes from the others what they share: at most
16,384 documents, of which a confined app makes itself at most 1,024; at
most 64 apps granted one document; at most 256 views, 16 of one app; at
most 1,024 open handles in one view (`EMFILE` past them), each a
descriptor of the store's; and at most 64 requests of one view answered
before the bus and the other views are heard again. The store raises its
open-descriptor limit to the hard one systemd gives a service. A name the
kernel keeps is valid for one second, as xdg-document-portal's, so a file
the host changed is seen within it; an open always reaches the store,
which opens the name as it is then.

## The handover replaces the drafted helper interface

04-appconfine1's item 6 -- the store mounting into a shared directory on
the host's side, which propagates into the view -- needs a mount in the
machine's mount namespace, which only `CAP_SYS_ADMIN` in the initial user
namespace makes: a mount the store makes in a namespace of its own does
not propagate back to the host's, and the view's copy of a host directory
is a slave of the host's alone. That privilege is exactly what the setuid
`fusermount3` brings, which M22.43 rules out; a privileged mounter of
atomos's own would bring it back under another name. The handover by
descriptor needs no privilege anywhere, measured on kernel 6.12 here: a
FUSE mount made by `fsopen`/`fsmount` in one user namespace attaches by
`move_mount` in a sibling user and mount namespace
(`atomos_syscall::mount`'s test `a_mount_made_in_one_user_namespace_is_attached_in_another`,
and this crate's `service` test, which attaches the mount `Mount` hands
over and reads a document through it). So the helper's part is: ask the
store for the app's view, and attach the descriptor at
`$XDG_RUNTIME_DIR/doc` in the view's namespace before the app runs; no
capability in the initial user namespace, and nothing setuid. It is less
privilege than item 6, not more, and was accepted so on 2026-12-24; the
coordinator amends 04-appconfine1's item 6 to it. The store restarted, a
running app's view ends (`ENOTCONN`) until the app starts again, as
Flatpak's do when xdg-document-portal restarts.
`de.ts13.atomos.DocumentStore.Mount` is answered to an app's unit alone, which
the helper and the app share: an app may ask for views of its own,
bounded as above, and none of another's.

## What this changes

- **M22.3's amendment of 2026-12-21**, "mounts no FUSE file system for an
  app", is read -- and the reading accepted on 2026-12-24 -- as: the app
  mounts none and holds no `/dev/fuse`; the helper attaches the store's.
- **Decision 0227's premise** that `atomos-portal` needs no guard against
  FUSE's hangs because "M22.3 gives no app FUSE" no longer holds: an app
  may hand the portal's Trash a descriptor of a file of its view, and a
  stalled store stalls the portal's `fstat` of it. The portal tells such a
  descriptor as the store does (`statx`, `AT_STATX_DONT_SYNC`) and asks
  the rest of a bounded worker; that guard is a prerequisite of the
  helper's attach in M22.3: no app is given a view before the portal
  has it.
- **Landlock rules of M22.3.** A path descriptor proves what the kernel
  lets the person do through it, which the store asks as itself; Landlock
  does not restrict opening as a path, so an app Landlock confines to
  read a directory it sees may hand over a path descriptor of a file
  there and be granted `write`. Where an app's Landlock rules are
  narrower than what its view binds, M22.3 says so to the store (with
  the app's profile, 03-appprofile), or binds no more than it allows.
  **Amended 2026-12-31:** no longer so for a confined app, whose path
  descriptor proves nothing (above); the host's still proves what the
  kernel lets the person do through it. How a confined app's file handed
  over by a toolkit as a path descriptor is taken by another proof is
  03-docstoreperson's.

## What waits, and why

- **The helper's attach (M22.3, the appconfine chain)**, after the
  portal's guard (above). The store's half is built and tested; the helper
  is not on this base.
- **Roadmap M22.343:** `org.freedesktop.portal.FileTransfer`; directories
  as documents (version 4's `EXPORT_DIRECTORY`) and `GetHostPaths`
  (version 5); a document saved by a new file written beside it and
  renamed over it, which GLib's `g_file_replace` does (until then a save
  through a view writes the file in place, `O_TRUNC`); the store laid in
  the desktop image -- its unit and its bus file -- with its QEMU claim,
  once M22.3 confines apps.
- **A document's own file on a file system that hangs** still stalls the
  store while a view reads it, as it stalls whoever reads it: the views
  answer on the store's one thread. A worker per view request would
  bound that too; it waits for a measured need.
- **Roadmap M22.344:** documents and their grants kept across the store's
  restarts. Decision 0274 keeps every grant in the one permission store
  (`files`, per document), which no process of the person's may write; a
  table of the store's own in the person's home would be the second store
  0274 refuses. Until M22.174's service is there, a document lasts while
  the store runs, `PERSISTENT` or not.
- `AS_NEEDED_BY_APP` asks for no document where the app reaches the file
  itself; the store does not know what an app's confinement lets it
  reach, so it always makes one. The app's profile (03-appprofile) will
  say it.

## Alternatives

- **The setuid `fusermount3`, or a privileged mounter of atomos's own** (a
  system service with `CAP_SYS_ADMIN`, as the search feed's one step):
  ruled out by M22.43, and needless while the unprivileged handover works.
- **One file system for every app, each app's part bound into its view**
  (xdg-document-portal): every request then names its app only by the
  path the bind fixes; a view per connection tells the app by
  construction, and a revoked app's whole view is one connection.
- **The store inside `atomos-portal`:** a hung file would stall every
  portal.
- **xdg-document-portal itself:** GLib, `.flatpak-info`, setuid mounting
  and a permission table in the person's home (0227, 0274).

## Tests

- The attack of fileservicegrants (2026-12-24): `AddFull` naming one
  descriptor over and over (a breaker of the request reader, and the
  fuzz seed `call-add-full-twice`).
- Unit tests of the table (every caller kind against every rule, a
  target's name held to its descriptor, a moved and a removed directory,
  the limits, ids never twice), of the request reader (every method of
  version 3, every argument shape refused, byte strings' NULs), of a view
  answering requests directly (each node kind, each permission, taken
  back, deleted, files made, the tree unchanged, its handles bounded), and
  of a view's device giving a request that does not read, nothing, or an
  end.
- A property test of the nodes' numbering, and of the FUSE protocol's
  reader and writer (round trip, any bytes, listings within their size).
- The fuzz target `read_document_store_input`: a FUSE request read and
  answered by a view, or a call read.
- Integration tests through the kernel (`tests/mounted.rs`), in a user and
  mount namespace the test enters by the store's own `enter`: the store
  left one capability, no new privilege and no dump; an app sees its
  documents and no other's; read alone reads and writes nothing; write
  writes, truncates and sets times; a permission taken back ends reads
  through a file opened before; a link, a directory or a named pipe
  planted as the document is never reached, the kernel's cached name
  notwithstanding; the name swapped, at once and over and over, between
  the document, a link to a secret and a named pipe while the app reads
  never yields the secret nor waits on the pipe; a file renamed over the
  name is the document and a moved directory takes it along; a document
  not yet there is made by its name alone; nothing changes the tree, a
  mode or an owner; a deleted document is gone; and a view made by a
  process in namespaces of its own is attached, read, written and made
  in by another, in sibling namespaces of its own, as on the machine.
- Integration tests on a bus of the test's own (`tests/service.rs`): the
  interface and its refusals; the host's and an app's rules, `AddFull`'s
  grants, a reused document's missing `delete`, a call refused whole --
  the grants it added on a reused document and on a view's document taken
  back with it; a caller where apps run that is no app, and a caller of
  another user, refused; an app's views and all views bounded; a view the
  kernel will not make refused; an app's view handed over by `Mount`,
  attached, read, a file of it handed back as the document it is, and
  taken back -- the kernel's kept page dropped by the store's notice; an
  overlay whose lower layer is a view, its attributes expired, told while
  the store answers the view; and a FUSE file system nobody serves: each
  call refused at the deadline, the caller's further calls at its bound,
  everything else answered meanwhile, the workers' end said.
- The program (`tests/program.rs`): its version, its refusals, and its
  serving until the bus closes, in namespaces it enters itself.
