# 0335 — Every app's long work runs in one operations service of the person's, each job in a helper confined to the folders the app handed over

**Date:** 2026-12-24 · **Status:** amended; accepted (the owner, D-20261224-0145-2 and Q-629; the coordinator's R45-2) · **Amends:** [decision 0140](0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md) and [decision 0209](0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md) · **Amended** 2026-12-29 (grantproofs): the rule a folder is granted to an app by is one function, the write proof's access mode read whole, cutting granted to the run that goes on within a file alone (§3, §4) · **Amended** 2026-12-24 (fileservicegrants, laid after grantproofs): each right beneath the destination proven by an item the app made, renamed and removed there, each helper granted what its operation takes of it, the proofs kept and judged again (§3, §4, §6) · **Amended by:** [0350](0350-where-a-function-several-programs-need-lives.md) (2026-12-29: the copy's helper started as every helper)

**Amended 2027-01-01** (block oneopener, roadmap M22.845): every path
beneath a folder the job was handed is opened from the folder's
descriptor name by name with `openat(2)` and `O_NOFOLLOW` on every name,
`..` refused (`atomos_syscall::fs::open_beneath`), never by `openat2`,
which the `RestrictSUIDSGID=` of the service's unit answers `ENOSYS`; the
helper's list of calls holds `openat2` no more.

## Context

Long work -- a copy, an archive packed, a picture converted, a drive
written -- ran in the app that asked for it (decision 0140), so it died
with the app: a crash lost it, and closing the last window had to ask
whether to keep running (decision 0209). The owner decided that the long
work of every app, exports included, runs detached from the app in one
central service and survives its crash, with central interfaces and no
code developed twice (D-20261224-0145-2), and before that how it
recovers (Q-629): after the service's own crash it goes on once by
itself; after a power loss or the session's end the person is asked at
the next login by a notification -- Resume, Discard --; D-Bus between the
apps and the desktop; no measurable cost in speed. The research
(`operations-robustness.md`) laid out the journal, the staging and the
publishing; it assumed a service per app, which the first build of this
block followed. The coordinator's review R45-2 then asked for one service
for each person, not for each app, under the system's service manager
(the per-person manager is abolished, D-20261223-0802), with least
privilege kept by construction.

## Decision

1. **One service, `atomos-operations`, for each person.** The system's
   service manager runs it as the person (`User=`), in the slice the
   person's programs run in; 01-sessionunits' writer writes its unit and
   its D-Bus activation, as it writes every unit of a session. It owns
   `de.ts13.atomos.Operations` on the session bus and serves
   `de.ts13.atomos.Operations1` (`Copy`, `List`, `Watch`, `Resume`,
   `Discard`, `Cancel`, `Dismiss`; the signals `Changed` and `Removed`).
2. **Who asks is told by the kernel, and every other place is refused.**
   The bus hands over a pidfd of the caller; its control group names an
   app, in the app's own unit (decision 0216), or the person's own
   program -- one of a login's session scope, or a shell a terminal
   started. An app sees and acts on its own work alone, and the work is
   recorded as its; the person's own programs see all of it. Another
   user's caller is refused, and so is a caller placed anywhere else: a
   unit of the person's that is neither an app's nor a terminal's is no
   person's own program (fail closed; the coordinator's ruling of
   2026-12-24 on opservice1's review). The layout appunits brings is read
   when it lands. One caller holds 64 pieces of work at the most, until
   it dismisses ended ones (`LimitsExceeded`), and the service raises its
   soft limit of descriptors to its hard one.
3. **Descriptors, never paths, are what the service reaches, and only
   what the app itself may do there.** The app opens the destination
   folder and each folder its sources are in for reading
   (`O_RDONLY | O_DIRECTORY`) and hands them with the call: one per
   folder, 249 at the most (251 before the amendment of 2026-12-24
   below), as one message carries 253 descriptors (`SCM_MAX_FD`). A folder opened so is one the app's own confinement
   let it read; one opened as a path alone (`O_PATH`), which no
   confinement refuses, is refused. The app proves that it may write
   beneath the destination by a file it made there: unnamed (`O_TMPFILE`,
   opened for writing through the destination's descriptor), handed
   beside it; the service holds it to the kernel's name for such a file,
   `#<inode> (deleted)` in the folder it was made in, read from its own
   `/proc/self/fd`, and refuses one made elsewhere, named, or not open for
   writing (the coordinator's ruling of 2026-12-24). The service opens
   nothing of the person's. The paths name the folders for the person and
   for the app, which hands them again after a restart.

   **Amended 2026-12-29 (grantproofs): the rule is one function, and
   the proof's access mode is read whole.** That a folder opened for
   reading stands for reading the files in it holds by the rule an app's
   confinement grants a folder by -- for reading whole or for writing
   whole, never a part --, which is one function:
   `atomos_confinement::layers::FolderGrant`, `Reading` (listing, reading
   files) or `Writing` (reading whole, and writing, cutting, making and
   removing folders, files and links, and moving them between folders),
   its `rule` the one function that makes a folder's rule (REQ-PERM-288);
   the sandbox of roadmap M22.3, unbuilt, lays an app's folders by it, and
   until it does no app is confined by Landlock at all. The copy's helper
   reads each source folder by that very rule (§4). The proof's writing
   is read from its access mode whole, `O_ACCMODE`'s two bits
   (`atomos_syscall::io::Access::of`, the one reader the helpers'
   hand-over shares): the mode `3`, which open(2) judges as reading and
   writing and Landlock as asking neither, reads and writes nothing and
   proves no writing. It was taken as writing before, by a test of one of
   the two bits, so that an app whose domain grants a folder for reading
   alone could make such an unnamed file there and hand it; a test with
   such an app holds the refusal. The guarantee is the app's, as the
   service judges callers by their unit, and holds for the domains atomos
   lays: a process of an app's unit that confines itself further, or a
   person's program confined by a tool that is not atomos's, may hold a
   part of a folder, and the service would act for it with the rights of
   the whole grant. This is an accepted, named residual (the coordinator,
   2026-12-29): a boundary an app draws inside its own unit is not
   atomos's to guard, as the app's own grant is never passed.

   **Amended 2026-12-24 (fileservicegrants, laid after grantproofs):
   what the app proves, one right at a time.** The unnamed file proved
   writing alone, yet the helper was granted removing, linking across
   folders and cutting besides: an app confined to make files and not
   remove or cut them could have had the person's file removed by a copy
   that replaces, or cut (the block's first point). The kernel judges an
   app's access as the app acts, by the person's permissions and by the
   app's own confinement: Landlock checks each right at the act, in the
   app's own domain, which no other process can ask. So the app shows
   each right by doing it, and the service reads the deed from what is
   left of it (`crates/atomos-operations/src/proof.rs`):

   - a folder opened for reading proves listing it;
   - a file the app made in the destination, opened for reading and
     writing -- its access mode read whole, as above, so that the mode `3`
     proves neither --, renamed there to `.atomos-proof-<inode>` and
     removed, proves reading, writing, making and removing files there --
     and cutting them, the one right the kernel keeps with the file opened
     (Landlock's `TRUNCATE`, held at the open), so that the service,
     cutting the proof to the length it has, which changes nothing, is
     judged as the app;
   - a folder made, renamed and removed so proves making and removing
     folders; a link so, making links.

   The kernel names a removed item by the name it last had, with
   ` (deleted)` after it, in the folder it was in: the service reads that
   name from its own `/proc/self/fd`, holds it to the destination's name
   and to the item's inode, and refuses a proof removed elsewhere or
   under another name, still named, on another file system, a file proof
   not open to read and write or that may not be cut, and two of a kind.
   The file proof is needed, in place of the unnamed file; the folder's
   and the link's are handed where the app may make them, three proofs at
   the most. A right Landlock grants beneath a folder holds beneath every
   folder in it, so a right shown in the destination holds wherever the
   work goes beneath it. Each helper is granted what its operation takes
   of what was proven, and no more (§4).

   What the proofs cannot tie to the destination holds by the one rule of
   the amendment above (`FolderGrant`, REQ-PERM-288), and until roadmap
   M22.3, its part 3, lays an app's view of the files on the work's helper
   no app such a view confines is served (the coordinator's ruling of
   2026-12-30): reading the files beneath a source folder, which a folder
   opened for reading does not show; a file proof opened in another
   folder and moved in (Landlock's `REFER`), whose reading, writing and
   cutting were fixed where it was opened, and nothing the kernel keeps
   says where that was; and a folder renamed while the service reads the
   names, which it reads one after another, so that a proof removed in a
   sibling folder may then read as the destination's. Each is a limit of
   the design, not of the code. The comparison by name also holds only
   while the app cannot mount: Landlock refuses every mount to a confined
   process, so that no folder of the app's own reads as another's path.
   The proofs are the destination's form until roadmap M22.3's part 3
   alone: once that part lays the app's view on the helper, the kernel
   judges each of the helper's opens as the app's, and part 3 removes
   `proof.rs` and its callers -- the proofs the calls carry, the service
   keeps and judges again, and the helper's grant of what they proved --
   in the change that lays the view, so that the two forms never live
   side by side (the coordinator's word of 2027-01-01). No image starts
   the service before roadmap M22.396 closes; what holds it today is only
   that no module lays the service's unit or its file on the session bus,
   though every desktop carries the program.
   Mount flags and the person's permissions need no rule: the helper
   reaches the folders through the app's own descriptors, read-only binds
   and all, as the same person.
4. **Each job runs in a confined helper**: the service's own program
   started again (`atomos-operations copy <count> <service>`), holding
   the job's journal, open for appending, and the folders, and nothing
   else. It asks the kernel to kill it as the service ends
   (`PR_SET_PDEATHSIG`), ends at once where the service ended before it
   asked, and ends at once, recording nothing more, where its channel to
   the service closes: no helper outlives its service to write beside the
   run that goes on with its work. It confines itself before it reads a
   byte (decision 0139): its limits, no
   new privileges, Landlock granting a copy's rights beneath the
   destination and reading beneath each source folder -- rules on the
   descriptors handed, the new `landlock_add_path_beneath` --, and a filter
   of the calls its reference work was traced making. Every path beneath
   a folder is opened by `openat2` with `RESOLVE_BENEATH`,
   `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS`, its last name acted
   on from the folder above it. A parser or an encoder of a later kind
   runs in such a helper too, never in the service. **Amended
   2026-12-29 (grantproofs):** the helper's last argument is what the
   service grants its run beneath the destination
   (`atomos-operations copy <count> <service> <granted>`,
   `running::granted`): what a copy does there, cutting a file only where
   the journal says the run goes on from the middle of one -- the one
   file a copy cuts, back to its checkpoint; a fresh run and one that
   goes on between two files cut nothing. A journal the service cannot
   read starts no helper: its run is broken. Beneath each source folder
   the helper is granted the rule an app's confinement grants a folder
   for reading by (`FolderGrant::Reading`), which the build asserts is
   what a copy does there and no more. **Amended 2026-12-24
   (fileservicegrants, laid after grantproofs):** what the service grants
   a run beneath the destination is what the run's operation takes, of
   what the app proved (§3), cutting as above; the helper is started as
   its operation's (`atomos-operations copy|clean <count> <service>
   <granted>`, `running::Operation`): a copy makes, writes, reads back,
   cuts and removes beneath the destination and gives each root its name
   by a rename within it, needing no right to move between folders
   (`REFER`, granted before, is not), and reads beneath each source
   folder; a run that only removes what an ended work staged lists and
   removes beneath the destination, and is granted nothing beneath a
   source. A request of another operation than the helper was started
   for ends it.
5. **Each piece of work has a journal** in
   `$XDG_STATE_HOME/atomos/operations`, made before the app is answered:
   framed records (length, CRC-32C, payload), a torn tail cut at the last
   whole record. A copy writes under hidden staging names
   (`.atomos-partial-<token>-<n>`) at the names it will have, puts what it
   wrote on the disk by a barrier every 5 s (`syncfs`, a file each only on
   FUSE), records checkpoints, and publishes each root by one rename that
   takes no name that is taken, or swaps where the person chose to
   replace. A resumption trusts nothing before its checkpoint blindly --
   the sources may have changed beneath their roots: an item is passed
   over only where its copy is there with the source's size, permissions
   and modification time (`rsync`'s quick check), the file the
   checkpoint was in goes on only where its copy was written after the
   source last changed, and everything else is written again. The
   session's end is recorded at once, with no sync first, so that a slow
   stick does not outlast the service manager's patience; the checkpoint
   before stands. The helper blocks `SIGTERM`, which the service manager
   sends every process of the unit: its stop comes from the service, in
   order.
6. **The service manager keeps each work's folders** in its store of
   descriptors (`FDSTORE=1`), each under a name of its own --
   `FDNAME=<id>.<place>`, the destination's place 0 and each source
   folder's after it -- until the work is gone, and hands them back after
   the service's crash; the service knows each by its name, as the store
   keeps no order and hands them back newest first. A work kept in part
   has what was kept let go, and waits for the person. **Amended
   2026-12-24 (fileservicegrants):** the proofs (§3) are kept after the
   folders, each as the app handed it -- only the app's own description
   proves what the app may --, and judged again as they are handed back:
   a work whose proofs prove nothing then has what was kept let go, and
   waits for the person. A proof is one work's alone: as the store keeps
   one description once, a proof two works held would be missing from
   the second's set, which would go on proving less than it was handed;
   a call that hands a proof another work holds is refused. Each folder is opened again
   through itself before it is kept, as a description of its own: the
   store keeps one description once alone, and the same folder handed
   twice -- a copy within one folder, or two works -- would be missing. At its start the service
   reads every journal and does what Q-629 says:

   | The journal says | The service |
   | --- | --- |
   | ended | shows it, with the folder it wrote into, and removes what its staging left, until the person dismisses it |
   | cut by the service's crash, this boot, its folders kept | goes on with it by itself, once |
   | cut so a second time | asks the person (`stopped-twice`) |
   | cut by the session's end | asks the person (`session-end`) |
   | of an earlier boot | asks the person (`restart`) |
   | its folders not kept | asks the person (`released`) |

   It asks in the app's name: GLib's notification
   (`org.gtk.Notifications.AddNotification`) with the app's words and
   buttons that are the app's actions `app.resume-operation` and
   `app.discard-operation` with the work's id, `app.show-operations` where
   it is clicked; the notification server activates them in the app, which
   D-Bus activation starts, and the app hands its folders again. The
   person's own work waits in the list of the person's long work. A
   staging that no app claims is never silent: the service keeps the
   work's record until the leftover is gone and lists it as unfinished
   with its folder, and Files recognises `.atomos-partial-*` and offers
   Resume and Discard there too (the coordinator, R45-2; opservice2).
   A removal that fails -- another folder handed than the work began in,
   a journal that cannot be removed, a helper that broke -- leaves the
   work shown as failed, saying that what it wrote may be left in its
   folder and why; `Dismiss` is refused for it, and a `Discard` handed
   its own folder removes it. A discarded work goes from the list once
   its staging and then its journal are gone, not before.
7. **Work runs one after another for each device** and devices side by
   side; a copy writes by one stream to a rotating or removable device
   and by four to others.

**The kinds, laid out.** Each is a named kind with its inputs, its output
and its parameters -- never a closure --, its parser or encoder in its own
confined helper, and what an interruption leaves is a staging the next
run goes on with or removes:

| Kind | Inputs, output, parameters | Helper | What an interruption leaves |
| --- | --- | --- | --- |
| Copy (built) | sources, a destination folder; on a taken name refuse or replace | the copy helper | staged items under hidden names in the destination, no name of the destination holding a part; goes on from its checkpoint |
| Move | as a copy; a rename within one file system, else a copy then the sources removed once published | the copy helper | a rename is whole or not done; a copy's staging as a copy's; sources removed only after publishing, recorded each |
| Trash, delete | items; the file system's trash or removal for good | the copy helper (its removal) | items in the trash with their info file written first, or removed one by one, each recorded; nothing half |
| Extract (05-archivesinfiles) | an archive, a destination folder, the entries chosen | the archive reader's helper | a staged tree, published whole by one rename |
| Pack, archive edits (05-archivesinfiles) | items, an archive to write, its format and level | the archive writer's helper, descriptors handed in | a staged archive beside the target, published whole; an edited archive replaced by one swap |
| Convert pictures, sound, video (06-conversionwindow, convertdesign) | files, a format and its settings, a destination folder | the decoder's and the encoder's helpers | each output staged, published whole when complete; the next file from its index |
| Image editor export | a project, a format and its settings, a file | the encoder's helper | a staged file beside the target, published whole |
| Camera and recorder export | a recording, a format, a file | the muxer's helper | as the image editor's |
| Writing a drive (43-imagewrite) | an image, a block device, verification | the writer's helper, the device's descriptor handed by its broker | a drive part written, marked unusable until written again: no swap exists for a device; the next run starts over or verifies, said so to the person |
| Metadata edit | files, the fields | the format's helper | each file staged and swapped whole, its record per file |

**What 0140, its rule R23.5 and 09-backgroundapps keep.** Work that writes
runs in the operations service. The kit's `Operation` stays the one face
of long work in the app -- its indicator, its popover with Cancel, its
results -- now fed by the service's `Watch` for a moved kind; no second
indicator is made. An app ends with its last window and holds nothing for
such work: the kit's holding of the application, its inhibitor and the
question Keep Running, Cancel Operations or Back (0209) fall away for the
kinds that moved, and stay only for kinds not yet moved. The operations
unit is not "an app in the background" and is not asked about as one; the
privacy page lists it under its app as finishing a named piece of work.
Work for a view -- a listing, a search, a preview -- stays in the app and
stops with its window, as 0140 says.

## Alternatives

- **A service per app** (the research's, and this block's first build):
  each app's work in `app-<id>@operations.service` of the person's
  manager. It needs no descriptors -- the instance runs as the app -- but
  that manager is abolished, an app's crash-only service multiplies by
  the apps, and its code is that of every app's again; one service for
  the person with handed descriptors gives each job less than the app
  itself holds.
- **Paths instead of descriptors.** The service would reach whatever the
  person may, for every app; a link swapped between two calls could lead
  it elsewhere. Refused: the descriptors are the grant.
- **A separate helper program.** The release lays each program of a
  package by its package's name; a second program of the package has no
  place there, and its own crate would leave the service's tests unable
  to start it. The service's own program, started again in the helper's
  mode, confines itself first thing in that mode as a separate one would.
- **Varlink.** Q-629 put D-Bus between the apps and the desktop.

## Consequences

- A crash of the one service interrupts the work of every app at once;
  each goes on by itself once (Q-629), and a second crash asks the
  person. The kill of app, service and both under systemd, and power cut
  in QEMU, are opservice3's (OPS-7).
- A folder handed is the grant: a work whose sources lie in more than 249
  folders is refused, and the app splits it. The bus lets a message carry
  that many descriptors only into a connection whose outbox is empty
  beyond its 64.
- A destination on FUSE -- the document portal's -- is synced file by
  file; whether its server takes `RENAME_NOREPLACE` and `RENAME_EXCHANGE`
  is measured with the real portal in QEMU (opservice3); where it does
  not, publishing there fails saying so rather than replace unasked.
  **Amended 2026-12-24 (fileservicegrants):** a destination where a
  removed file that is still open keeps a name -- NFS's `.nfs*`, a FUSE
  server without `hard_remove` (`.fuse_hidden*`) -- or where the app may
  make nothing beside a document, as in the store's views, proves
  nothing (§3) and is refused today, as the unnamed file was; how such a
  destination is proven is opservice3's (M12.98).
- The copy's speed against `cp` is [measurement 0333](../measurements/0333-the-operations-service-s-copy-against-cp.md);
  on ZFS it is OPS-8's.
- Reversing it means every kind back in its app, and the crash promise
  gone with it.

## Amended 2026-12-29: the copy's helper started as every helper (decision 0350)

The block helperstart, on [decision
0350](0350-where-a-function-several-programs-need-lives.md). The service
starts each job's helper by the parent's side of `atomos-confinement`:
its journal at descriptor 0 (open for reading and appending), its channel
at 1, the service's standard error at 2, the destination and each source
folder from 3 on, counted in `ATOMOS_HANDED` -- where it handed its
channel and journal at 3 and 4 and the null device on the standard
streams. The channel is the one framed channel: the service's orders (how
to run, then a cancel or a stop) and the helper's reports (how far it is,
how it ended) are one message each, read whole and held to their bound
(`running::Orders`, `running::Reports`). The
service's wait for the next report is the one wait, with no deadline -- a
copy runs as long as its files take, and says how far it is ten times a
second -- and the person's cancel and the session's stop ring it
(`Control::wake`), so each is handed on at once rather than at the next
tick of a poll. A helper that ends without saying how is broken as
before, its failure the parent's side's. A helper that panics ends as a
panic ends any program and is said by that end: the helper's own panic
hook, which sent a panic's place on the channel, is gone with its
record (coretech-r67, the coordinator's ruling of 2026-12-29: the crash
handler is the one crash taker).

