# What a window can do, a command can do: the parity table

Every function of every app's window and of the desktop a person uses,
with the command that does the same, or the reason none makes sense
([decision 0409](../decisions/0409-what-a-window-can-do-a-command-can-do.md),
the owner's D-20261227-1526-25). A function gets a command when its input
can be named without seeing it, its result means something without a
window, and it is no act of looking or of the hand. A command does what
the window does for the same person, under the same grants and
confirmations, never more; it follows [the command-line
standard](standard.md) in its family.

**How this table is kept.** Written by hand on 2026-12-28 from the study
commandparity (its strand of every app's functions, read on develop
80b8f1d13a8), since no app's actions can be declared yet: the apps are
GTK programs, which take no new work (D-20261226-1736), and the
declaration is a field of atomos's own UI library. Every
action of a window on that library declares its command, or its reason
from the closed list below, with no default (05-actionparity), and this
page is written from the declarations, joined with every program's
surface; each app's rows here are replaced by its port's declarations,
and the last port removes the hand-written rows. Until then a block that
adds a function to a window adds its row here in the same block
(CONTRIBUTING §10), and a command named here is one its carrier builds.

**The reasons for no command**, a closed list:

| Reason | Means |
| --- | --- |
| looking | The function is the act of looking at something: viewing, zooming, a preview, a graph |
| hand | The function is the act of the hand: drawing, choosing by eye, arranging by dragging |
| window | The function is the window's own state: its tabs, its history, its undo, a person's view preferences |
| security | The function stays the window's by a decision of security, which the row names |

**The carriers.** A command's row names the block that builds it; the
command's family is the standard's (B1 a suite, B2 a utility on files, B3
a status tool, B4 compatible with a named reference).

## Calculator

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Evaluate an expression: arithmetic, scientific, bases and bits, financial, units | `calculator solve` (B1) | 03-calculatorcommand | the window's `--solve` leaves with it; no toolkit in the command |
| Convert currencies | `calculator solve` | 03-calculatorcommand, after 05-calculatorcurrency | the rates from the one exchange-rates service, as the window's |
| History, tabs, a workspace's variables, the result's format | -- | -- | window |

## Clocks

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Alarms: set, list, delete, snooze | `alarm` (B1) | 08-sessioncommands | the alarms service of the person's (decision 0138); a person in a terminal (decision 0409 point 12) |
| Timers | `timer` (B1) | 08-sessioncommands | as alarms |
| The time in another zone | `date` with `TZ` (B4, GNU) | 46-commandsshell1 | |
| Stopwatch and its laps | -- | -- | looking: `time` times a command |
| Names and colours of clocks, undo | -- | -- | window |

## Weather

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| A place's forecast: now, by the hour, by the day | `weather show` (B1) | 08-sessioncommands | the forecasts service; asks outside the machine as the window does |
| Find a place | `weather show`, the place by its name | 08-sessioncommands | the places' table the window searches |
| The overview's search provider | -- | -- | window |

## Sound Recorder

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Record from a microphone | -- | -- | security: a microphone is a window's alone (decision 0409 point 2) |
| Convert a recording | `transcode` (B2) | 07-transcodecommand | |
| Find, rename, delete recordings | `find`, `mv`, `rm` (B4, GNU) | 43-commandssearch, 44-commandsfiles1 | |
| Play a recording | -- | -- | looking: listening, as the Video Player's playing |
| Choose the microphone | the Settings' commands (B1) | 07-settingscommand | the sound's run-time act |
| The waveform, the position played | -- | -- | looking |

## Camera

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Take a picture, record a video | -- | -- | security: a camera is a window's alone (decision 0409 point 2) |
| Read a QR code | `qr read` (B1), from a picture's file | 05-qrcommand | the same `atomos-qr` |
| Write a QR code | `qr create` (B1) | 05-qrcommand | decision 0333 |
| The viewfinder, switching cameras, the last capture | -- | -- | looking |

## Document Scanner

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| List the scanners | `scanner list` (B1) | 06-scannercommand | the print service's scanners (D-20261224-1347) |
| Scan pages into pictures or a PDF | `scanner read` (B1) | 06-scannercommand | a scanner not yet confirmed is refused |
| Confirm a scanner's key | -- | -- | security: one trust path, the protected dialog (roadmap M22.234) |
| Turn, crop pages | `transcode` (B2) | 07-transcodecommand | |
| Reorder pages | -- | -- | hand |

## Files

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| List a folder | `ls` (B4, GNU) | 44-commandsfiles1 | |
| Copy, move, rename, make a folder, delete | `cp`, `mv`, `mkdir`, `rm` (B4, GNU) | 44-commandsfiles1 | one file-system layer with the operations service's copy; its journal and staging stay the window's |
| Properties: size, type, checksum | `stat`, `file`, `sha256sum` (B4, GNU) | 44-commandsfiles1, 45-commandstext1 | |
| Disk usage | `du`, `df` (B4, GNU) | 44-commandsfiles1 | the tree of what takes room stays the window's (D-20261223-0301): looking |
| Trash: put, list, restore, empty | `trash`, `trash-list`, `trash-restore`, `trash-empty`, `trash-rm` (B4, trash-cli) | 04-trashcommand | the freedesktop Trash |
| Search names | `search` (B3) | 05-searchcommand | the person's names index |
| Search content | `search --content` (B3) | 05-searchcommand, a second step with the content index | |
| Compare folders | `diff -r`, `cmp` (B4, GNU) | 47-commandsedit | syncing differences has no command: rsync is out (D-20261223-0317) |
| Open a file with its app | `xdg-open` (B4, xdg-utils) | 05-opencommand | what a double-click opens |
| Archives: list, extract, create, verify, add, remove members | `archive` (B1) | 49-archivecommand | Files' rules for places, conflicts and names; every format the library reads, 7z with a passphrase from a terminal or a file |
| Archives the GNU way | `tar`, `zip`, `unzip`, `gzip`, `xz`, `zstd` (B4, GNU and Info-ZIP) | 48-commandsarchive | |
| Open an archive's member in its app | -- | -- | looking |
| Convert pictures, sound and video | `transcode` (B2) | 07-transcodecommand | the window's presets; originals untouched |
| The converter's live preview | -- | -- | looking |
| Metadata: show, set, remove personal data | `metadata show`, `metadata set`, `metadata unset` (B1) | 05-metadatacommand | the same engine and rules |
| People's media: mount, unmount, eject | `drive` (B1) | 07-drivecommand | |
| Earlier versions of a file | its command | 04-fileversions | the started block brings it, or names its follow-up |
| Phones over MTP; names repaired | its command | none yet: named to the coordinator by commandparityrecord | decision 0409 point 5 binds the block that builds the window's function |
| Thumbnails, starred and recent files, undo of its own acts | -- | -- | window |

## Text Editor

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Edit text in a terminal, at a line | `texed` | 48-texed | |
| Find and replace across files | `grep`, `sed` (B4, GNU) | 43-commandssearch, 47-commandsedit | |
| Encodings and line endings | `iconv` (glibc's) | -- | the system's own |
| Statistics | `wc` (B4, GNU) | 45-commandstext1 | |
| Print | `lp` (B4, POSIX) | 06-printcommands | |
| Spelling as one types | -- | -- | hand |

## Console

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| A shell, a command | `aosh` | 50-aosh | |
| A session kept across a crash, attached again | its command | 06-terminald | |
| Profiles, zoom, search in what scrolled by | -- | -- | window |

## Resource Monitor

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Every view: processes, resources, apps and services, file systems, the graphics card, storage | `resmon` (B3) | 50-resourcemonitorcli | equal in features (D-20261223-0328) |
| End, stop, continue a process | `kill`, `pkill` (B4) | 49-commandsprocess | |
| Change a priority, an affinity | `renice`, `taskset` (util-linux's) | -- | D-20261227-2310 |
| End a service | `systemctl` (systemd's) | -- | |
| Hardware: specifications, health, temperatures, sensors | `resmon` (B3) | 50-resourcemonitorcli, on 40-hardwarelibrary | no `lshardware` (D-20261228-0305-7) |

## Settings

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Network, Wi-Fi, Bluetooth, sound, displays, light and dark, Do Not Disturb, power, grants | the Settings' commands (B1), named with roadmap M3.99 | 07-settingscommand | run-time acts alone; presets and locks are the configuration's (D-20261227-1526-26) |
| What a machine says of itself | `lsnetwork`, `resmon`, atomos's `status` (B3) | 46-lsnetwork, 50-resourcemonitorcli, decision 0302's blocks | |
| Keyboard layouts, the time zone | `localectl`, `timedatectl` (systemd's) | -- | |
| The wallpaper | -- | -- | hand: chosen by eye |
| Open at a page, list and search the pages | -- | -- | window |

## Picture Viewer

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Turn, flip, crop, resize, export to another format | `transcode` (B2) | 07-transcodecommand | |
| Styles, corrections, automatic correction | `transcode` (B2) | 09-transcodeedits | |
| Viewing, zoom, a slideshow | -- | -- | looking |
| Layers, annotation, selections | -- | -- | hand |

## Document Viewer

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| A document's text | `pdf read` (B1) | 07-pdfcommand | |
| Pages as pictures | `pdf render` (B1) | 07-pdfcommand | |
| Its facts and metadata | `pdf show` (B1) | 07-pdfcommand | |
| Verify signatures | `pdf verify` (B1) | 07-pdfcommand | |
| Sign | `pdf sign` (B1) | 07-pdfcommand | with the person's credential store (decision 0409 point 12) |
| Page operations, encryption | `pdf` (B1) | none yet: named to the coordinator by commandparityrecord | decision 0409 point 5 binds the block that builds the Viewer's function |
| Viewing, the outline, forms filled by hand | -- | -- | looking, hand |

## Video Player

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| A file's facts: streams, codecs, length | `metadata show` (B1) | 05-metadatacommand | |
| A frame as a picture | `transcode` (B2) | 07-transcodecommand | |
| Playing | -- | -- | looking |

## Disks

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Partition | `fdisk` (util-linux's) | -- | D-20261227-2310 |
| Format, check | `mkfs`, `fsck` (util-linux's, over the file systems' own tools) | -- | D-20261227-2310; the confined runner of checks on foreign disks is 56-fsdispatch's |
| Encrypted media: unlock, lock, passphrase | its command | 07-disksencryption | the window's block brings it (decision 0409 point 5) |
| Attach a disk image, read-only | `drive` (B1) | 07-drivecommand | |
| People's media: list, mount, unmount, eject, write an image, read into an image, measure, the drive's self-test | `drive list`, `mount`, `unmount`, `eject`, `write`, `read`, `measure`, `verify` (B1) | 07-drivecommand | |
| The machine's own disks | the workstation's `atomos` | 05-diskacts | signed acts (decision 0302) |
| The drive view | -- | -- | looking |

## Passwords and Keys

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Every function | `credentials` (B1) | 31-credentialcli | recommended by the app |

## Browser

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| Open an address | `xdg-open` (B4, xdg-utils) | 05-opencommand | |
| A page as a PDF or a picture | its command, if the window offers it | 01-browserdesign | |
| Browsing | -- | -- | looking |

## The Shell and the session

| Function | Command | Carrier | Note |
| --- | --- | --- | --- |
| A person's long work: list, follow, cancel | `operations` (B1) | 08-sessioncommands | the operations service |
| Lock, log out, suspend, power off | `loginctl`, `systemctl` (systemd's) | -- | |
| Screenshots, screen recording | -- | -- | security: the screen is a window's alone (decision 0409 point 2) |
| Reading the clipboard | -- | -- | security: a window's alone (D-20261227-1627; decision 0409 point 2) |
| Writing to the clipboard | its command | none yet: named to the coordinator by commandparityrecord | the study left it out; D-20261227-1627 keeps only reading to windows |
| Send a notification | its command | none yet: named to the coordinator by commandparityrecord | the notifications service the desktop runs |
| The overview | -- | -- | looking |
