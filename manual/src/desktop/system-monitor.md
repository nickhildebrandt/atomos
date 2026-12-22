---
type: reference
area: desktop
offscreen: [Keys]
---

# System Monitor

System Monitor shows what the computer is doing: the processes that run,
how busy the processor, the memory, the network and the disks are, and how
full each file system is. It can end, stop and continue your own
processes. It is a Rust port of GNOME System Monitor.

The window has three pages -- **Resources**, **Processes** and **File
Systems** -- chosen at the top of the window or with Alt+1, Alt+2 and Alt+3.
It opens at the page it showed when it was last closed.

{{#picture system-monitor-resources}}

Like every app of the desktop, System Monitor takes its light or dark
style from the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture system-monitor-dark}}

## Resources

Four graphs show the last minute, the newest value at the right, one
point a second:

- **CPU**: how busy each processor is, one line for each, in per cent of
  that processor. The legend under the graph names each line with its
  colour and its current value, and wraps to as many rows as the window
  needs.
- **Memory and Swap**: the memory in use and the swap in use, each in per
  cent of what the machine has, with the amounts beside them. Memory in use
  is what the kernel cannot give to a program without taking it from
  another -- the total less what it reports as available, as `free` counts
  it -- so the cache, which the kernel gives back when a program asks, is
  shown apart and not counted as used.
- **Network**: what the computer receives and sends each second, and the
  totals since it started.
- **Disk**: what the disks read and write each second, and the totals since
  the computer started.

{{#picture system-monitor-all-graphs}}

The network graph counts the network interfaces that are a device of the
machine, such as an Ethernet port or a Wi-Fi card. A VPN, a bridge, the
interfaces of containers and virtual machines and the loopback interface
are left out: their traffic passes through a device as well, and would
otherwise be counted twice. The disk graph counts whole disks in the same
way, not their partitions, and not loop devices.

The graphs of rates choose their scale from what the last minute shows, in
round steps, so the scale does not jump from one second to the next. The
graphs keep recording while another page is shown, so switching pages
leaves no gap in them.

## Processes

The list shows the processes, by name, with how much of the processor each
uses, its process ID, its memory, and how much it reads from and writes to
disk each second. Click a column's heading to sort by it, and again to
reverse the order. The list is updated every few seconds; the process you
selected stays selected and in view.

{{#picture system-monitor-processes}}

The view options beside the main menu, shown on this page, choose which
processes are listed. At first they are your own processes; the other
choices are:

- **All Processes**: every process on the machine, those of the system and
  of other users included.
- **Active Processes**: the processes that are running or used the
  processor since the last update.

The memory column is the memory a process holds in RAM that it does not
share with others, as GNOME System Monitor counts it.

The list holds up to 65,536 processes; where more run, System Monitor
says that not every process is listed. A process whose files the system
does not let you read -- another user's, where `/proc` is mounted to hide
them -- is not listed.

### Find a process

Press Ctrl+F, or the magnifying glass in the header bar, and type. The
list shows the processes whose name, user or command line holds what you
typed, in any case, or whose process ID it is. Escape closes the search
and shows every process again.

{{#picture system-monitor-search}}

### End, stop and continue a process

Select one or more processes and choose **End Process** in the bar
under the list, or another action from the menu beside it, or press its
key:

| Action | Keys | What it does |
| --- | --- | --- |
| **End** | Ctrl+T | Asks the process to end. A program can save its work first. |
| **Force Stop** | Ctrl+K | Ends the process at once. It cannot save anything. |
| **Pause** | Ctrl+S | Stops the process where it is, until it is resumed. |
| **Resume** | Ctrl+C | Lets a paused process continue. |

**End**, **Force Stop** and **Pause** ask first, naming the process, since
each can lose data. Resume does not ask. Its key, Ctrl+C, resumes only
while the list has the focus: in the search, Ctrl+C copies the text
selected there, as everywhere else.

{{#picture system-monitor-end-question}}

Only your own processes can be ended, stopped or resumed: for a process of
another user or of the system, the actions are not offered. System Monitor
has no way to act as another user, so no window can trick it into ending a
process that is not yours, and it never asks for an administrator's
password. A system service is managed by the system, which restarts or
stops it as its configuration says.

The process acted on is exactly the one you chose. A process ID is reused
once its process has ended; System Monitor holds on to the process itself
before it acts, and checks that it is still the one listed, so a process
that ended in the meantime is left alone and leaves the list, rather than
another process that took its number receiving the signal.

## File systems

The list shows each mounted file system once: its device, the folder it is
mounted at, its type, and its total, available and used space, with a bar
of how full it is. File systems that hold no data of their own, such as
`/proc` and the kernel's other virtual file systems, are left out. A file
system whose space cannot be read, such as another user's mount, is left
out too, without a warning.

{{#picture system-monitor-file-systems}}

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Alt+1 | Shows Resources |
| Alt+2 | Shows Processes |
| Alt+3 | Shows File Systems |
| Ctrl+F | Searches the processes |
| Ctrl+R | Reads the processes and the file systems again at once |
| Ctrl+T | Ends the selected process |
| Ctrl+K | Force-stops the selected process |
| Ctrl+S | Pauses the selected process |
| Ctrl+C | Resumes the selected process, in the list |
