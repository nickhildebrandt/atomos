---
type: reference
area: desktop
offscreen: [Not yet, Keys]
---

# System Monitor

System Monitor shows what the computer is doing: the processes that run,
how busy the processor, the memory, the network and the disks are, and how
full each file system is. It can end, stop and continue your own
processes. It is a Rust port of GNOME System Monitor.

The window has three pages -- **Resources**, **Processes** and **File
Systems** -- chosen at the top of the window or with Alt+1, Alt+2 and Alt+3.
It opens at the page it showed when it was last closed, or at the page
its command line names: `atomos-system-monitor -r` (Resources), `-p`
(Processes) or `-f` (File Systems). A page the command line chose is not
remembered as the one to open at next time.

{{#picture system-monitor-resources}}

Like every app of the desktop, System Monitor takes its light or dark
style from the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture system-monitor-dark}}

## Resources

Four graphs show the last minute, the newest value at the right, one
point a second -- or as many points, as often, as the preferences say:

- **CPU**: how busy each processor is, one line for each, in per cent of
  that processor. The legend under the graph names each line with its
  colour and its current value, and wraps to as many rows as the window
  needs.
- **Memory and Swap**: the memory in use and the swap in use, each in per
  cent, with the amounts beside them. The memory's legend first says how
  much is installed and how much the system can use: the difference is
  reserved as the computer starts, by the firmware, the graphics and the
  kernel. Where the installed memory is not known, as in many virtual
  machines, the usable memory is said alone. Memory in use is what the
  kernel cannot give to a program without taking it from another -- the
  total less what it reports as available, as `free` counts it -- and the
  legend says what it is made of, each part set in under it: the
  programs, the graphics, the system itself, a reserve the system keeps
  free, and a part no counter of the system names; a part too small to
  show to a tenth is left out. The cache, which the system gives back when
  a program asks (with a ZFS pool, what its cache holds beyond its least),
  is shown apart and not counted as used, and so is the free memory. The
  parts add up to the whole, as written.
- **Network**: what the computer receives and sends each second, and the
  totals since it started.
- **Disk**: what the disks read and write each second, and the totals since
  the computer started.

{{#picture system-monitor-all-graphs}}

The view options beside the main menu choose how the graphs are drawn:
as smooth curves or as straight lines from point to point, the processors'
lines stacked into one area, and the memory and swap on a logarithmic
scale, which spreads out the small values. Each choice is kept for the
next time.

{{#picture system-monitor-stacked}}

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

Each line's colour is the button beside its name in the legend: press it
to pick another colour. The colour is kept for the next time.

## Processes

The list shows the processes, by name, with how much of the processor each
uses, its process ID, its memory, and how much it reads from and writes to
disk each second. Click a column's heading to sort by it, and again to
reverse the order. The list is updated every few seconds; the process you
selected stays selected and in view.

{{#picture system-monitor-processes}}

### Choose the columns

**Information Fields** in the view options, or right-clicking any
column's heading, lists every column System Monitor can show; switch one
on or off there. Drag a heading to move its column, and its edge to make it
wider. The columns, their order, their widths and the column the list is
sorted by are kept for the next time. Besides the columns shown at first,
there are the process's user, its status, its virtual, resident, writable
and shared memory, the processor time it has used, when it started, its
nice value and priority, its security context, its command line, the
kernel function it waits in, its control groups, and everything it has read
and written since it started. In a narrow window only the name and the
processor's share are shown; the other columns come back when the window
is wider.

{{#picture system-monitor-columns}}

### See which process started which

**Show Dependencies** in the view options, or Ctrl+D, lists each process
under the process that started it. A process whose parent is not listed --
another user's, or one the search leaves out -- is listed at the top. The
branch of the kernel's own threads is closed at first; click its arrow to
open it.

{{#picture system-monitor-dependencies}}

### Look into a process

Select one process and choose from the menu beside **End Process**, or
from the menu that right-clicking the process opens:

- **Properties** (Alt+Return): its ID and user, when it started, its
  priority and status, its use of the processor and of memory, its
  security context, command line, the kernel function it waits in and its
  control groups. The values are renewed with the list.
- **Memory Maps** (Ctrl+M): each region of memory the process has mapped,
  its addresses and permissions, the file it maps, and how much of it is
  private or shared, clean or written to.
- **Open Files** (Ctrl+O): each file, pipe and connection the process has
  open, by its descriptor number. A network connection is named by its
  addresses and ports, as numbers: System Monitor never asks a name server
  who an address is, so looking at a process tells the network nothing.

{{#picture system-monitor-properties}}

{{#picture system-monitor-open-files}}

Memory maps and open files are shown only for your own processes: the
system shows them to nobody but the process's owner. Both are read again
every five seconds while they are open. Once the process has ended, the
dialog says so and keeps what it showed last.

{{#picture system-monitor-refused}}

The view options beside the main menu, shown on this page, choose which
processes are listed. At first they are your own processes; the other
choices are:

- **All Processes**: every process on the machine, those of the system and
  of other users included.
- **Active Processes**: the processes that are running or used the
  processor since the last update.

The Memory column, and the Memory of a process's properties, is the memory
a process holds in RAM for itself and the shared memory it maps, not the
files it maps. Shared memory is in every process that maps it: a buffer
two programs share is in both rows, so the rows can add up to more than
Programs on the Resources page. It is not the process's share of what it
shares with others, which only the owner of the process may read and which
reading would hold the process up.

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
each can lose data, unless the preferences turn the question off. Resume
does not ask. Its key, Ctrl+C, resumes only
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
`/proc` and the kernel's other virtual file systems, are left out, unless
**Show All File Systems** in the view options lists them too. A file
system whose space cannot be read, such as another user's mount, is left
out, without a warning. **Information Fields** chooses the columns, among
them the free space, which includes what only the administrator may use.

{{#picture system-monitor-file-systems}}

## Preferences

**Preferences** in the main menu, or Ctrl+, (Ctrl and the comma), sets
for each page how often it is read, in seconds, and:

- **Resources**: how many points a graph holds, whether memory and swap
  are written in binary units (KiB, MiB, GiB), and whether the network's
  speed and totals are written in bits. How the graphs are drawn is chosen
  on the page itself, in its view options.
- **Processes**: whether the update slows down while System Monitor itself
  is busy (smooth refresh; turned off, the list is read at the chosen
  interval again at once), whether ending or force-stopping a process asks
  first, whether a process's share of the processor is divided by the
  number of processors -- so that a process keeping one of eight busy shows
  12.5 % rather than 100 % -- and whether memory is written in binary units.
- **File Systems**: how often the list is read.

Every change takes effect at once and is kept.

{{#picture system-monitor-preferences}}

## Not yet

Changing a process's priority, and the processors it may run on, comes in
a later version: System Monitor shows a process's nice value and priority,
but does not change them yet. Nor does it search every process's open
files at once, or show the systemd unit, session, seat and owner of a
process.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| Shift+Ctrl+P | Finds a command by its name |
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
| Ctrl+D | Lists the processes under the process that started them, or flat again |
| Alt+Return | Shows the selected process's properties |
| Ctrl+M | Shows the selected process's memory maps |
| Ctrl+O | Shows the selected process's open files |
| Ctrl+, | Opens Preferences |
