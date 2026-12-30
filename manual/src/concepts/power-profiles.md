---
type: explanation
---

# Power profiles

A processor and its firmware can trade speed against power, and Linux lets
a program say which it wants. atomos says it with three **power profiles**,
named as GNOME names them: **power-saver**, **balanced** and
**performance**. A person chooses one in the quick settings, and a program
may hold one while it works. On a low battery atomos holds power-saver by
itself, and on an empty one it powers the machine off cleanly. This page
explains what a profile changes, who decides which profile is in force,
what happens when the battery runs empty, and what atomos does not do.

## What a profile changes

atomos's power service, `atomos-power`, is the one program that writes these
settings. Every atomos machine runs it, whatever its image: a laptop with
a kiosk's image or a server's has its profiles and its empty battery's
power-off as one with a desktop has, since what a machine is for cannot be
known and its hardware can. It starts at boot and, where a profile was
chosen before or the machine runs on its battery, writes the row of the
profile in force before any desktop session starts. It writes only what
the machine's hardware offers, and reads every value back:

- the processor's **energy-performance preference** (EPP), on Intel's and
  AMD's own frequency drivers: the processor itself chooses its speed by
  it, many times a second;
- the **governor**, which decides the speed where the processor does not;
- **boost**, the short bursts beyond the base frequency, off in
  power-saver;
- the **lowest frequency**, on AMD: in power-saver the processor's lowest,
  otherwise the lowest that still saves power per operation;
- Intel's **energy-performance bias** (EPB);
- the firmware's **platform profile**, where the machine's maker offers
  one: fans, temperature limits and power limits that only the firmware
  knows.

The values are those of power-profiles-daemon, the program GNOME uses. It
was measured to save real power and is recommended by the engineers of
both processor drivers. atomos takes its values but not the program: it
would be a second writer beside atomos's own boot, it leaves the low
battery to GNOME's settings program, which atomos replaces, and its
interface is D-Bus, where atomos's interfaces speak Varlink. atomos's
contract checks keep any other program of atomos's from writing these
settings.

On battery, balanced leans towards saving (EPP `balance_power`).
Power-saver and performance stay as they are.

On mains, a machine whose profile nobody has chosen keeps the settings its
kernel and firmware chose, every machine alike, with a battery or without:
the service writes nothing until someone chooses, a program holds a profile
or the machine runs on its battery, and its state says that the defaults
stand. A program's hold and a time on battery change them only while they
last: once one ends and nothing else keeps the service writing, it writes
back the settings it found at its start.

Some laptops switch their firmware's platform profile by a key. atomos
follows that key as the person's choice: the quiet setting chooses
power-saver, the fast one performance, and the rest of the profile
follows. A setting the hardware did not take is written again, after a
second and then less and less often, up to once an hour.

A profile is offered only where its row changes something, and only where
balanced can undo everything it writes. A machine whose
firmware has no performance choice and whose processor has no preference
offers two profiles. A virtual machine offers none, and the quick settings
then show none.

atomos never touches what risks data or belongs to the kernel: disk link
power, USB autosuspend and PCIe link states are set once per image, from
measurements, and never switched by a profile.

## Who decides

{{#diagram power-profiles}}

Three kinds of wish meet in one decision:

- **The person in front of the machine** chooses a profile. A choice ends
  every hold and is kept across restarts.
- **A program** holds power-saver or performance while it works: a game,
  a build, a presentation. The hold lasts exactly as long as the program's
  call. When the program ends, or crashes, the hold ends with it, so
  nothing stays held for a program that is gone. Power-saver held wins
  over performance held: saving is never overruled by a wish for speed.
- **The battery.** On battery at 20 % or less, atomos holds power-saver.
  The one low-battery notification says so: the desktop's settings
  service warns of the low battery and adds that power-saver is on, so
  that the person reads one notification, not two. On mains the hold ends and the
  chosen profile returns. A person who switches back at once is obeyed,
  and the battery's hold is not placed again until the machine has been
  on mains.

Several batteries count as one, their energies summed. A mouse's or a
headset's battery powers that device, not the machine, and does not count.

On mains nothing wakes the service but a call or the kernel's announcement
of a power supply's change. On battery it also looks at the batteries once
a minute, because not every battery's firmware announces every percent.
The machine counts as on battery whenever a battery discharges, even with
a charger plugged in: a charger too weak for the machine's load -- a
computer's USB port, a small phone charger -- leaves the battery running
down, and the machine is warned and powered off as on battery. The one
exception is a battery the firmware itself discharges down to a charge
limit set below its charge while the charger is plugged in; power comes
from the charger again at the limit. The power service says beside it
that a charger is plugged in, so that a window can tell the person that
the battery still drains; Settings does not show it yet.

## When the battery runs empty

At 2 % or less on battery, the power service powers the machine off,
whether anyone is signed in or not. It is what GNOME's machines do through
UPower (`PercentageAction` 2, `CriticalPowerAction`); atomos has no
hibernation, so the action is a clean power-off. A clean power-off stops
every service in order and writes every file system out; a battery that
runs out cuts the power wherever the machine is.

1. **The first empty reading starts a hold of 20 seconds**, UPower's own
   delay. The journal says it, with the reading, and the desktop shows
   the notice "Battery is Empty" with GNOME's words for it: "This device
   is about to shutdown."
2. **Anything else calls it off**: a charger that runs the machine, a
   reading over 2 %, or a charge no longer known. As the hold ends the
   service reads the batteries once more, so a charger plugged in at the
   last moment counts, announced by the kernel or not. A gauge that jumps
   between 2 and 3 % starts a new hold each time it reads empty again. The
   desktop's notice then says the battery's level again.
3. **Then systemd powers the machine off.** The service asks systemd's
   manager to start `poweroff.target`, as logind itself does at the end of
   its own power-off. A program that holds off a shutdown (a logind
   inhibitor) does not hold off this one: the battery would end that
   program anyway, and the clean end is the better one. The service asks
   again every 5 seconds while the battery stays empty, so a power-off that
   was cancelled or failed is asked for again. If systemd cannot be asked,
   the journal says why. A charger that runs the machine calls it off: the
   service asks no more, and the desktop's notice ends. A shutdown that
   systemd has already begun still runs to its end.

The hold counts only the time the machine is awake, and a suspend begins
it again. A machine whose lid closed during the hold, like one that wakes
with an empty battery, is held its whole 20 seconds after it wakes, so the
person who opened the lid sees the warning and can plug in. The service's
other waits count on the boot clock, which keeps running while the machine
sleeps: a look at the batteries that fell due during a suspend happens as
the machine wakes, since a battery that ran down meanwhile announces
nothing.

The charge is counted in whole percent, rounded to the nearest, so a
battery at 2.4 % counts as empty.

One case it cannot catch: a machine that suspends with a nearly empty
battery and stays asleep until the battery is spent. Nothing runs during
a suspend; a wake set before it is what can catch it, and atomos's
standby power-off is to bring one (roadmap M22.16).

## Who may change it

Anyone on the machine may read the state, over the service's Varlink
interface `de.ts13.atomos.Power`.

Only root and the person in front of the machine may choose or hold a
profile. The service judges the session of the program that asks, as GNOME
does through polkit: the session must be the one shown on a seat, and it
must have been opened at the machine, not from another one. So these may
not change the profile:

- another person logged in over SSH, and the same person over SSH;
- a job of cron's, and a service of the system;
- a program that has already ended by the time its request is read.

An app or a service the person runs in their own session counts as theirs
while they sit in front of the machine, as under polkit. A refusal is
written to the journal with the reason, for example that the asking
program's session was opened from another machine.

The state says more than GNOME's quick settings do:

- which programs hold a profile, and why;
- what holds performance back: a laptop on a lap, or a processor too hot;
- every setting that the hardware did not take as written.

## What it does not do

- **No power caps.** atomos caps no machine's watts, through the
  processor or through the BMC, and sets no power budgets for sites.
  Every machine gets the profiles its hardware offers.
- **No throttling on a UPS.** A UPS that the project declares shuts the
  machine down cleanly before its battery runs out, and nothing else.
- **No second writer.** No image carries power-profiles-daemon, TuneD or
  TLP. Two writers of the same settings overwrite each other, as TLP's
  own documentation says of TLP and power-profiles-daemon.

Some parts are still to come:

- the quick settings, the Settings page and the low-battery notification;
- the portal through which sandboxed apps see power-saver;
- the UPS's shutdown.

They are rows M12.50 to M12.52 of atomos's roadmap.

## Related

- [Debian underneath](debian-underneath.md)
- [The network manager](the-network-manager.md)
- [Expectations and claims](expectations-and-claims.md)
