---
type: explanation
---

# Power profiles

A processor and its firmware can trade speed against power, and Linux lets
a program say which it wants. atomos says it with three **power profiles**,
named as GNOME names them: **power-saver**, **balanced** and
**performance**. A person chooses one in the quick settings, and a program
may hold one while it works. On a low battery atomos holds power-saver by
itself. This page explains what a profile changes, who decides which
profile is in force, and what atomos does not do.

## What a profile changes

atomos's power service, `atomos-power`, is the one program that writes these
settings. It starts at boot and, where a profile was chosen before or the
machine runs on its battery, writes the row of the profile in force before
any desktop session starts. It writes only what the machine's hardware
offers, and reads every value back:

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
The machine counts as on battery only while a battery discharges and no
charger is on line.

## Who may change it

Anyone on the machine may read the state, over the service's Varlink
interface `org.atomos.Power`.

Only root and the user in front of the machine may choose or hold a
profile. Another user logged in over SSH, or a service, may not. GNOME
judges the session itself, so there even the same user over SSH may not;
atomos judges the user until its login service can say which session a
program belongs to.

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
- the service in every image;
- the UPS's shutdown.

They are rows M12.50 to M12.52 of atomos's roadmap.

## Related

- [Debian underneath](debian-underneath.md)
- [The network manager](the-network-manager.md)
- [Expectations and claims](expectations-and-claims.md)
