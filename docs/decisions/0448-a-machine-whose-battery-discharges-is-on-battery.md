# 0448 -- A machine whose battery discharges is on battery, whatever is plugged in

**Date:** 2026-12-30 · **Status:** accepted; ruled 2026-12-30 05:04 by the
coordinator (decisions-r22-2, the decision norms-r6-7 asked for as pw-1,
D-20261230-0504-3), built by the weaksupply block (roadmap M22.771) ·
**Paragraphs:** R21.4 · **Amends:**
[0202](0202-atomos-s-own-power-service.md) (its rule of when the machine
is on battery, which was `UPower`'s)

## Context

Decision 0202 took `UPower`'s rule: the machine is on battery only where a
battery discharges and no supply from outside is online. Its reason was a
charger the kernel does not list (some USB-C ones), behind which a battery
charges. It left out the opposite case, found by the standards round
norms-r6 (finding 7): a supply that is online but too weak for the load --
a computer's USB port at its default current (2.5 to 4.5 W), a standard
downstream port (2.5 W), a USB-PD contract below what the machine draws.
The battery runs down while the machine is called "on mains", so the low
battery's hold at 20 %, the settings daemon's notices and the power-off at
2 % (roadmap M22.73) never come, and the machine dies unordered, in the
middle of a write.

## Decision

1. **The supply in force is the battery whenever one of the machine's
   batteries discharges, whatever supply from outside is online**
   (`atomos_power::supply::Source::drains`, `Supply::of`). A battery
   charging, full or not charging says power comes from outside, whether
   its charger is listed or not, as 0202 had it.
2. **A firmware's own discharge down to a charge limit is no discharge in
   this sense:** where a supply from outside is online and the battery's
   charge stands above its end threshold in force
   (`charge_control_end_threshold`, in force where the battery says no
   charge type or `Custom`), the firmware discharges it to that limit by
   design, and power comes from outside again there. The charge is
   compared by its energy or charge where the battery says one, exactly,
   and by its capacity otherwise. At or below the limit it is the battery
   again. A discharge the person forces beside the charger
   (`charge_behaviour` `force-discharge`) is no such exception: the battery
   powers the machine, and that its firmware hands back to the charger
   before the battery is empty is no firmware's promise.
3. **A battery whose status is unknown** (`Unknown`, or none said) is read
   by what it says: it does not discharge. One reading cannot tell a
   falling charge from a steady one, and a battery that says `Unknown`
   behind a charger the kernel does not list -- a dead one at nought, say
   -- would otherwise have the machine powered off at every start.
4. **The low battery's hold, the notices, the power-off, the battery's row
   and the time to empty all follow this one fact.** The fuel gauge says a
   time to empty only while the machine draws its power from its batteries
   (point 2's discharge gives none). The settings daemon's readers -- its
   notices, the idle policy's delay, `OnBattery` -- take the service's
   `mains`, and for now also ask a known charge and no battery charging
   (`Power::on_battery`), until they take the service's definition alone
   (06-statushardware).
5. **That a supply from outside is online is said beside the fact**
   (`outside` of the interface's `State`), so that a window can say that a
   charger is connected and the battery still drains.

## Alternatives

- **`UPower`'s rule, kept** (0202 as written): the defect above.
- **Only the power-off follows the discharging battery, the 20 % hold
  not** (norms-r6-7's "perhaps"): two meanings of "on battery" in one
  service, and the person warned at 2 % without the notice at 20 % first.
- **A status `Unknown` read as draining where nothing outside is
  online:** the machine behind an unlisted charger with a battery that
  says `Unknown` would be powered off at every start.
- **The charge's fall over several readings for a status `Unknown`:**
  state the supply's reading does not keep, for a firmware no machine at
  hand shows (the test laptop's says `Not charging` at rest); left until
  one does, with its capture.

## Consequences

- A laptop on a weak charger is held at 20 %, warned of and powered off at
  2 % as on battery; its balanced row is the battery's.
- A machine plugged in while its firmware still discharges the battery
  down to a lowered limit stays on mains, its row unchanged.
- A charger at the edge of the load, under which the battery swings
  between `Charging` and `Discharging`, now swings the fact with it: the
  low battery's hold is placed and ended with each swing at 20 % or less,
  and the settings daemon's notices and idle delay follow. Whether the
  hold should end only once the machine has charged above the low line
  is a question to the owner (the weaksupply report); nothing damps it
  until he answers.
- Reversal is one function, `Source::drains`, and its tests.
