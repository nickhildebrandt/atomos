# 0363 -- The scheduled PPPoE renewal's moment: the window's last occurrence before the guard, and a deadline a session outlives forgotten

**Date:** 2026-12-25 · **Status:** accepted -- by the coordinator,
2026-12-25, on the review of pppoerenewal1, as built, and recorded under
Q-588 -- within Q-588 as the owner answered it (2026-12-20 19:55,
D-20261220-1955) and the coordinator's Q1, Q2 and Q4 of that evening ·
**Reads:** research `pppoe-experience.md` section 4.2 ·
**Requirements:** REQ-NET-801 to REQ-NET-808

## What is decided

1. **A session is renewed in the window's last occurrence before the
   latest moment, in that occurrence's last quarter of an hour**, at its
   first minute with no media flow, no sustained transfer and no veto. The
   latest moment is the deadline less 30 minutes (Q4), at which the session
   is renewed whatever runs; where no occurrence lies before it, the
   renewal comes at the first quiet minute from the last quarter of an
   hour of least learnt cost. A deadline shorter than an hour is not
   renewed before: every session would be renewed within minutes of its
   start, which the provider's own cut does no worse.
2. **A deadline a session outlives is forgotten**: a session that carries
   IP past the deadline and 15 minutes without its provider's ending, and
   every deadline of 48 hours or less once a session is 48 hours old
   without one. With no deadline, no renewal (Q3).
3. **What a line learnt belongs to its account**: the kept file names the
   account by the SHA-256 of its name, and a line on another account
   learns anew.
4. **Three endings at like ages teach a deadline** (the coordinator,
   2026-12-25): three of the provider's endings in a row of sessions that
   carried IP, their ages within 15 minutes of each other, make the
   youngest the line's deadline; an ending at another age between them
   ends the row. Endings that teach a deadline younger, by more than 15
   minutes, than the one RFC 1570's Time-Remaining said replace it.
5. **One renewal a month is left out, to see the cut** (the coordinator,
   2026-12-25): once 30 days have passed since the provider's cut was
   last seen at the deadline, or the deadline was learnt, a session is not
   renewed. The cut at the deadline shows the deadline holds, and renewing
   goes on; a cut that does not come is a session that outlives the
   deadline -- by 2., the deadline is forgotten, renewing ends on the line,
   and that is said.

## Why

**1.** The research says "the first moment inside the window, before D - 30
min". Read literally, a session renewed in the window -- whose deadline is
then a day away -- has the rest of that very occurrence as its first
moment, and would be renewed again at once. Read as "the next day's
window", it cannot be met where the deadline is a day (O2, 1&1, EWE,
NetCologne): a session renewed at 03:10 has its latest moment at 02:40 the
next day, before that day's window opens, and each renewal must come at
least 30 minutes earlier on the clock than the one before, until it drifts
out of the window. The last occurrence before the latest moment keeps every
session as long as its deadline allows, and so renews a line as rarely as
it can be (the owner's Q3: no renewal that is not needed); where the next
day's window lies past the guard, the occurrence the session began in is
the last, and the line is renewed again at its end -- with a daily deadline
and a window of two hours, four renewals in three days, every one of them
in the window. The last quarter of an hour, not the last minute, leaves a
call room to end before the renewal falls back to the least cost.

**What the shrunk window costs.** A renewal is tried in the occurrence's
last quarter of an hour alone, not in all of its two hours: a call, a
sustained transfer or a veto that fills that quarter sends the renewal out
of the window -- to the quarter of least learnt cost before the latest
moment, and where that too is busy, to the latest moment itself, whatever
runs then. With the first window, 03:00-05:00, a backup that runs from
04:30 to 05:15 moves every renewal out of the window, though 03:00-04:30
was free. The quarters of least cost are learnt from the same week, so the
renewal still comes when the line is quiet as a rule; and the latest moment
is never later than the provider's own cut less 30 minutes, which is what
the line would have had without atomos. Trying from the occurrence's start
instead would renew a daily line earlier each day until it left the window
(above); the quarter is the price of a window that holds.

**2.** A session that lives past its deadline is the evidence that
refutes it, and the 48 hours are the research's "2 x 24 h without a
provider ending". That evidence comes only where no renewal came first: on
a line that is not renewed (`never`, not ready, a pair's other member, a
fixed cut, a session left out by 5.) and before a deadline's first
renewal. A longer deadline -- the 31 days the Austrian regulator sets for
A1 -- is kept past 48 hours: that line has a forced disconnect, which Q3
names, and its renewal is what the research's table says helps it.

**3.** A deadline is a property of a contract. A configuration that gives a
line another account would otherwise renew it by the old provider's
deadline, which, by 2., nothing would ever refute.

**4. and 5.** Once a line is renewed before its deadline, the provider's
own cut is never seen again, and nothing in the line's behaviour refutes
the deadline: two maintenance PADTs at a similar age (5 h and 5 h 10 min)
on a line without a forced disconnect (Telekom) would have it renewed for
good, against Q3, and so would a provider that stops cutting. A third
ending at a like age makes a coincidence of maintenance far less likely
than two; the session a month left to the provider's cut refutes what the
endings could not, at the price of one unmanaged cut a month -- at the
provider's own moment, the one the line would have had every day without
atomos. A concentrator's Time-Remaining is a statement, the cuts are the
line's behaviour, which Q-588 puts first.

## Not decided here

- The transaction, the hold and the claims: part 2, the brief
  pppoerenewal.
