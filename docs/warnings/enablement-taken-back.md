# enablement-taken-back

**A unit a program action enabled is left as its module decides.** ·
Category: the run · Kind: [information](README.md#four-kinds) -- said as a
note, never acknowledged: it says what the build did, and warns of nothing.

## What it says

A program the build ran for an action laid a link that starts a unit -- in
a `.wants`, `.requires` or `.upholds` directory --, names it again as an
alias, or masks it, beside the system's units. The link is taken back:

```text
note[enablement-taken-back]: /etc/systemd/system/multi-user.target.wants/example.service starts, names or masks example.service: taken back, as a service runs only as its module enables it (Q-398)
```

## Why it is said

A service runs only as its module enables it (Q-398): enabling a unit is a
decision of the configuration, which a module's typed declaration makes,
never a side effect of a program run in the build (decision 0326 point
14). The unit file itself is lifted as a unit, which the module that runs
it enables.

## What to do

Nothing, unless the unit is meant to run: then enable it as its module
does, by the configuration.
