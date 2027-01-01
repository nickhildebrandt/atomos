# printers-not-routed

**The router lets nothing through to the print service's devices yet.** ·
Category: configuration sense · Kind: [operational](README.md#four-kinds)
-- said at every build, never acknowledged.

## What it says

This machine provides the print service of its site: it names its
devices (`hardcopy_devices`), each in a network of the project this
machine is not on, which it reaches through the router. It is said once
for the machine, naming every device and the networks they lie in.

## Why it warns

The print service reaches its devices through the router, whose rules
are then their single path (D-20261224-1433), and the router forwards
from this machine to the devices' networks nothing yet: the rule that
lets the print service through to its devices, on tcp/631 alone, derived
from the same reach its own unit and firewall are held to
([printing](../modules/printing.md)), is roadmap M12.103's, not built. The
build says the routes it derives among its decisions -- the devices'
network routed from nobody -- and until the rule is built no job reaches
a device.

## What to do

Nothing in the configuration answers it. Once the router's rule is built,
this warning goes.
