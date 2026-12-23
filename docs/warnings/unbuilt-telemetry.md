# unbuilt-telemetry

**The machine does not ship its journal to the project's receiver.** ·
Category: not built yet · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The project names a receiver of its telemetry (`telemetry.to`), and this
machine ships nothing to it: it has no vault, its vault is not opened at
boot, or it is a device of a class.

## Why it is held

A machine proves who it is to the receiver with its own certificate from
the internal CA, which the keyring gives the shipper from the vault it
opens at boot ([`telemetry`](../modules/telemetry.md)); a machine with no
vault has nowhere to keep it. A vault a TPM opens
is not opened until the installer seals it to the machine, and the
installer is not built. A class's devices would share one certificate
between them, and one device stolen would give it away for every other;
what ends that is the device key each machine's TPM makes for itself
(roadmap M18.10). Until then the machine keeps its journal for the
project's `retention.security_evidence` and ships none of it, and a receiver that hears from
every machine but this one is a decision made silently unless it is said.

## What to do

Acknowledge it, and read the machine's journal on the machine meanwhile --
or give the machine a vault opened at boot by its passphrase or its
hypervisor, which gives the shipper its certificate.
