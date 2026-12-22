# ssh-host-certificate-ending

**A machine's SSH host certificate ends within two months, or it ships
none.** · Category: security · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged. It goes when a build an owner's key
opens the vault for issues the certificate again, and no configuration
decides the day.

## What it says

The machine -- named, with the day its certificate ends and the days left
-- shows an SSH host certificate
([decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md))
that ends within sixty days, or has ended; or its build could not open the
vault and has no certificate of its key to ship. Said by `atomos validate`
of the machine, from the certificate kept beside the project's keys and
without a passphrase, and by `atomos build` of it where the build issues no
new one: once for each machine that lags, as each machine's validation and
build is the risk analysis of that machine (Q-485: "the CLI warns well
before expiry, the risk analysis when devices lag").

## Why it warns

The project's SSH host authority signs only where an owner's key opens the
vault -- never on a machine, never on a build host that updates machines by
itself. A build an owner runs issues a machine's certificate again within
its last sixty days; an automatic security update, built without the vault,
ships the certificate the machine had, and says how long it holds. A
machine updated only so keeps its certificate until its end, and on that day
every client that trusts the project's authority -- the project's other
machines, and every administrator's computer `atomos ssh trust` wrote --
refuses it, as it refuses a machine the project never certified.

## What to do

An owner builds the machine named -- `atomos build <machine>`, with their
key, which opens the vault -- and the image is installed or pushed as every
version is. The build issues the certificate for another year.
