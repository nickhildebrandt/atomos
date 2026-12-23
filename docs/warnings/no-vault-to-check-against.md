# no-vault-to-check-against

**The secrets' names are checked against no vault.** · Category: the run ·
Kind: [information](README.md#four-kinds) -- said as a note, never
acknowledged: it says what the command could not compare, and warns of
nothing.

## What it says

The configuration refers to secrets by name, and there is no vault beside
the project's file to compare those names with. `atomos validate` and
`atomos build` say it once, after the summary -- whose `Secrets` row says
how many are named and where the vault would be -- naming the command
that makes one:

```text
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; `atomos vault init examples/office/atomos.project.yaml` makes one
```

## Why it is said

Where the project has a vault, its entries' names are read without its
passphrase, and each name the configuration refers to is compared with
them: a reference to a secret the vault does not hold is found when the
configuration is read. Where it has none, that comparison is not made.
That is the ordinary state of a project just begun, not a fault of the
configuration, so it is a note and stops nothing.

## What to do

Make the project's vault, `atomos vault init <project file>`, once its
secrets are to be kept; until then, nothing.
