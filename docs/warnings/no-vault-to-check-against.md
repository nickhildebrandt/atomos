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
that makes one: `atomos vault init` where the project has an owner to
encrypt it to, and where it lists no administrator yet -- a project checked
out as its files alone, an example among them -- `atomos admin init`, which
admits the first and makes the vault, since `atomos vault init` refuses such
a project:

```text
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; examples/office/atomos.project.yaml lists no administrator yet: `atomos admin init examples/office/atomos.project.yaml <your name> --mail <address>` admits you as its first and makes the vault
```

## Why it is said

Where the project has a vault, its entries' names are read without its
passphrase, and each name the configuration refers to is compared with
them: a reference to a secret the vault does not hold is found when the
configuration is read. Where it has none, that comparison is not made.
That is the ordinary state of a project just begun, not a fault of the
configuration, so it is a note and stops nothing.

## What to do

Make the project's vault once its secrets are to be kept, by the command the
note names: `atomos admin init <project file> <your name> --mail <address>`
where the project lists no administrator yet, which makes the vault with the
first; `atomos vault init <project file>` where it has one. Until then,
nothing.
