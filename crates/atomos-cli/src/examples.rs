// SPDX-License-Identifier: Apache-2.0

//! The examples of every command people run (STD-DOC-10): declared once,
//! here, by the command's words, and derived everywhere a command is
//! described -- its `--help`, where [`attached`] puts them after the
//! options, and its page of the manual's command reference, which `cargo
//! xtask build manual` renders from the grammar. Each is a command line as
//! a person types it in the directory of a project made by `atomos init` --
//! the manual's first project, `first-image` -- with what it does in one
//! sentence.
//!
//! `tests/examples.rs` holds the table to the grammar, both ways: every
//! command people see -- a group of commands as well as each command in it
//! -- has an example, and every example's words are a command people see;
//! every example's line is parsed by the grammar to that command, or a
//! group's to a command in it, each value by its parser; and every example
//! that works on the project alone is run, in a project made as a reader
//! makes one (decision 0072) -- one that makes or changes the project in
//! the order a person runs them, what it asks answered on its standard
//! input ([`Runs::InOrder`]). One that builds, boots, writes a disk, reaches
//! another machine, needs what a reader's project does not hold yet or asks
//! the person at the terminal to vouch says where it runs instead ([`Runs::Elsewhere`]).

use std::fmt::Write as _;

use clap::Command;

/// One example of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Example {
    /// What it does, a sentence.
    pub does: &'static str,
    /// The command line, as a person types it in the project's directory.
    pub line: &'static str,
    /// Where it runs as a test.
    pub runs: Runs,
}

/// Where an example runs as a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// In the directory of a project made as a reader of the manual makes
    /// one: it reads only what the project holds.
    InTheProject,
    /// As [`Runs::InTheProject`], in the order a person runs them, what it
    /// asks -- a passphrase, a secret, a confirmation -- answered on its standard
    /// input, as a script answers it: it makes the project, or changes it,
    /// its administrators or its vault.
    InOrder,
    /// Not in stage 2, and why: it builds, boots, writes a disk, reaches
    /// another machine, needs what a reader's project does not hold yet or
    /// asks the person at a terminal to vouch. Its line is parsed; roadmap
    /// M0.173 runs it where it can run.
    Elsewhere(&'static str),
}

/// Why an example that builds an image is not run in stage 2.
const BUILDS: &str = "it builds an image";

/// Why an example that writes or reads a machine's disk is not run.
const DISKS: &str = "it writes or reads a machine's disks";

/// Why an example that reaches another machine or the network is not run.
const REACHES: &str = "it reaches another machine or the network";

/// Why an example that asks the person at a terminal to vouch is not
/// run: a terminal's answer, never standard input's.
const ATTENDED: &str = "it asks the person at a terminal to vouch, which no script answers";

/// Why an example that needs what the project's builds made is not run.
const AFTER_BUILDS: &str =
    "it needs what a build made: its record, the SSH host authority, a key the project derives";

/// Why an example that boots the image a build of the machine made is not
/// run: `atomos test`'s of an image.
const BUILT_IMAGE: &str = "it boots the image a build of the machine made";

/// Why an example that works on a machine's own hardware, or on what an
/// installed machine wrote, is not run.
const MACHINE: &str = "it works on the hardware it runs on, or on what an installed machine wrote";

/// Why an example that reads what a run of `atomos test` recorded is not
/// run.
const RECORDED: &str = "it needs the coverage record a run of `atomos test` wrote";

/// Why an example that needs a bill of materials a build wrote is run
/// elsewhere.
const BILLED: &str = "it needs the bill of materials a build of the image wrote";

/// Why an example that restores a machine's pools is not run.
const BACKED_UP: &str = "it needs a machine whose pools a hub backs up";

/// Why an example that compares the project with another is not run.
const BASELINE: &str = "it needs a second project to compare with, a checkout of an earlier state";

/// Why an example that reads a machine's settings file is not run.
const SETTINGS: &str = "it reads a machine's settings file, which a person writes for its wiring";

/// Why an example that works on a machine added after `atomos init` is not
/// run.
const ADDED: &str = "it needs a machine added to the project after `atomos init` made its keys";

/// Why an example that confirms acts past a limit of the velocity brake is
/// not run.
const EXCEEDED: &str = "it needs an act a machine did past a limit of the velocity brake";

/// Why an example that confirms a use of the recovery key is not run.
const RECOVERED: &str = "it needs an administrator the project's recovery key admitted";

/// Why an example that admits a machine is not run: its identity is read
/// off its TPM, or is a foreign device's key.
const IDENTITY: &str = "it needs a machine's public identity, read off its TPM, or a WireGuard key";

/// Why an example that admits a second administrator, or acts on one, is
/// not run: the reader's project writes no plane, and a project without
/// one has one administrator (D-20261229-2152-16).
const SECOND: &str =
    "it needs a second administrator, whom only a project with a Management Plane admits";

/// Why an example that decides an admitted machine's standing is not run.
const ADMITTED: &str = "it needs a machine the project's admission register admits";
/// Why an example that reads the project ledger is not run: a reader's
/// project keeps none until `atomos admin` writes its entries.
const LEDGER: &str = "it reads the project ledger, which no command writes yet (roadmap M9.43)";

/// Why an example that hands a key to the person's SSH agent is not run.
const AGENT: &str = "it hands a key to the SSH agent of the person's session, which asks them";

/// Why an example that lets a device into a network over `WireGuard` is not
/// run: a reader's first project has no network the internet reaches.
const TUNNELLED: &str =
    "it needs a network a machine of the project provides where the internet reaches it";

/// Why `atomos vpn remove`'s examples run elsewhere.
const LET_IN: &str = "it needs a device a network of the project lets in";

/// Every command's examples, by the command's words.
pub const EXAMPLES: &[(&str, &[Example])] = &[
    (
        "atomos",
        &[
            Example {
                does: "Make a project in this directory, for one person.",
                line: "atomos init --mail you@example.org --people 1 --organisation \"Example Workshop\" --title \"My first atomos image\"",
                runs: Runs::InOrder,
            },
            Example {
                does: "Check every machine of the project in this directory.",
                line: "atomos validate",
                runs: Runs::InTheProject,
            },
            Example {
                does: "Build the image of the project's one machine.",
                line: "atomos build",
                runs: Runs::Elsewhere(BUILDS),
            },
        ],
    ),
    (
        "atomos admin",
        &[Example {
            does: "List the project's administrators and their rights.",
            line: "atomos admin list",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos admin add",
        &[Example {
            does: "Admit bert by the public key they sent you, held to the fingerprint they \
                   read to you, to read the diagnostics of every machine.",
            line: "atomos admin add bert --right diagnostics --mail bert@example.org --key \
                   \"ssh-ed25519 \
                   AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk\" \
                   --fingerprint SHA256:08lqAB+AvvpQgj1Y+zzYkfiN9L8mrn/GOW6d5mvArj8",
            runs: Runs::Elsewhere(SECOND),
        }],
    ),
    (
        "atomos admin confirm",
        &[
            Example {
                does: "Confirm that the recovery key admitted bert, saying why.",
                line: "atomos admin confirm bert --because \"anna's laptop was stolen\"",
                runs: Runs::Elsewhere(RECOVERED),
            },
            Example {
                does: "Confirm the acts a machine did past a limit of the velocity brake, \
                       saying what was found.",
                line: "atomos admin confirm --statement \
                       9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 \
                       --because \"the second site's twelve machines, planned\"",
                runs: Runs::Elsewhere(EXCEEDED),
            },
        ],
    ),
    (
        "atomos admin init",
        &[Example {
            does: "Ask to be an administrator of the project, under your name and mail: an \
                   administrator admits you.",
            line: "atomos admin init anna --mail anna@example.org",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos admin list",
        &[Example {
            does: "List the project's administrators and their rights.",
            line: "atomos admin list",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos admin remove",
        &[Example {
            does: "Take bert off the project's administrators.",
            line: "atomos admin remove bert",
            runs: Runs::Elsewhere(SECOND),
        }],
    ),
    (
        "atomos admin set",
        &[Example {
            does: "Give bert every right.",
            line: "atomos admin set bert --right full",
            runs: Runs::Elsewhere(SECOND),
        }],
    ),
    (
        "atomos approve",
        &[Example {
            does: "Approve the acts a statement names, saying why.",
            line: "atomos approve 152d42e2307544fcfac85b7c0a037b0e7ee37f30ac1b4598014797ce447f2aff \
                   --because \"bert joins the team\"",
            runs: Runs::Elsewhere(ATTENDED),
        }],
    ),
    (
        "atomos brake",
        &[Example {
            does: "Show each machine's count of what was published, and what is past a limit.",
            line: "atomos brake show",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos brake show",
        &[Example {
            does: "Show each machine's count of what was published, and what is past a limit.",
            line: "atomos brake show",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos build",
        &[
            Example {
                does: "Build the image of the project's one machine, in its directory.",
                line: "atomos build",
                runs: Runs::Elsewhere(BUILDS),
            },
            Example {
                does: "Build it into a file of your choice.",
                line: "atomos build first-image.atomos.yaml --output first-image.efi",
                runs: Runs::Elsewhere(BUILDS),
            },
        ],
    ),
    (
        "atomos cache",
        &[Example {
            does: "Show what the build machine's cache holds.",
            line: "atomos cache show",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos cache clean",
        &[Example {
            does: "Empty the build machine's cache.",
            line: "atomos cache clean",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos cache keep",
        &[Example {
            does: "Keep what a record moved elsewhere was built from.",
            line: "atomos cache keep archive/first-image.manifest.json",
            runs: Runs::Elsewhere(AFTER_BUILDS),
        }],
    ),
    (
        "atomos cache prune",
        &[
            Example {
                does: "Prune the cache now, keeping at most 20 GiB.",
                line: "atomos cache prune --cache-size 20GiB",
                runs: Runs::InTheProject,
            },
            Example {
                does: "Say what pruning it would take, and take nothing.",
                line: "atomos cache prune --dry-run",
                runs: Runs::InTheProject,
            },
        ],
    ),
    (
        "atomos cache show",
        &[Example {
            does: "Show what the cache holds, and what the next pruning takes.",
            line: "atomos cache show",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos completion",
        &[Example {
            does: "Print what bash needs to complete atomos's commands.",
            line: "atomos completion bash",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos coverage",
        &[Example {
            does: "Show how much of each machine's declared surface the project's tests reach.",
            line: "atomos coverage show",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos coverage show",
        &[
            Example {
                does: "Show how much of each machine's declared surface the project's tests reach.",
                line: "atomos coverage show",
                runs: Runs::InTheProject,
            },
            Example {
                does: "Show it for one machine, with the ports a test run saw connected.",
                line: "atomos coverage show -m first-image --record coverage.json",
                runs: Runs::Elsewhere(RECORDED),
            },
        ],
    ),
    (
        "atomos device",
        &[Example {
            does: "Admit the machine first-image by its TPM's endorsement key.",
            line: "atomos device admit first-image --identity first-image.ek.pub",
            runs: Runs::Elsewhere(IDENTITY),
        }],
    ),
    (
        "atomos device admit",
        &[
            Example {
                does: "Admit the machine first-image by its TPM's endorsement key.",
                line: "atomos device admit first-image --identity first-image.ek.pub",
                runs: Runs::Elsewhere(IDENTITY),
            },
            Example {
                does: "Admit a phone atomos does not build by its WireGuard key, at the site home.",
                line: "atomos device admit phone --identity phone.wg.pub --subject foreign --site home",
                runs: Runs::Elsewhere(IDENTITY),
            },
        ],
    ),
    (
        "atomos device lift",
        &[Example {
            does: "End the revocation of the machine first-image.",
            line: "atomos device lift first-image",
            runs: Runs::Elsewhere(ADMITTED),
        }],
    ),
    (
        "atomos device lock",
        &[
            Example {
                does: "Lock the machine first-image: nothing is pushed to it until it is unlocked.",
                line: "atomos device lock first-image",
                runs: Runs::Elsewhere(ADMITTED),
            },
            Example {
                does: "Rehearse the lock: judged by the register's rule as your key would sign \
                       it, and nothing asked, signed or written.",
                line: "atomos device lock first-image --dry-run",
                runs: Runs::Elsewhere(ADMITTED),
            },
        ],
    ),
    (
        "atomos device revoke",
        &[Example {
            does: "Revoke the admission of the machine first-image, until it is lifted.",
            line: "atomos device revoke first-image",
            runs: Runs::Elsewhere(ADMITTED),
        }],
    ),
    (
        "atomos device unlock",
        &[Example {
            does: "End the lock of the machine first-image.",
            line: "atomos device unlock first-image",
            runs: Runs::Elsewhere(ADMITTED),
        }],
    ),
    (
        "atomos device wipe",
        &[Example {
            does: "Log the order to wipe the locked machine first-image.",
            line: "atomos device wipe first-image",
            runs: Runs::Elsewhere(ADMITTED),
        }],
    ),
    (
        "atomos diff",
        &[Example {
            does: "Show what the project changes in each image against the checkout of \
                   its last release in ../released.",
            line: "atomos diff --baseline ../released",
            runs: Runs::Elsewhere(BASELINE),
        }],
    ),
    (
        "atomos dns",
        &[Example {
            does: "Say why the machine's resolver answers a name as it does.",
            line: "atomos dns why www.example.com first-image.atomos.yaml",
            runs: Runs::Elsewhere(REACHES),
        }],
    ),
    (
        "atomos dns why",
        &[Example {
            does: "Say why the machine's resolver answers a name as it does.",
            line: "atomos dns why www.example.com first-image.atomos.yaml",
            runs: Runs::Elsewhere(REACHES),
        }],
    ),
    (
        "atomos doc",
        &[Example {
            does: "Write the project's release document's model, as canonical JSON.",
            line: "atomos doc show",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos doc show",
        &[
            Example {
                does: "Write the project's release document's model, as canonical JSON.",
                line: "atomos doc show",
                runs: Runs::InTheProject,
            },
            Example {
                does: "Write it with the image's software inventory, from the bill its build wrote.",
                line: "atomos doc show --bill first-image.cdx.json",
                runs: Runs::Elsewhere(BILLED),
            },
        ],
    ),
    (
        "atomos doctor",
        &[Example {
            does: "Hold this machine's hardware to what an image needs.",
            line: "atomos doctor --image first-image.efi",
            runs: Runs::Elsewhere(MACHINE),
        }],
    ),
    (
        "atomos init",
        &[Example {
            does: "Make a project in this directory, for one person.",
            line: "atomos init --mail you@example.org --people 1 --organisation \"Example Workshop\" --title \"My first atomos image\"",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos install",
        &[Example {
            does: "Install the machine first-image onto the disk its settings name.",
            line: "atomos install first-image.atomos.yaml --settings first-image.settings.yaml",
            runs: Runs::Elsewhere(DISKS),
        }],
    ),
    (
        "atomos installer",
        &[Example {
            does: "Write the project's installer medium onto a stick.",
            line: "atomos installer write /dev/sdb --settings gw01=gw01.yaml",
            runs: Runs::Elsewhere(DISKS),
        }],
    ),
    (
        "atomos installer write",
        &[Example {
            does: "Write the project's installer medium onto a stick.",
            line: "atomos installer write /dev/sdb --settings gw01=gw01.yaml",
            runs: Runs::Elsewhere(DISKS),
        }],
    ),
    (
        "atomos journal",
        &[
            Example {
                does: "Say what can be verified of the machine's journal and the ledger.",
                line: "atomos journal verify first-image.atomos.yaml",
                runs: Runs::Elsewhere(MACHINE),
            },
            Example {
                does: "Verify the project ledger against the project's admission register.",
                line: "atomos journal verify",
                runs: Runs::Elsewhere(LEDGER),
            },
        ],
    ),
    (
        "atomos journal verify",
        &[
            Example {
                does: "Say what can be verified of the machine's journal and the ledger.",
                line: "atomos journal verify first-image.atomos.yaml",
                runs: Runs::Elsewhere(MACHINE),
            },
            Example {
                does: "Verify the project ledger against the project's admission register.",
                line: "atomos journal verify",
                runs: Runs::Elsewhere(LEDGER),
            },
        ],
    ),
    (
        "atomos key",
        &[Example {
            does: "Make the project's recovery key anew and write it to a file.",
            line: "atomos key rotate recovery --recovery-key-file ../recovery.txt",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos key create",
        &[Example {
            does: "Make the PCR policy keys of router, a machine added after the project \
                   was made.",
            line: "atomos key create pcr-policy --machine router",
            runs: Runs::Elsewhere(ADDED),
        }],
    ),
    (
        "atomos key retire",
        &[Example {
            does: "Delete your administrator key from before its last rotation.",
            line: "atomos key retire administrator",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos key rotate",
        &[
            Example {
                does: "Make your administrator key anew before it expires.",
                line: "atomos key rotate administrator",
                runs: Runs::InOrder,
            },
            Example {
                does: "Make the project's recovery key anew and write it to a file.",
                line: "atomos key rotate recovery --recovery-key-file ../recovery.txt",
                runs: Runs::InOrder,
            },
            Example {
                does: "Make the project's CA root anew, and say which machines to build again.",
                line: "atomos key rotate ca-root",
                runs: Runs::Elsewhere(AFTER_BUILDS),
            },
        ],
    ),
    (
        "atomos ledger",
        &[Example {
            does: "List every act of the project ledger, who signed it and when.",
            line: "atomos ledger list --project first-image.atomos.yaml",
            runs: Runs::Elsewhere(LEDGER),
        }],
    ),
    (
        "atomos ledger list",
        &[Example {
            does: "List every act of the project ledger, who signed it and when.",
            line: "atomos ledger list --project first-image.atomos.yaml",
            runs: Runs::Elsewhere(LEDGER),
        }],
    ),
    (
        "atomos lock",
        &[Example {
            does: "Raise the project's lock list to Debian's archive as it is now.",
            line: "atomos lock update",
            runs: Runs::Elsewhere(REACHES),
        }],
    ),
    (
        "atomos lock update",
        &[Example {
            does: "Raise the project's lock list to Debian's archive as it is now.",
            line: "atomos lock update",
            runs: Runs::Elsewhere(REACHES),
        }],
    ),
    (
        "atomos module",
        &[Example {
            does: "List every module, in the order their steps run, with what each needs.",
            line: "atomos module list",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos module list",
        &[Example {
            does: "List every module, in the order their steps run, with what each needs.",
            line: "atomos module list",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos module show",
        &[Example {
            does: "Show one module: its level, what it needs, and which modules need it.",
            line: "atomos module show networkmanager",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos protection",
        &[Example {
            does: "Show each machine's protection matrix, per network and flow class.",
            line: "atomos protection show",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos protection show",
        &[
            Example {
                does: "Show each machine's protection matrix, per network and flow class.",
                line: "atomos protection show",
                runs: Runs::InTheProject,
            },
            Example {
                does: "Show it for one machine.",
                line: "atomos protection show -m first-image",
                runs: Runs::InTheProject,
            },
        ],
    ),
    (
        "atomos publish",
        &[Example {
            does: "Push a finished build to the machine at its address.",
            line: "atomos publish first-image.atomos.yaml --image first-image.efi \
                   --at first-image.example.com",
            runs: Runs::Elsewhere(REACHES),
        }],
    ),
    (
        "atomos restore",
        &[Example {
            does: "Order the restore of the machine's pools as the hub's snapshots of that \
                   moment, in UTC, hold them.",
            line: "atomos restore first-image.atomos.yaml --at 20261221T030000Z",
            runs: Runs::Elsewhere(BACKED_UP),
        }],
    ),
    (
        "atomos scan",
        &[Example {
            does: "Scan an image's bill of materials for known vulnerabilities.",
            line: "atomos scan --bill-of-materials first-image.cdx.json",
            runs: Runs::Elsewhere(REACHES),
        }],
    ),
    (
        "atomos ssh",
        &[Example {
            does: "Trust the project's machines from this computer, by their certificates.",
            line: "atomos ssh trust",
            runs: Runs::Elsewhere(AFTER_BUILDS),
        }],
    ),
    (
        "atomos ssh add",
        &[Example {
            does: "Hand your SSH login key to your SSH agent for eight hours, asked before each \
                   use and for the project's machines alone.",
            line: "atomos ssh add",
            runs: Runs::Elsewhere(AGENT),
        }],
    ),
    (
        "atomos ssh admit",
        &[Example {
            does: "Record the host key of the machine first-image, vouched for by the \
                   fingerprint its console says.",
            line: "atomos ssh admit first-image --key \"ssh-ed25519 \
                   AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp\" --fingerprint \
                   SHA256:ffwZ+Cf9gOyestVVF5z1r9GZPmehemGDY6vuk5tcBp4",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos ssh revoke",
        &[Example {
            does: "Revoke the recorded host key of the machine first-image.",
            line: "atomos ssh revoke first-image",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos ssh trust",
        &[Example {
            does: "Trust the project's machines from this computer, by their certificates.",
            line: "atomos ssh trust",
            runs: Runs::Elsewhere(AFTER_BUILDS),
        }],
    ),
    (
        "atomos test",
        &[
            Example {
                does: "Boot the image a build of the machine first-image made in a virtual \
                       machine, under Secure Boot by its project's keys, and run its claims.",
                line: "atomos test first-image.efi --keys atomos.project.keys/first-image",
                runs: Runs::Elsewhere(BUILT_IMAGE),
            },
            Example {
                does: "Build the machine first-image from its configuration, boot it in a \
                       virtual machine and run its claims.",
                line: "atomos test first-image.atomos.yaml",
                runs: Runs::Elsewhere(BUILDS),
            },
        ],
    ),
    (
        "atomos validate",
        &[
            Example {
                does: "Check every machine of the project in this directory.",
                line: "atomos validate",
                runs: Runs::InTheProject,
            },
            Example {
                does: "Check one machine, and list the steps a build would take.",
                line: "atomos validate first-image.atomos.yaml --plan",
                runs: Runs::InTheProject,
            },
            Example {
                does: "Check a machine's settings file and say what it binds.",
                line: "atomos validate --settings first-image.settings.yaml",
                runs: Runs::Elsewhere(SETTINGS),
            },
        ],
    ),
    (
        "atomos vault",
        &[Example {
            does: "List the names of the secrets the vault holds.",
            line: "atomos vault list",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos vault accept",
        &[Example {
            does: "Say what keeping the vault as it is would keep and let go.",
            line: "atomos vault accept --dry-run",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos vault delete",
        &[Example {
            does: "Delete a secret from the vault.",
            line: "atomos vault delete pppoe-provider",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos vault init",
        &[Example {
            does: "Make the project's vault anew, where it was lost: you vouch for each \
                   administrator's key it is encrypted to.",
            line: "atomos vault init",
            runs: Runs::Elsewhere(ATTENDED),
        }],
    ),
    (
        "atomos vault list",
        &[Example {
            does: "List the names of the secrets the vault holds.",
            line: "atomos vault list",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos vault rename",
        &[Example {
            does: "Give a secret another name.",
            line: "atomos vault rename pppoe-isp pppoe-provider",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos vault restore",
        &[Example {
            does: "Say what of the vault this computer wrote last would come back.",
            line: "atomos vault restore --dry-run",
            runs: Runs::InTheProject,
        }],
    ),
    (
        "atomos vault set",
        &[
            Example {
                does: "Put a secret in the vault, read from standard input after the \
                       passphrase.",
                line: "atomos vault set pppoe-isp --file -",
                runs: Runs::InOrder,
            },
            Example {
                does: "Put a random secret of 48 letters and digits in the vault.",
                line: "atomos vault set database-password --generate --length 48",
                runs: Runs::InOrder,
            },
        ],
    ),
    (
        "atomos vault show",
        &[Example {
            does: "Print a secret on this terminal, whose scrollback keeps it.",
            line: "atomos vault show pppoe-isp --reveal",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos vault verify",
        &[Example {
            does: "Open the vault and every secret in it, and say whether each opens.",
            line: "atomos vault verify",
            runs: Runs::InOrder,
        }],
    ),
    (
        "atomos vpn",
        &[Example {
            does: "Let a phone into the network office by the key it made, its preshared \
                   key made and shown once.",
            line: "atomos vpn add phone --network office --address 192.168.10.40 --key \
                   A/XkExx6MBEb8xo1qz06XPX6fpOQPIY9wPIPjPEHXwM=",
            runs: Runs::Elsewhere(TUNNELLED),
        }],
    ),
    (
        "atomos vpn add",
        &[
            Example {
                does: "Let a phone into the network office by the key it made, its preshared \
                       key made and shown once.",
                line: "atomos vpn add phone --network office --address 192.168.10.40 --key \
                       A/XkExx6MBEb8xo1qz06XPX6fpOQPIY9wPIPjPEHXwM=",
                runs: Runs::Elsewhere(TUNNELLED),
            },
            Example {
                does: "Let a laptop into the network office, its pair made here and its \
                       configuration shown once as a QR code and as text.",
                line: "atomos vpn add laptop --network office --address 192.168.10.41 --tunnel \
                       full",
                runs: Runs::Elsewhere(TUNNELLED),
            },
        ],
    ),
    (
        "atomos vpn remove",
        &[
            Example {
                does: "Say what taking the phone out would take out of the project's file and \
                       vault, and take nothing out.",
                line: "atomos vpn remove phone --network office --dry-run",
                runs: Runs::Elsewhere(LET_IN),
            },
            Example {
                does: "Take the phone out: its key out of the project's file, its preshared key \
                       out of the vault.",
                line: "atomos vpn remove phone --network office",
                runs: Runs::Elsewhere(LET_IN),
            },
        ],
    ),
];

/// The examples of the command `words` names, from the top: none for one
/// that has none.
#[must_use]
pub fn of(words: &[String]) -> &'static [Example] {
    let named = words.join(" ");
    EXAMPLES
        .iter()
        .find(|(command, _)| *command == named)
        .map_or(&[], |&(_, examples)| examples)
}

/// `examples` as a command's help says them, after its options.
#[must_use]
pub fn said(examples: &[Example]) -> String {
    let mut text = String::from("Examples:\n");
    for example in examples {
        let _ = writeln!(text, "  {}\n    $ {}", example.does, example.line);
    }
    text
}

/// `command`, the top of the grammar, with every command's examples after
/// its options in its `--help`.
#[must_use]
pub fn attached(command: Command) -> Command {
    attached_under(command, &[])
}

/// `command`, whose words from the top are `above` and its own name, and
/// every command beneath it, each with its examples.
fn attached_under(command: Command, above: &[String]) -> Command {
    let mut words = above.to_vec();
    words.push(command.get_name().to_owned());
    let names: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    let mut command = names.iter().fold(command, |command, name| {
        command.mut_subcommand(name, |sub| attached_under(sub, &words))
    });
    let examples = of(&words);
    if !examples.is_empty() {
        command = command.after_long_help(said(examples));
    }
    command
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// Verifies: REQ-CLI-295. Technique: partition. Oracle: specification.
    ///
    /// The help's examples of `atomos test` name a file a build makes --
    /// the image, its UKI -- and the configuration it is built from, each
    /// of the project a reader of the manual makes (the example named
    /// `first-image.qcow2`, which no build makes: realuse-r17-4): the
    /// examples' operands read against the files of the build of the
    /// manual's first listing's one machine, as the build names them
    /// (`placing::Named`) for the machine its project and file declare.
    #[test]
    fn a_test_s_examples_name_the_image_a_build_makes_and_its_configuration() {
        let listing = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../manual/listings/get-started/first-image");
        let file = listing.join(atomos_config::project::FILE);
        let source = std::fs::read_to_string(&file).expect("the listing's project");
        let (project, _) =
            crate::reading::project_read(&file, &file.display().to_string(), &source)
                .expect("its project reads");
        let [machine] = <&[_; 1]>::try_from(project.machines.as_slice())
            .expect("the first listing's project has one machine");
        let configuration = machine.file();
        let config = atomos_config::recommended::alone(
            &configuration,
            machine.name.value.as_reference(),
            &std::fs::read_to_string(listing.join(&configuration)).expect("its machine's file"),
        )
        .expect("its machine reads");
        let built = crate::placing::Named::new(None, &config);
        let operands: Vec<PathBuf> = super::of(&["atomos".to_owned(), "test".to_owned()])
            .iter()
            .map(|example| {
                let words: Vec<&str> = example.line.split_whitespace().collect();
                assert_eq!(words[..2], ["atomos", "test"], "{}", example.line);
                PathBuf::from(words[2])
            })
            .collect();
        assert_eq!(operands, [built.uki(), PathBuf::from(configuration)]);
        // The image's keys, as a build lays them out.
        let keys = format!(
            "--keys {}/{}",
            crate::material::beside(Path::new(atomos_config::project::FILE)).display(),
            machine.name.value
        );
        assert!(
            super::of(&["atomos".to_owned(), "test".to_owned()])[0]
                .line
                .ends_with(&keys),
            "{keys}"
        );
    }

    /// Verifies: REQ-CLI-295. Technique: partition, the examples run
    /// elsewhere because they need what a build made. Oracle: the review's
    /// finding (testbuiltimage review 2, finding 5) -- only `atomos test`'s
    /// example of an image says it needs the image, by a reason of its own;
    /// the reason the other examples share names what they need, and no
    /// image they do not.
    #[test]
    fn only_a_test_s_example_of_an_image_says_it_needs_one() {
        let mut theirs = 0;
        for (command, examples) in super::EXAMPLES {
            for example in *examples {
                let super::Runs::Elsewhere(why) = example.runs else {
                    continue;
                };
                if why == super::BUILT_IMAGE {
                    assert_eq!(*command, "atomos test", "{}", example.line);
                    assert!(example.line.contains(".efi"), "{}", example.line);
                } else if why == super::AFTER_BUILDS {
                    theirs += 1;
                    assert!(!why.contains("image"), "{command}: {why}");
                }
            }
        }
        assert_eq!(theirs, 4, "the examples that share AFTER_BUILDS");
    }
}
