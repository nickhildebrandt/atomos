# 0457 -- One optional AI interface: one server for the Model Context Protocol over the commands, the apps and the desktop, every action declared once

**Date:** 2026-12-31 · **Status:** accepted: the ground is the owner's
order of 2026-12-31 18:16, D-20261231-1818 ("one optional AI interface
serves the whole system ... Every action is declared once and serves menu,
shortcut, command and tool alike. An image without the module carries no
trace of it and spends nothing on it. The toolkit and the desktop are
designed for it from now on"), which replaces D-20261224-1434-6 ("an
interface for AI assistants is looked at after 1.0"); point 4's tree and
point 3's effect the coordinator's rulings of 2026-12-31 19:2x on the
study's Q1 and Q2; N1, N4, N6 to N11, Q3 and Q4 his rulings of 19:5x, of
which N6 and N9 (D-20261231-2118-15 and -2118-18) his D-20261231-2130 of
21:30 overrules: release 1.0 carries the AI interface whole; the rest the
design of the study 00-aiinterface (its third version, after two rounds of
a fresh reader's and an attacker's reviews), taken at the coordinator's
intake of the study the same evening (studyacts1, studyacts2), recorded by
the block aiinterfacerecord; open: N2 and N3, the owner's, asked as ai-1
(points 6 and 7, each marked), and N5 (the benchmark's model and account,
Consequences) · **Paragraphs:** §3, §5, §6b, §10, §12 · **Rows:** M3.415
(this record); the carriers M3.410, M3.411, M3.413, M3.414 and M22.806 to
M22.816, all of 1.0 · **Evidence:** the study's report and its research
(MCP 2026-07-28 read on 2026-12-31; OSWorld, AndroidWorld, Windows
Agent Arena, OSWorld-MCP, UFO2; the attacks and defences of 2024-2026), and
the study 00-aiinterfacelab's measurements (its items 1 to 6), both kept
with the project's coordination records · **Amends:**
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
(point 2's "never leaves the process", design C6 and R59: the tree leaves
an app over a handed socket alone, point 4),
[0409](0409-what-a-window-can-do-a-command-can-do.md) (point 4: an
action's parameter, result and effect, every interactive handler bound to
a declared action; point 2's capture and clipboard for AI clients, N4),
[0285](0285-the-command-line-standard.md) (as 0409 amended it: the verb
vocabulary's effect, six words, a verb's effect the floor),
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md) (§1: the
resource `operate`; N4's own grants),
[0414](0414-one-system-for-testing-measuring-and-debugging.md) (point 12:
the adapter is atomos-mcp, Q3; point 4: a person's session's tree leaves
over a handed socket, and the observation is one interface with the AI
window list, Q4), [0262](0262-apps-contribute-to-the-shell-as-declared-providers.md)
(the commands' point 7, whose ground D-20261224-1434-6 is replaced) ·
**Relates:** [0297](0297-one-protected-dialog-for-every-secret-and-approval.md)
(its form for the four weighty effects, open on ai-1), 0216, 0219, 0303, 0318,
0411, 0418, Q-575, Q-592, REQ-PERM-90, M3.19, M3.160, M3.61 (whose word
"assistant" this record does not use), D-20261227-1627 (amended for AI
clients by N4), D-20261228-0320-3 (N2 and N3 would depart from it),
D-20261226-1638 (stands), D-20261226-1654 (an app's number of its own),
D-20261226-1701, D-20261226-1736

## Context

AI clients work well on a command line and badly on windows and desktops (the
owner). Measured elsewhere: on OSWorld a model given the element tree did about
twice as well as one given pictures alone (GPT-4o 11.36 % against 5.03 %); on
AndroidWorld the tree beat pictures with marks (30.6 % against 25.4 %); typed
functions, where they existed, raised success and more than halved the steps
(UFO2: 16.3 % to 24.5 %, 16.0 to 6.6 steps). A large share of today's agent
failures are timing and state faults of the tool layer ("state transition"
55.5 %, "state representation" 26.3 %, "synchronization" 18.2 % of 335 failures
in 40 agents), and over 75 % of OSWorld's picture-only failures were clicks
beside the target. Other systems add an AI interface beside a toolkit that never
knew of it. atomos writes its toolkit and desktop now; the lab measured what that
gives: a "settled" event wrong 0 times in 1,000 where the usual waits were wrong
75 to 998 times; keyed element identities that never named another element,
where unkeyed ones did 59 times in 59; reads of a window's shown part in
700-900 tokens, below a picture's 1,334; nothing at rest.

The protocol is MCP 2026-07-28: stateless, over standard input and output for a
local server, a server asking its client only inside a result (`input_required`),
typed results. Its tool annotations are hints a client must not trust from an
untrusted server, and a client may answer `input_required` by itself. Prompt
injection is unsolved by any model or filter (adaptive attacks bypassed 12 of 12
tested defences); what holds is architecture: least privilege enforced where the
target is, untrusted text kept out of decisions, and a person's confirmation on
a surface the AI can neither see nor operate, asked rarely enough to be read.

The study asked the coordinator four questions (Q1 to Q4) and put eleven
to the owner (N1 to N11). The coordinator ruled Q1 and Q2 at 19:2x, and N1,
N4, N6 to N11, Q3 and Q4 at 19:5x; N2 and N3 depart from the owner's
D-20261228-0320-3 and are asked of him (ai-1); N5 waits for his word on an
account.

## Decision

1. **One server, one module.** `atomos-mcp` is atomos's one MCP server. It is
   carried by the module `ai_interface` (N8, the coordinator) and nothing
   else, and speaks MCP 2026-07-28 over standard input and output; an older
   revision only for a client the owner names. The workspace's test and debug
   adapter (0414 point 12) is this server serving the workspace's commands,
   its changing tools apart from its reading ones by their effect (Q3, the
   coordinator); 06-agentadapter is withdrawn into it, and no second server
   is built.
2. **Started by its client, ended with it.** A client starts `atomos-mcp` as
   its child; it runs as the client's user, holds no right of its own, opens
   no listening socket, is not dumpable, and ends at the end of its input.
   Nothing of it exists at rest. On a machine without a desktop it serves
   commands alone, and where no subject is (point 6: no desktop session, an
   SSH login) it runs only commands of effect `reads` and refuses every other
   with the reason (the coordinator, 2026-12-31 22:2x: an AI program's own
   identity, D-20261231-2130 and 00-aiclientidentity, may later be the
   subject a lease on a machine without a desktop is bound to); other
   machines of a project are reached through the workstation's `atomos`
   commands or SSH's standard input and output, never by the server opening
   the network.
3. **Three levels, the best first.**
   - **Declared actions.** A command, by its model in `atomos-arguments`
     (`--help --json` for every own program) and its answer (`--json` with the
     schema the model reaches); an app's action, by its declaration in
     `atomos-application`. Each declaration holds its parameter's and result's
     types and its **effect**: `reads`, `changes`, `destroys`, `sends`,
     `grants` or `pays` (Q2, the coordinator: the verb vocabulary's effect,
     derived and kept once). A command's effect is its verb's as a floor,
     raised by its flags and keys (`--force` overwriting, a sync's `--delete`:
     `destroys`); a network destination makes it at least `sends`, with one
     exception: a command that only reads and reaches only the project's own
     plane or machines under the project's own credential stays `reads` (the
     coordinator, D-20261231-2321-4, 2026-12-31 23:2x), while a change carried
     over the network and any destination an operand names stay at least
     `sends`; a change that sets up a later send or run -- a forwarding rule,
     an autostart, a shell's start file, a hook, a key, a proxy, a search
     engine, an AI client's own configuration -- is `grants`. The same holds
     for an app's action: its declared effect is the floor, and the app's
     runtime computes the effect of each call from its arguments by the same
     tables (saving over a shell's start file, a hook or an AI client's
     configuration: `grants`; replacing an existing object: `destroys`; a
     value the app syncs to others: `sends`) and hands that to the permission
     service. Only programs and apps of the image are offered, their models
     and effects read from the image's `/usr`, never through `PATH`. A menu
     entry, a shortcut, a command and a tool are faces of one declaration, and
     every interactive handler of a window is bound to a declared action: a
     handler bound to none does not compile (0409 point 4 as amended).
   - **The element tree.** An app of the own library serves, on a socket
     handed in for one window, that window's elements -- role, name, states,
     value, an identity from the keyed difference with its generation, bounds,
     each collection's total, shown range and item keys -- what changed (from
     the change list of the runtime's own flush, kept only while a reader is
     attached, and bounded), bounded queries (a collection's rows by its model,
     without building them), the acts a person could make, the app's declared
     actions and the event that an act has settled: the Varlink interface
     `org.atomos.View`, read on a development socket by the inspector too.
     Every answer is bounded. An act names its element as it was seen and is
     refused if the element's identity is unkeyed or stale or its role, name,
     value, states or bound action changed since; a toggle is an act "set to",
     never "flip"; windows are named by the compositor's run id and their
     number, and a stale run id is refused. AI acts never move the keyboard
     focus or the selection of the window that has the person's focus: an AI
     client has its own focus, and passes a selection as an action's
     parameter. The identity, the change list and the bounds are the lab's
     findings, which win over every other form (Q1: the lab's findings win):
     a per-node serial and an unkeyed identity were refuted.
   - **The picture.** One window's picture through the compositor's one capture
     path, secrets blacked out, where neither level can say it. **No injected
     input** (N7, the coordinator): as decided for the portals (Q-592,
     REQ-PERM-90: no RemoteDesktop, no InputCapture) and as 0414 refuses a
     compositor input protocol, no invented key or click from the AI
     interface reaches any program (the session road's injector for QEMU test
     sessions, 0414 point 4, is no part of it); a foreign toolkit's window is
     looked at and acted on through commands.
4. **The tree leaves an app only over a handed socket** (Q1, the coordinator,
   amending 0393 point 2, design C6 and R59): the element tree leaves an app
   only to atomos-mcp, over a socket the compositor hands in, only while the
   module is on, never from a protected view (prompt, lock screen, greeter,
   password and secret dialogs); no accessibility bus. Its two conditions: the
   person sees by a sign while the interface reads or acts, and one compositor
   key stops it at once (point 9). "While the module is on" is while the
   module is in the image and the person has turned the interface on (point
   6). The development inspector reads the same interface on a development
   socket, which exists only in a development image (a fact read from `/usr`;
   one build kept): Q1's words name atomos-mcp alone, and the inspector's
   socket is the draft's point 4 and 04-uiinspector's, whose addendum the
   coordinator laid with Q1 (studyacts1). An app never listens, and outside a
   development image its runtime takes a View socket only from the
   compositor's event, never from an inherited descriptor, an environment
   variable or a path. **Protected views** never receive such a socket and are
   refused by class: the prompt, the lock screen, the greeter, password and
   secret dialogs, and every view that widens access or turns the AI interface
   on -- the privacy page, accounts and administrators, keys, sharing,
   firewall openings, update sources, the AI switch. A protected page inside a
   window shuts that window's socket while it shows, and no AI picture of the
   window is taken meanwhile. **Protected actions** -- those declared on a
   protected view, and every action that writes the permission store or the
   switch -- are left out of an app's action list and refused on every handed
   socket by the app's runtime; an app passes the socket's lease with every
   store write, and the store refuses any widening write that carries one. No
   accessibility bus, AT-SPI bridge or screen reader comes of this
   (D-20261226-1638 stands).
5. **Settled by event, never by time.** An act returns when no change of the
   app is unapplied and no work it started is still in flight, counted by the
   toolkit's one asynchronous entry (an app starts no thread, timer, child or
   service call past it: a `disallowed-methods` row); a declared long operation
   settles at its start and returns its own identity, whose end is its own
   event; a window when the compositor has mapped it and its app has settled. A
   command when it ends. Every wait has a bound and names what was outstanding
   when it ends there.
6. **The client is not the person: a lease.** At its first act beyond reading
   a command's model, atomos-mcp opens a **lease** with the permission service
   for its **subject** -- a Console tab, told by the registration Console
   makes with the service at the tab's start (its unit's invocation id), or an
   app, as `atomos_peer::unit` tells it; never a login session's scope, a
   transient or another unit, so an SSH login never gets a lease that reaches
   the desktop. Where no subject is, no lease is opened, and atomos-mcp runs
   only commands of effect `reads` (point 2); where a subject's lease is
   refused (the switch off, after the stop, a second lease, a subject that
   asks nothing more), atomos-mcp does nothing beyond reading models. The
   lease is bound to atomos-mcp's pidfd and to the process that started it:
   its executable and its start time, which the questions name, never a name
   the client chose. A subject holds one live lease at a time; a second one is
   refused while it lives, and one that follows an ended lease in the same tab
   says so in its first question. While a lease lives, every process of its
   subject is held as the lease's: a command the client's own shell runs that
   reaches an app meets the app's gate as the lease (point 7). The permission
   store (0274) gains the resource `operate`, per client and per target -- an
   app, a web origin, the desktop, the clipboard -- in two grades, **read**
   and **act**, asked at the first use on the protected dialog, whose `read`
   question says that a client can send on what it reads. **Open (ai-1, N2),
   the study's recommendation:** *Allow always* exists only for an app that
   declares itself an AI client and runs no other program (no terminal, shell,
   task runner or extension host -- what its declaration and unit already
   state); every other subject, a terminal tab or an editor running an AI
   client among others, gets *only this time*, for the asking process's life
   (a departure from D-20261228-0320-3, as cmd-1 (a)); ai-1 puts it to him as
   "only for this session", which the answer settles. AI clients run under an
   identity of their own (N9, in 1.0 by D-20261231-2130; 00-aiclientidentity),
   so on the recommendation no grant is "always" before them. The person's
   switch for the AI interface lives in the permission store, is off until the
   person turns it on, and is turned on only by the person's act on the
   protected dialog or Settings' protected page, never by a settings write
   (N1, the coordinator).
7. **Enforced where the target is.** The compositor hands a socket for one
   window with its lease and grade; the app's runtime refuses every act on a
   read socket, resolves every act to the declared action its element is bound
   to (an act on an element bound to no action is refused; setting a text
   never activates anything), and before running an action of effect `changes`
   or more asks the permission service for that lease, with the effect
   computed for the call: it answers allow, confirm or refuse. The service
   takes such a question for a lease only from the app the lease's socket was
   handed to, for its own target (checked by the caller's pidfd against the
   hand-over), so a lease's id is a name, never a credential. An app that
   answers a command (04-commandappstate's way) asks with the caller's pidfd,
   and the service finds the live lease of the caller's subject, so an app
   action's command face run by the client's own shell meets the same gate.
   **Open (ai-1, N3), the study's recommendation:** every `destroys`, `sends`,
   `grants` and `pays` is confirmed each time, never "always" (a departure
   from D-20261228-0320-3); the form 0297 gives these four effects waits for
   the same answer. **The rule of two** is the service's, never the source
   app's: a lease starts *tainted* unless its client is an app whose reach the
   store knows (N9), because a client in a terminal or an editor reads the web
   and files through its own tools, which atomos never sees; a lease of a
   known app is tainted by any read of another app's content, a window title,
   a page or a command's output. Under a tainted lease every `changes` is
   confirmed too, unless the lease's undo snapshot covers it (point 12), in
   which case it runs and is listed for undo. The form never says that nothing
   outside was read. The confirmation is atomos-prompt's form asked by the
   permission service: fixed fields from structured data -- the client, the
   app, the action's declared label, and for effect `destroys` or more a
   confirmation view the app fills from the resolved objects (recipients'
   addresses without display names, file names and their count, amount and
   payee), not from ids -- never free text; for a command its exact argv with
   its operands resolved, never a dry run's text (many programs have none, and
   its words are the program's). On "Allow" the service issues a single-use
   token bound to the lease, the app, the action and a digest of what the form
   showed, which the app redeems, so that what runs is what was shown; a token
   dies at lock, at the stop, at the lease's end and after seconds. Commands
   invoked through the server run as the person, each in a unit of the lease
   where one is, else in a unit of atomos-mcp's own, held to the same answers
   by atomos-mcp. **What this does not hold:** what a client's own shell does
   directly to the person's files or the network, outside any app -- `rm`,
   `curl` -- is no boundary of the AI interface, whether the model is steered
   or the client hostile (Q-575: the terminal acts as the person). The
   boundary for that is the client's own identity: AI clients run as apps with
   a number of their own (D-20261226-1654) and no other program (N9). A
   refused act tells the model only "refused, the person was asked"; the
   command line for the person goes to the person, in a notification, never
   into the tool result. A client's own `input_required` question is never
   taken as the person's word; without a desktop session such an act is
   refused. A secret a command takes is typed by the person on the prompt's
   form for a command's run, never passed through the model.
8. **What it never reaches.** Protected views (point 4); input of any kind into
   the prompt (0297 point 2). AI acts never count as the person's activity and
   never hold off the lock: an idle inhibitor taken by a lease's unit is
   refused, and one an app takes while settling an AI act is not honoured; at
   lock every handed socket is shut down (the compositor keeps its end), a
   grant held for the asking process's life ends, no lease acts until
   unlock, and each lease's first act after unlock asks once. Values of
   password fields and of elements marked secret are masked by construction
   in tree and queries; for a picture the compositor asks the app for its
   secret bounds at each AI capture and takes none until a frame carrying
   them is committed, socket or not; a query never matches a masked value; a
   terminal view gives no text and no AI picture unless asked with the
   foreign window's warning. Window titles reach a client only for windows
   of apps it holds `read` on. **Pictures and the clipboard** (N4, the
   coordinator, amending D-20261227-1627 for AI clients): pictures of the own
   library's windows come under the read grant, secrets masked; a foreign
   window's picture, which cannot be masked, and reading the clipboard each
   need a grant of their own, whose question says so; writing the clipboard
   is a desktop act of effect `changes`.
9. **Seen and stopped** (Q1's two conditions). While a lease lives, the
   compositor draws its sign above every window, fullscreen included; a key
   the compositor reserves ends every lease at once: it shuts every handed
   socket, stops the lease's command units, cancels the operations services
   started for the lease (each service records the lease of an operation it
   starts, by its caller's pidfd), and makes atomos-mcp end; the switch
   stays off until the person turns it on, and the stopped clients' grants
   are suspended until the person confirms them again. Turning the switch
   off does the same. The journal records each act -- client, app or command
   path, action id, effect, outcome -- never names, paths or values.
   Questions of AI clients have their own cap per subject across its leases,
   so that a flood never makes another app's question refused; after two
   refusals in a row a subject asks nothing more for its life.
10. **Text from outside is data.** What a window, page or file says reaches the
    client as a value with its source (app, origin, outside or not) in the one
    quoted form of another's text. Tool names and descriptions are atomos's
    own; descriptions of actions from outside the image are returned as data.
    The marking helps a client; the protection is points 6 to 9.
11. **Absent means absent.** Without the module the image holds no file, unit,
    account, policy, permission word or Wayland global of the AI interface,
    and no process of it runs; the compositor's and the apps' dormant paths are
    reachable only from an admitted caller or a handed socket. Its Manual
    pages are laid only with it, its settings schema is not in the Desktop's
    shared compiled schemas, and its Settings view shows only where its unit is
    installed (each of these is today laid or shown in every desktop image,
    the lab's item 6). A claim compares two images of one project with and
    without it, in three levels: content -- every path outside the module's
    closure equal in mode, owner and SHA-256, the closed list that differs by
    construction (record, SBOM, verity root, UKI, account databases, presets,
    objects composed from contributions) compared by rows; names -- no file
    outside the module names it, but the bytes every image shares (below);
    at rest -- per process units, threads, descriptors, listening sockets,
    mappings, PSS and anonymous memory, wakeups, bus names and the Wayland
    globals offered equal, and no process obtains a view socket, though the
    claim tries every other route in both images (an environment set in the
    units the one service manager starts for the person, who has no service
    manager of their own (D-20261223-0822), `LISTEN_FDS`, a socket path).
    Every app binary is the same file in both images (0318: one build).
    **The dormant part**
    (N11, the coordinator): the app-side export is the inspector's own part,
    and nothing of the AI interface beside it, whose cost at rest a test
    holds at none; the compositor's dormant part is in the compositor's
    bytes, and the program table's row -- the server's name and path -- in
    every program that links the table, `atomos-time` among them, which every
    image carries, servers included, from the release that adds them --
    dormant, never resident, held per release by the at-rest level against
    the release before. A module removed drops `operate` rows from the store.
12. **Undo** (N10, the coordinator): before a lease's first change, a snapshot
    of the person's datasets, so that what an AI client changed can be seen
    and undone for a stated time. Under a tainted lease (point 7) it is what
    keeps `changes` from being confirmed one by one.
13. **Its own implementation.** The protocol is implemented in atomos's own
    crate on atomos's JSON reader and event loop; `rmcp` 3.17.1 (tokio, serde
    and twelve more required dependencies, about 57,000 lines) is not taken. A
    fuzz target reads every message; the published schema checks every message
    written.

## Alternatives

- **A server per app or per area** (Android's AppFunctions, Windows' agent
  connectors): a server in every app and a second list of its actions.
- **A resident daemon or a privileged broker**: memory at rest; and within one
  user a unit's group is a hurdle, not a boundary (0216) -- enforcement stays at
  the targets and the mediators 0411 names.
- **Enforcement in atomos-mcp alone** (the study's first version): any process
  of the person sharing the client's tab could use the handed socket or ask for
  one; the attacker's review H1.
- **AT-SPI for every toolkit**: a bus atomos does not have, chatty by its design
  (a third-party count of 6 to 10 round trips a node), and Chromium's measured
  cost whenever accessibility is on.
- **Pictures first**: on OSWorld half the tree's success, and the clicks that
  miss.
- **Injected input** into foreign programs (uinput or a compositor input
  protocol): uinput is the person to every reader, the lock screen and the
  prompt included, and a compositor input protocol is what 0414 refuses (N7).
- **A tool per command and action**: the ruled tree's 231 commands are about
  64,000 tokens of descriptions; find and describe on demand cost a fraction
  (tool search's measured saving 85 %).
- **Confirming every act**: people approved 93 to 97 % of what they were asked
  and caught 13.6 % of dangerous commands, about 5 % after fifty prompts.
- **The protocol's own question as the confirmation**: shown by the client,
  which may answer it itself.

## Consequences

- **What 1.0 holds** (D-20261231-2130, the coordinator, 21:30, which overrules
  N6 and N9 as D-20261231-2118-15 and -2118-18 registered them): the AI
  interface whole, every brief of the study -- this record (M3.415), the
  commands' model (M3.410), the protocol (M3.411), the commands invoked and
  the module (M3.413), the view channel (M22.807), leases (M22.808), the app's
  gate (M22.809), the compositor's part (M22.810), the desktop tools
  (M22.812), the benchmark (M3.414), undo (M22.813), the lease's guards
  (M22.811), pictures of windows and the clipboard (M22.814), web pages in the
  browser (M22.815) and an identity of its own for every AI client (M22.816,
  00-aiclientidentity) -- with the toolkit's addenda and the toolkit's own
  declarations (M22.806, 00-aideclarations, the lab's F6). Only injected keys
  and clicks into foreign programs stay refused (D-20261231-2118-16, point 3).
- **Open:** N2 and N3 (points 6 and 7) are the owner's, asked as ai-1, and
  hold only the parts of 00-operateleases and 00-aigrantterms (M22.817) they
  touch; 0274 §2's "only this time" and 0297's form for the four weighty
  effects are amended where his answer changes them. N5 -- which model runs
  the benchmark, on whose account -- waits for him; nothing is measured with an
  account before he has said so, and until then the benchmark's runs are
  scripted.
- The toolkit's briefs carry their part (the study's addenda of 2026-12-31 and
  their corrections, laid by studyacts1 and studyacts2); the study's briefs
  build the rest, commands first.
- 06-agentadapter is withdrawn into this server; 0414 point 12 is amended to
  name it, its changing tools apart as the effects above (Q3).
- The parked test road's read-only observation of the compositor (0414 point
  4, 00-sessionroad) and the AI window list are one interface when either is
  built (Q4, the coordinator).
- The verb vocabulary of the command-line standard gains its effect column
  with the commands' model (M3.410), which keeps it once; this record does not
  write it beside the model.
- To reverse it is to remove the module and its server; the toolkit keeps its
  identities, acts and quiescence, which its tests use.
