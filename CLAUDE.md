# Netoxide: brief for Claude

Netoxide is an open-source firewall and router on Linux with a Rust control
plane, under the MIT licence. It is for home labs first: one box, quick to set
up, clear about what it is doing. The same config and tools are meant to scale
to people who run many boxes. The pitch is "every claim checkable": public
source, a published config schema, and tests anyone can run.

The repository is public as a preview. This file gives you what you need to
start working. `docs/roadmap.md` is the plan and `docs/status.md` is what
works today.

## Current state (15 Nov 2026)

| What | Where | State |
| --- | --- | --- |
| Web UI design | `docs/design/` | 11 screens as Claude Design source, mock data |
| TUI | `tui/` | ratatui 0.29. Live mode (`--socket`, `--live`, `--remote`): four plain screens (Home, Access, Review, Settings) that fit 80×24 and do the web UI's tasks, and six detailed screens as switches. Mock mode: the 11 designed screens with sample data |
| Config schema | `crates/ox-schema` | Schema 1: zones, interfaces, groups, services, filter policy, NAT, DNS resolver, DHCP pools |
| Rule compiler | `crates/ox-nft` | Config → `Ruleset` → libnftables JSON |
| Explain | `crates/ox-explain` | One packet against a ruleset: forward, route, zone pair, rule, source NAT |
| Plan | `crates/ox-plan` | Config diff, and which observed flows change verdict |
| Commit engine | `crates/ox-store` | Candidates, commits, commit-confirm, auto revert, rollback, hash-chained audit log |
| Kernel apply | `crates/oxd/src/nft.rs` | Runs the `nft` program with a fixed argument list and the ruleset as JSON on standard input. No FFI and no `unsafe` anywhere |
| Daemon | `crates/oxd` | HTTP+JSON API on a Unix socket and on HTTPS (`--listen`), applies to the kernel, runs dnsmasq, serves the web UI and `/metrics` |
| Interfaces | `crates/oxd/src/net.rs` | On apply: add the config's addresses over netlink, bring links up, set default routes (`gateway`), enable forwarding. Remembers what it added (`managed.json`) and removes only that, when a config drops it or a commit fails. Missing interfaces are reported in status, not fatal |
| DHCP client | `crates/oxd/src/dhcp.rs` | `dhcp_client = true` on the uplink: a tokio task per interface speaks DHCP in raw Ethernet frames on a packet socket, installs address and default route, renews, and re-requests its old address after a restart. The validator requires a visible accept rule for udp/68 |
| WireGuard | `crates/ox-schema/src/vpn.rs`, `crates/oxd/src/wg.rs` | `[wireguard.<iface>]` with peers. The interface is made over rtnetlink and configured over the kernel's WireGuard generic-netlink family; no `wg` program. Private keys live in `<state>/wireguard/<iface>.key`, never in config, commits, audit log or API. Peers are updated in place so a commit does not reset sessions. Routes for peers' `allowed` networks are tracked in `managed.json`. Easy path: `add_vpn_peer` in `ox-setup`, `ox vpn add`, web form |
| VM test | `tests/vm/` | Boots the host kernel in QEMU with a root disk built from the host's `/usr`, installs per `dist/README.md`, 150 checks under real systemd including a crash and a reboot. Not in CI |
| Access control | `crates/ox-store/src/auth.rs`, `crates/oxd/src/api.rs` | Socket peer = admin, named from the kernel. HTTPS = bearer token with a role. A role is a set of actions, optionally held to sections of the config (firewall, network, services, vpn); six are built in and more are made with `ox role create`. Four-eyes approval. Every handler takes a `Caller` and calls `caller.may(Action::…)` first, and every handler that changes the config also calls `caller.within(&touched)` |
| Remote CLI | `crates/ox-client/` (`tls.rs`, `remotes.rs`), `crates/ox-cli/src/remote.rs` | `ox --remote <name>` and the TUI's `--remote` talk to the HTTPS listener. A self-signed box is pinned by certificate SHA-256 (shown by `ox status`); otherwise the machine's CA bundle decides. Tested end to end in `crates/ox-cli/tests/remote.rs` |
| Listener limits | `crates/oxd/src/limit.rs` | 256 connections, 32 per IPv4 address or IPv6 /64, 30 s for a request's headers, closed after 120 s with no bytes (`OXD_IDLE_SECS` shortens it for tests) |
| Web UI | `crates/oxd/web/` | `index.html`, `app.js`, `app.css`, compiled in with `include_str!`. No build step, no dependencies, strict CSP, daemon text inserted with `textContent` only |
| Hygiene | `crates/ox-nft/src/hygiene.rs` | Shadowed, redundant and allow-everything rules; `oxd` adds "no packets" from kernel counters |
| Packaging | `dist/`, `.github/workflows/ci.yml`, `SECURITY.md` | systemd unit (`Type=notify`; runs in the VM test), install steps (run by the VM test), CI |
| CLI | `crates/ox-cli` | `ox`: daemon commands, `ox file ...` offline commands, `ox import` |
| Socket client | `crates/ox-client` | The small HTTP client `ox` and the TUI share |
| DNS and DHCP | `crates/ox-services` + `crates/oxd/src/services.rs` | `[dns]` and `[dhcp.<iface>]` in the schema, rendered as a dnsmasq config; `oxd` runs and restarts dnsmasq. Applied and reverted with the ruleset as one `Target` |
| Easy path | `crates/ox-setup` | `detect` (ports of this machine), `starter` (guided-setup config), `add_forward`, `block`, `describe`. Behind `ox init`, `ox forward`, `ox block` |
| Importer | `crates/ox-import` | pfSense config.xml → config + report + differential verify |
| IPsec, multi-WAN, routing protocols, IDS, HA, controller, Terraform, OS image | — | **Not started** |

The daemon has run inside rootless network namespaces and in the test VM
(`tests/vm/run.sh`: real systemd, root, virtio network cards, SELinux off).
Nobody has run it on hardware.

An internal security review on 14 Nov 2026 found no auth bypass or config
injection. Its other findings are fixed, with tests, except two that are
listed under "Limits today" in `docs/status.md`: wall-clock deadlines and the unkeyed
audit chain. Section-limited roles and the remote CLI had their own internal pass on
15 Nov; its five findings are fixed. The one that mattered: zone membership of
an interface or tunnel is a firewall change (`zones_of` in `auth.rs`), because
rules are written between zones. A damaged audit
log must never stop the rules loading (`Audit::open` repairs or sets aside).

`ox-nft::Ruleset` is the one resolved form of a config. `render` turns it into
nftables JSON and `ox-explain` evaluates packets against it, so an explanation
cannot drift from the loaded rules. Keep it that way: never give explain its
own copy of the matching logic.

`ox-store::Engine` never talks to the kernel. It hands a `Target` (the
rendered ruleset plus each service's config text) to an `Applier`, which must
put all of it into effect or none. `oxd`'s `SystemApplier` checks the service
config, loads the ruleset, then restarts the service, and reloads the previous
ruleset if the service fails. Tests use `NullApplier`; `oxd` uses libnftables. It applies first
and records second, so a crash in between leaves the old commit recorded and
the next start applies it again. A daemon that starts with a commit still
pending reverts it.

`ox-import` keeps a model of the pfSense ruleset (`pf.rs`) and checks its own
translation against it with generated probes. When you add a translation, the
probe test must still pass with only the known "Pass association" difference.

## Simple by default, advanced by opt-in (decided 15 Nov 2026)

The maintainer's rule for adoption. Expert screens never come first.

- **Default layer:** Setup, Home, Live, Access, Review and Settings in the
  web UI; Home, Live, Access, Review and Settings in the terminal UI, with
  the same tasks as a menu; a dozen everyday commands in `ox --help`. Plain words: networks, Allowed,
  Blocked, apply safely, keep, undo.
- **Advanced layer:** each detailed screen is a switch in Settings
  (`ADVANCED` in `app.js`, kept in the browser; `DETAILED` in `tui/src/live.rs`,
  kept in `~/.config/netoxide/tui-screens`). A switch only shows or hides
  a screen and never changes traffic. Advanced commands are `hide = true` in
  clap and listed by `ox more`.
- **In use stays on:** a screen the box depends on is shown whatever the
  switch says (`inUse` in `app.js`).
- **Nothing unbuilt is shown.** No switch, tab, status line or promise for a
  feature that does not exist. The design mock in `docs/design/` shows threat
  protection, automatic updates and more; those wait until they are real.
- **One model underneath:** `crates/ox-setup/src/simple.rs` computes the grid
  from the config. A pair it could not have written reads as Custom and is
  read-only there. `set_access` must stay the exact inverse of itself: a test
  checks that block after allow gives back the same config.
- **Always on:** safe apply. The simple layer applies with a two-minute timer.

## Live view data rules

- **Every number on Live is a real counter.** No estimates, no sample data,
  and no throughput claim beyond what was measured. `crates/oxd/src/live.rs`
  reads interface byte counters over netlink, the connection-tracking count
  from `/proc/sys/net/netfilter/nf_conntrack_count`, and rule packet counters
  from the ruleset listing.
- **What cannot be measured is absent, not zero.** A series the daemon cannot
  read is `null` in `/v1/live`, and both screens leave its tile out. A dry run
  shows traffic and no "blocked".
- **Not built, so not shown:** latency to the internet, traffic per device,
  busiest destinations. The design (`docs/design/source/Live.dc.html`) has
  them. Destinations would be named from the box's own DNS resolver, never
  by inspecting traffic. Per-device figures need per-address counters in the
  ruleset or connection accounting.
- **Sampling is lazy.** A request to `/v1/live` marks the view as watched;
  the sampler runs once a second while it was asked in the last 15 seconds,
  then stops and forgets. A config change keeps the history (`set_plan`).
- **A VLAN's bytes are also counted on its parent port.** `Plan` records each
  port's VLANs and takes them off. A test covers it.
- **Blocks are named from counters.** Each zone pair with a policy ends in
  `default <from>-<to>`; pairs without one get the same comment from a counted
  drop at the end of the base chain (`NAMED_DEFAULTS` in `ox-nft/src/render.rs`
  caps how many). `Plan::blocks` maps those comments, and drop rules' IDs, to
  sentences.
- The terminal plots are `tui/src/spark.rs`: braille area plots coloured by
  height, mirrored up and down on one scale, scaled to the 95th percentile.
  Keep that look. The web view draws the same with SVG and gradients styled
  from `app.css`; colours never go in attributes, because of the CSP.
- `tests/tui/traffic.py` makes real traffic between the lab's namespaces for
  the walk-throughs and the demo. Start it as `nsenter ... python3 ... &`
  with its output sent to `/dev/null`, never through a shell function: a
  generator that outlives the script holds the caller's pipe open for ever.

When you add a feature, add its plain-language path first (a sentence on
Home, a task, a grid cell, an everyday command) and its detailed screen second.

`dist/package.sh` builds the `.deb` and `.rpm` from built programs, with the
same files and the same behaviour as `dist/install.sh`; change the two
together. `dist/package-test.sh` installs them in containers of six
distributions (in CI) and `dist/package-systemd-test.sh` installs each under
a real systemd (by hand, needs podman). Containers share the host kernel: on
this development machine's 7.1 kernel the older `nft` in Debian 12 and Ubuntu
fails to load the compiled rules, and the same test passes in CI. Trust CI for
those. Release programs are built in a `rust:1-bullseye` container for an old
glibc.

`dist/install.sh` is the install path the docs lead with; the VM test installs
and removes with it, so change the two together. `BROWSER=firefox` runs the
walk-through in Firefox, which is stricter than Chrome about input patterns.

`tests/web/run.sh` drives the web UI in headless Chrome inside a namespace
(`OX_WEB_KERNEL=1` for real rules). Run it after any change to `app.js`,
`setup.rs` or the `/v1/home` data. It also produces the README pictures.

## Docs and releases

The top-level `README.md` is the front page, under 900 words: what it is,
status, the demo recording, a short feature list, the three interfaces with
one picture, a two-minute try, install, limits, and grouped links. Keep it
that short. A new feature gets at most a few words there; screens, pictures
and detail go in `docs/`. Detail lives in `docs/`: `getting-started.md`, `config.md`,
`interfaces.md`, `access.md`, `reference.md` (every command and route),
`status.md` (what works, limits, not built), `architecture.md` (crates, design
rules, tests). `roadmap.md` is the public plan (trust-gated phases; the build order for
Phase 1 is there), `threat-model.md` and `recovery.md` are the trust pages.
The README test count and the one in `architecture.md` must match the suite.
When a feature lands, update `docs/status.md`,
`docs/reference.md` and `CHANGELOG.md`; touch the README only if the front
page is now wrong.

The terminal pictures and the demo in `docs/images/` come from
`tests/tui/demo.sh`, except `tui-policy.png`: `netoxide-tui --socket <s>
--snapshot policy --keys A --size 132x34 --html-out <file>` writes that screen
as a page to capture in a browser. The web pictures are browser captures of a `--dry-run` daemon loaded
with `examples/branch.toml` and `examples/branch-candidate.toml`. Retake them
when a screen changes.

The version is set in the workspace `Cargo.toml`: in `[workspace.package]` and in each path entry under `[workspace.dependencies]`. 0.1.0 was tagged on 15 Nov 2026 and 0.1.1 on 20 Dec 2026, as previews; 0.1.1 is also on crates.io. Cargo package names start with `netoxide` (`crates/oxd` is package `netoxide`, `crates/ox-cli` is `netoxide-cli`, `crates/ox-<name>` is `netoxide-<name>`) while program and library names stay `oxd`, `ox`, `ox_<name>`; use the package name with `-p`. `docs/releasing.md` has the checklist and the
remaining steps.
`.github/workflows/release.yml` builds a draft release from a `v*` tag. Do not
tag or publish; that is the maintainer's step.

## Names

- Product: **Netoxide** (capital N in prose)
- Daemon: `oxd`. CLI: `ox` (`ox commit`, `ox explain`, `ox plan`, `ox import`, `ox trace`, `ox diff`, `ox rollback`)
- TUI crate: `netoxide-tui`
- The name is settled (15 Nov 2026). Don't register domains or crates.io names without asking.

## The seven principles (earlier wins when two conflict)

1. **The box never stops forwarding.** No licence state, expired support or unreachable controller changes packet handling or blocks a security fix.
2. **Config is data.** One typed document describes the box. UI, CLI, API and controller all edit that document and nothing else.
3. **Every change is a transaction.** A commit applies fully or not at all. An unconfirmed commit reverts by itself, without a reboot.
4. **No shell.** The control plane never builds a command string. It uses netlink, libnftables JSON, typed service APIs (VICI, Kea control socket) or generated config files.
5. **Verified before broad.** A feature ships when it has a test that runs on every release.
6. **Self-hosted first.** The controller runs on customer hardware, air-gapped if needed.
7. **One licence, bound by governance.** No closed edition and no CLA.

## Two audiences, one product

The design goal: Netoxide has to appeal to home-lab users and to people who run fleets. It must be easy to use and still offer the advanced features.

- **Easy first, advanced within reach.** A single box gets a working, safe setup from a short guided flow with no config file to write. A fleet operator gets the full model. Both use the same config and tools: the easy path writes ordinary config that the advanced path can read and change.
- Nothing a single box needs may depend on the controller, a login server or a fleet feature.
- When you add a feature, give it a sensible default and a one-step way to do the common case, then expose the full control. Do not add a second, simpler config format.
- Error messages and UI text are written for someone who has read no documentation.

## Hard rules for code

- `unsafe` is forbidden in every crate (workspace lint). `nix` gives safe wrappers for the few system calls the daemon needs. Do not link libnftables again: it is GPL-2.0-only.
- Never call `std::process::Command` with shell strings from `oxd` or its libraries. `oxd` starts two programs, each with a fixed argument list: dnsmasq (`crates/oxd/src/services.rs`) and `nft` (`crates/oxd/src/nft.rs`), which gets the ruleset on standard input and is looked up in fixed places, never on `PATH`. The spec wants services as systemd units; that is not done yet.
- Every dependency change passes `cargo-deny` and `cargo-vet`. `deny.toml` is in place and `cargo deny check` passes. `cargo-vet` is not set up yet.
- The firewall ruleset swaps in one nftables transaction. The rule compiler emits sets, maps and verdict maps, never a linear chain longer than 32 rules. A zone pair over 32 is merged (`Chain::layout` in `ox-nft`): neighbouring rules with the same action share one concatenated-set lookup. Only neighbours merge, so first-match order holds, and nftables refuses overlapping set entries, so an overlapping rule starts a new run. Merged rules share a counter. A pair still over 32 is refused.
- Every rule, NAT and VPN test runs for both IPv4 and IPv6.
- Make no throughput or performance claim in code, docs or UI until the Phase 0 benchmark rig publishes numbers.
- The licence is MIT (decided 15 Nov 2026), set once in the workspace `Cargo.toml`. No licence headers in source files.

## Out of scope for 1.0 (don't build these)

App identification, TLS interception, a proprietary threat feed, a plugin system that runs third-party code as root, active/active HA, a built-in AI assistant, Wi-Fi AP features, VPP/DPDK, and a pure-Rust services stack (Unbound, Kea, FRR, strongSwan and Suricata stay embedded).

## Workspace layout

```
crates/
  ox-schema/      typed config, validation, JSON Schema (schema/netoxide-config-1.schema.json)
  ox-nft/         compile to a Ruleset, render as libnftables JSON
  ox-explain/     evaluate a packet against a Ruleset
  ox-plan/        diff two configs; replay flows through both
  ox-store/       commit engine and audit log; no kernel access
  oxd/            the daemon: API on a Unix socket, commit-confirm clock
  ox-cli/         the `ox` binary
  ox-client/      HTTP client for oxd, shared by ox and the TUI: the Unix socket, or HTTPS with a pinned certificate
  ox-setup/       guided setup and one-step actions; all return ordinary Config
  ox-services/    renders [dns] and [dhcp] as a dnsmasq config; text only, no process handling
  ox-import/      pfSense backup → config, report, verify
examples/         branch.toml, branch-candidate.toml, flows.jsonl, pfsense-config.xml
tui/              netoxide-tui: live.rs + live_ui.rs (live mode), app.rs + ui.rs + data.rs (mock mode)
```

Proposed next, not decided, roughly in this order:

1. Run it on real hardware with SELinux enforcing, and a first watched deployment. DHCPv6 prefix delegation for the inside network. VLAN and PPPoE interfaces.
2. Services as sandboxed systemd units instead of direct children of `oxd`; Unbound and Kea renderers beside dnsmasq. The schema must stay backend-neutral.
3. Rule editing and first-run setup in the TUI, more one-step actions (allow one service between networks) in `ox-setup`, and `ox trace`.
4. IPsec (strongSwan over VICI; not installed on the development machine). WireGuard follow-ups: full-tunnel peers (needs policy routing), preshared keys, a test against the official `wg` tools.
5. OIDC sign-in (needs an outbound HTTPS client and JWT checks in the daemon, and a test identity provider). Roles held to one zone pair or interface.
6. Multi-WAN, FRR, CAKE, Suricata.
7. OPNsense import, and testing the pfSense importer against real backups.
8. HA, the fleet controller, a Terraform provider, the OS image.
9. An independent security audit before any 1.0.

Run `tests/vm/run.sh` after touching `dist/oxd.service`, the daemon's start-up, `net.rs` or `dhcp.rs`. It caught bugs the namespace tests could not: the unit's system-call filter killed dnsmasq, a failed commit left addresses behind, `ox explain` said "no route" for an uplink with no fixed address, and the daemon hung forever on any DNS or DHCP change because the unit gave it no right to signal dnsmasq (CAP_KILL). The namespace tests run dnsmasq as the daemon's own user, so they cannot see permission problems between the two.

The strongest `cargo test` test is `packets_cross_the_box_as_the_config_and_explain_say` in `crates/oxd/tests/daemon.rs`: three namespaces, real traffic, and every result compared with explain. When you add a data-plane feature, extend that lab instead of trusting the rendered JSON alone.

Rules for work on the API and the web UI:

- A new route takes a `Caller` and checks `caller.may(...)` before anything else. Add its case to the HTTPS test in `crates/oxd/tests/daemon.rs`.
- A route that changes the config, or keeps or undoes a change, also calls `caller.within(...)` with the sections the change touches (`Engine::touched_by*`). A new top-level config key needs a case in `Section::of_key`; a test fails until it has one, and an unknown key counts as every section.
- Never trust a name the client sends. On the socket it comes from `SO_PEERCRED`; on HTTPS from the token.
- In `app.js`, build elements with `h()` and pass daemon text as children. Never assign `innerHTML`. No inline script or style: the CSP forbids both.
- To look at the web UI, run `oxd --dry-run --listen-http 127.0.0.1:8098` with a scratch state directory and open it in a browser. `--dry-run` loads nothing into the kernel.

`crates/ox-cli/tests/remote.rs` runs the `oxd` binary that sits beside `ox` in
`target/`. `cargo test -p netoxide-cli` does not rebuild it, so run `cargo build
--workspace` first or use `cargo test --workspace`, or the test runs a stale
daemon.

Run before handing work back:

```sh
cargo fmt --all && cargo clippy --workspace --all-targets && cargo test --workspace && cargo deny check
```

If the config types change, regenerate the published schema with
`cargo run -p netoxide-cli -- schema > schema/netoxide-config-1.schema.json`.

To run the daemon by hand without touching the host, start it under
`unshare -Urn` as the README shows. For DNS and DHCP in a namespace, add
`--keep-service-privileges` and create the inside interface first (see
`start_home` in `crates/oxd/tests/daemon.rs`). In zsh, do not put a command in
a variable and run `$VAR args`: zsh does not split it. Never start `oxd` without `--dry-run`
outside a namespace on a development machine: it would replace the host's `netoxide`
nftables table.

## The TUI

```sh
cd tui
cargo run --release -- --socket /path/to/oxd.sock    # live mode; 80×24 for the plain screens, 132×34 for the detailed ones
cargo run --release                                  # mock mode: the 11 designed screens
cargo run -- --socket S --snapshot all --size 160x46 # print live screens as text
cargo run -- --socket S --snapshot changes --keys c  # replay keys first
cargo run -- --snapshot all --size 160x46            # print mock screens as text
cargo run -- --html preview.html                     # coloured static preview of mock mode
```

Live mode:

- `src/live.rs` holds the `Backend` trait, the socket implementation, state and keys. Everything the screens show comes through `Backend`. The test fixture in the same file implements it in memory.
- `src/tasks.rs` holds the plain-language tasks: each is a `Form` that ends in one request to an `/v1/actions/...` route the web UI also uses. Add a task there and in `MENU`, never as a new key to learn.
- `src/live_view.rs` draws Live and parses `/v1/live`; `src/spark.rs` is the braille plotting. Live is the only screen that fetches its own data, and only while it is open.
- `src/live_ui.rs` draws the screens. The plain ones (`SIMPLE`) must fit 80×24, footer keys included; a test draws every screen and every line of every form at that size. The detailed ones need 132×34.
- Plain screens use plain words: change, apply safely, keep, undo. "Candidate", "commit" and rule IDs belong to the detailed screens. A test checks Home for them.
- A change that is applied and not kept yet is past review: `waiting()` leaves it out, and Review offers keep or undo.
- Never put sample data in a live screen. If the daemon cannot back something, leave the screen out of live mode.
- `tests/tui/run.sh` walks the plain screens against a real daemon in a namespace (`OX_TUI_KERNEL=1` for real rules) and checks each result with `ox`. Run it after changing `live.rs`, `tasks.rs` or a route a task calls. `--keys` takes a tab for Tab and an escape character for Esc.
- `tests/tui/demo.sh` records `docs/images/tui-demo.gif` and the README's still pictures with vhs, from `tests/tui/demo.tape`. Record again when a plain screen changes: `OX_TUI_KERNEL=1 OX_TUI_INSIDE=tests/tui/demo.sh tests/tui/run.sh docs/images`.

Mock mode is the design reference and has not changed role:

- `src/app.rs` holds state and keys, `src/ui.rs` one draw function per screen, `src/data.rs` the sample data, `src/html.rs` the HTML export.
- Its HA screen says state sync runs over an "encrypted link". The design calls for an authenticated, encrypted channel and nobody has designed the mechanism. conntrackd has no TLS of its own.

`cargo test` compares mock screens with `tui/snapshots.txt` and live screens with `tui/snapshots-live.txt`. Regenerate them with `cargo run -- --snapshot all --size 160x46 > snapshots.txt` and `UPDATE_SNAPSHOTS=1 cargo test -p netoxide-tui` when a layout change is intended.

## The web design

`docs/design/README.md` lists the 11 screens and what each one shows. The `.dc.html` files are Claude Design source. They need the Design runtime to render, so treat them as a reference for layout, copy and data, not as front-end code. `docs/design/tui-preview.html` opens in any browser.

## Working style

Be direct and precise. Flag inaccuracies and weak evidence explicitly rather than smoothing them over. Never claim the project is production ready.
