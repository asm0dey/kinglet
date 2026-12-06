<p align="center"><img src="assets/kinglet.svg" width="128" alt="Kinglet logo"></p>

# Kinglet

A Linux client for [Rex](https://www.superlogical.com/rex/docs) terminal servers, built on
[libghostty](https://ghostty.org).

Rex keeps your terminals running on a server: on this machine, a dev box, or a homelab.
Kinglet connects to those servers, shows their sessions, tabs and panes, and lets you work in
them, the way Rex for Mac does. It also works on its own as a terminal with sessions and splits.

> Kinglet is an independent project. It is not made by or affiliated with Superlogical, the
> makers of Rex. "Rex" is their name for their product.

## What it does

- **Rex client.** Connects to Rex servers over SSH (`rex __internal dial-stdio`, your own keys
  and `~/.ssh/config`) or the local socket, using the server's documented API (revision 31):
  sessions, windows, splits, floating panes, focus, renames and undo close all live on the server.
- **Plugins.** Key bindings and actions from the server's `init.lua` work: keys bound to Lua
  functions go through `client.key`, actions show in the command palette, and `rex.ui.input` /
  `rex.ui.pick` prompts appear in the app.
- **Reconnects** on its own after a dropped connection, and resumes each terminal stream
  exactly where it stopped.
- **libghostty terminal**: Kitty keyboard protocol, mouse reporting, bracketed paste,
  scrollback, search, selection, Ghostty shell integration.
- **Program status** ([OSC 7501](https://www.superlogical.com/rex/docs/build/program-status)):
  working, waiting on you, done or failed, on tabs, sessions and the Activity sidebar.
- **Program resume** ([OSC 7577](https://www.superlogical.com/rex/docs/build/program-resume)).
- **Local sessions** keep running when the window closes, like `screen`; SSH hosts without Rex
  get plain SSH sessions (kept alive with `dtach` when the host has it).
- Command palette, keyboard shortcuts window (F1), themes, font picker.

## Build

Needs Rust 1.96 or newer and [Zig](https://ziglang.org) 0.17 on `PATH` (the first build
compiles libghostty-vt).

```sh
cargo build --release
./target/release/kinglet
```

To install it with its icon and app-menu entry (into `~/.local`; it builds first if needed):

```sh
./install-linux.sh                              # for you
PREFIX=/usr/local sudo -E ./install-linux.sh    # for everyone
./install-linux.sh --uninstall                  # remove it again
```

## Use

- **Connect over SSH…** (Ctrl+Alt+N) opens a session on a host. If the host runs a Rex
  server, all its sessions appear in the sidebar and come back when Kinglet starts again.
- **Ctrl+Shift+P** is the command palette, **F1** lists every shortcut.
- Right-click a pane to split it, open a tab, copy or paste.
- Rex for Mac's `cmd` shortcuts are Ctrl+Shift here, and `cmd` in your `init.lua` bindings is
  read the same way.

## Tests

```sh
cargo test
# Against a real Rex server (creates and removes a test session):
REX_TEST_HOST=myhost cargo test live -- --ignored
```

## Licence

MIT, see [LICENSE](LICENSE). libghostty-vt is © Mitchell Hashimoto and the Ghostty contributors
(MIT). The colour themes in `assets/themes.json` come from Rex for Mac.
