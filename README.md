<p align="center"><img src="assets/kinglet.svg" width="112" alt="Kinglet logo"></p>

<h1 align="center">Kinglet</h1>

<p align="center">A Linux client for <a href="https://www.superlogical.com/rex/docs">Rex</a> terminal servers, built on <a href="https://ghostty.org">libghostty</a>.</p>

<p align="center"><img src="docs/screenshot.png" alt="Kinglet with sessions in the sidebar, a split window with a floating pane, and the Activity panel showing programs that are working, waiting and done"></p>

Rex keeps your terminals running on a server: your laptop, a dev box, a homelab. Clients come
and go; the sessions stay. Rex ships clients for macOS and iOS. **Kinglet is a client for Linux.**
It connects to Rex servers, shows their sessions, tabs and panes, and lets you work in them. It
also works on its own, as a terminal with sessions, splits and tabs that keep running when you
close the window.

> Kinglet is an independent project. It isn't made by or affiliated with Superlogical, the
> makers of Rex.

## Features

**A real Rex client**
- Connects over SSH with your own `ssh`, keys, agent and `~/.ssh/config`, or to a Rex server on
  this machine. It speaks the server's documented API (revision 31).
- Sessions, tabs, splits and floating panes live on the server, so every Rex client sees the
  same thing. Splitting, new tabs, closing (with undo), focus and renames all go to the server.
- **Plugins**: key bindings and actions from the server's `init.lua` work. Keys bound to Lua
  functions run them, key sequences such as `ctrl+b>c` included. Your actions appear in the
  command palette, and `rex.ui.input` / `rex.ui.pick` questions show up in the app.
- **Reconnects** on its own when the network drops, and each terminal picks up exactly where
  it stopped.
- Remembers your hosts and reopens their sessions when it starts.

**A good terminal**
- libghostty, Ghostty's terminal core: Kitty keyboard protocol, mouse reporting, bracketed
  paste, scrollback, search, Ghostty's shell integration for bash, zsh and fish.
- Selection works like Ghostty's: double click for words, triple click for lines (drag to extend
  either), Shift+click to extend, Ctrl+Alt+drag for a rectangle; middle click pastes the
  selection. Wrapped lines copy as one line. The system font picker includes Nerd Fonts.
- Programs that use the mouse (htop, vim, Claude Code) get clicks and drags; Shift+drag still
  selects. Ctrl+click opens links in your browser.
- Programs can copy to your clipboard (OSC 52), over SSH and Rex too; `rex open` on a server
  opens pages on this computer.
- **Program status** ([OSC 7501](https://www.superlogical.com/rex/docs/build/program-status)):
  tools that report working, waiting on you, done or failed show it on their tab, their
  session, and the Activity panel.
- **Activity for everything else**: progress bars (OSC 9;4, used by Claude Code, systemd and
  others), desktop notifications (OSC 9 / 777), any command that runs longer than 5 seconds
  (through shell integration), and output in a pane you aren't looking at all show up too.
- **Images** with the Kitty graphics protocol: `kitten icat`, `chafa -f kitty`, `timg -pk`,
  yazi, Neovim image plugins and the like. Sixel and iTerm2 images aren't supported.
- **Program resume** ([OSC 7577](https://www.superlogical.com/rex/docs/build/program-resume)):
  programs that report how to restart, such as editors and coding agents, come back after a
  restart.

**Without a Rex server**
- Local sessions keep running when you close the window, like `screen`, and come back with
  their screen and history.
- SSH hosts without Rex get plain SSH sessions, kept alive with `dtach` when the host has it.

## Install

Download `kinglet-0.3.0-linux-x86_64.tar.gz` from the
[releases page](../../releases), then:

```sh
tar xzf kinglet-0.3.0-linux-x86_64.tar.gz
cd kinglet-0.3.0
./install-linux.sh
```

That puts the program in `~/.local/bin`, and the icon and menu entry in `~/.local/share`.
For every user, run `PREFIX=/usr/local sudo -E ./install-linux.sh`. To remove it, run
`./install-linux.sh --uninstall`.

Kinglet checks GitHub for a new release once a day; when there is one, **Update to …** appears
in the toolbar. It downloads the release, checks it against its published SHA-256, replaces the
program and offers to restart (your sessions come back). Turn the check off in Settings. A copy
installed with sudo can't replace itself: it opens the release page instead.

The release runs on x86-64 Linux with glibc 2.30 or newer (Ubuntu 20.04, Debian 11, Fedora 32
and later), under Wayland or X11.

### From source

You need Rust 1.96 or newer and [Zig](https://ziglang.org) 0.17 on `PATH`; the first build
compiles libghostty.

```sh
git clone https://github.com/asm0dey/kinglet
cd kinglet
./install-linux.sh        # builds, then installs
```

## Getting started

- **Connect to a Rex server**: click **Connect over SSH…** (Ctrl+Alt+N) and pick a host from
  your SSH config, or type `ssh://user@host`. If the host runs Rex, all its sessions appear in
  the sidebar. Setting up a server is covered in
  [Installing Rex on Linux](https://www.superlogical.com/rex/docs/linux/installation).
- **Hosts**: the HOSTS list in the sidebar shows each server's connection. ↻ connects or retries
  now, ✕ disconnects (sessions keep running there), right-click a host to forget it. A saved
  host that can't be reached is retried in the background.
- **Command palette**: Ctrl+Shift+P runs any action, yours from `init.lua` included.
- **Shortcuts**: F1 lists them all; click one and press new keys to change it. Right-click a pane for split, new tab, copy and paste.
- **Settings** (Ctrl+,): theme, terminal font and size, startup command.

### Common shortcuts

| Action | Keys |
| --- | --- |
| Command palette | Ctrl+Shift+P |
| Change session | Ctrl+Shift+K |
| New tab / close | Ctrl+Shift+T / Ctrl+Shift+W |
| Split right / down | Ctrl+Shift+D / Ctrl+Shift+E |
| Move between panes | Ctrl+Shift+arrows |
| Zoom pane | Ctrl+Shift+Enter |
| Float pane | Ctrl+Alt+Shift+F |
| Find | Ctrl+Shift+F |
| Copy / paste | Ctrl+Shift+C / Ctrl+Shift+V |
| Font size | Ctrl+= / Ctrl+- / Ctrl+0 |

Rex for Mac's `cmd` shortcuts are Ctrl+Shift in Kinglet, because plain Ctrl keys belong to the
shell. In your `init.lua`, a binding written with `cmd` is read the same way.

## Where things are kept

- Settings, saved hosts and local sessions: `~/.local/state/rex-linux/`
- Running local panes: `$XDG_RUNTIME_DIR/rex-linux-<uid>/` (until you log out)

## Development

```sh
cargo test                                            # unit tests and the mechanics check
REX_TEST_HOST=myhost cargo test live -- --ignored     # against a real Rex server over SSH
```

`MECHANICS.md` and `mechanics.json` record the values Kinglet takes from Rex (limits, defaults,
protocol details) and where each one came from; `cargo test` checks the program against them.

## Licence

BSD Zero Clause (0BSD), see [LICENSE](LICENSE).

libghostty-vt is © Mitchell Hashimoto and the Ghostty contributors (MIT). The colour themes in
`assets/themes.json` come from Rex for Mac.
