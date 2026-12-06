# Rex for Linux — mechanics sheet

Decompiled with Ghidra 12.2 from the x86_64 slice of `Rex.app/Contents/MacOS/Rex`
(addresses below are virtual addresses in that slice; functions were located by scanning for
the RIP-relative references to their strings, since automatic discovery stopped at 50,000).

Sources: the original Rex 1.0.0 (2275) macOS app (`Rex.app`, Info.plist, Rex.sdef, embedded
strings in `Contents/MacOS/Rex`), and the official Rex docs (superlogical.com/rex/docs,
`llms-full.txt`): *Program Status Protocol*, *Program Resume Protocol*, *Mac Actions*,
*Keyboard Shortcuts*. Ghidra could not open the DMG; the Swift binary's default keymap is built
from inline small strings, so the Mac shortcut table was taken from the official Mac Actions
reference instead.

## Terminal core
- The original renders with the libghostty core (`swift-ghostty_GhosttyRender.bundle`; docs:
  "built around the libghostty core"). This build uses libghostty-vt 1.0.1 through the
  `ghostty-vt` crate: parsing, screen, scrollback (10,000,000 bytes, Ghostty's default),
  key encoding (legacy / modifyOtherKeys / Kitty), bracketed paste, selection, search and
  snapshots.
- Ghostty's terminfo (`TERM=xterm-ghostty`) and shell integration (bash via POSIX `ENV`,
  zsh via `ZDOTDIR`, fish via `XDG_DATA_DIRS`) are installed for each shell.

## Model (docs: "Sessions, Windows and Blocks")
- Session = group of work; Window = a tab in a session; Block = a pane in a window's split tree.
- Closing a pane whose shell exits removes it; the last pane closes the tab; the last tab
  closes the session. Closing the very last session opens a fresh one (**estimated**: Rex's
  "Closing Last Tab" setting value unknown).
- Undo Close reopens a closed pane as a new tab in its session, in its last directory
  (**estimated**: the original reopens the pane itself through its server).

## Program Status Protocol (OSC 7501, spec rev 0.4)
- `OSC 7501 ; key=value(:key=value)* ST`; `?` query answered with
  `OSC 7501 ; ? : states=idle,working,done,blocked,error : kinds=permission,question,auth ST`.
- States idle/working/done/blocked/error; `clear` removes a record and its children.
- Limits: sequence 4096 B, key 16 B, msg 2732 B encoded / 2048 decoded, title 256 / 192,
  app 32 B, id 128 B / 32 per segment / 8 levels, 256 records (least recently updated evicted).
- Working and blocked records drop at process exit and at a new prompt (OSC 133;A); done and
  error survive until the person types in that pane. RIS clears all.
- Shown: spinner / progress ring on unfocused tabs, symbols for blocked / done / error, a
  session indicator for blocked/done/error, and the Activity sidebar (by session or priority).

## Program Resume Protocol (OSC 7577)
- `OSC7577_TOKEN` (32 random bytes, hex) is set for each pane's first process (never as root).
- `mac` = SHA-256(body before `:mac=` + ":" + token); time window 60 s; reports older than the
  last accepted one for that pid are ignored; strict parsing otherwise rejects and clears.
- Accepted limits: 8192 bytes total, 256 argv elements (spec minimums 2048 / 64).
- Records are cleared when their owner exits (checked every 2 s via /proc start time).
- On restart the command is typed at the new shell's first prompt from a private one-use file
  (bash: `mapfile` + `type -P`; zsh: `(@f)` + `whence -p`), never built from argument text.

## Panes keep running while the app is closed (like screen)
- Docs: "Your sessions run on a Rex server, so they keep going when you disconnect"; the Mac app
  runs that server (`Helpers/Rex Server.rex`) for local sessions.
- This build: every local pane's shell runs under a keeper process (`rex-linux --hold SOCKET`,
  its own session via setsid) that owns the pseudo-terminal. Socket:
  `$XDG_RUNTIME_DIR/rex-linux-<uid>/pane-<id>.sock` (directory 0700, socket 0600).
  App → keeper frames `[kind u8][len u32 LE][payload]`: 0 input, 1 resize (rows, cols u16),
  2 end the pane (SIGHUP to the shell's process group). Keeper → app: raw output.
- Quitting the app only disconnects; output printed meanwhile is kept (up to 4 MiB) and replayed
  on reattach, after the saved screen and history. A reattached pane keeps its programs' modes and
  gets a resize nudge so full-screen programs redraw. Closing a pane on purpose ends it.
- Keepers whose panes aren't in the saved state are ended at start-up. They don't survive a
  logout or reboot ($XDG_RUNTIME_DIR is cleared); then the saved screen and Program Resume apply.

## Session restore
- Every 30 s and on quit: layout, labels, settings, resume records → `~/.local/state/rex-linux/state.json`
  (0600); each pane's full screen + history → a libghostty snapshot file. On start each pane gets
  its old screen back and a new shell below it (**limit**: processes themselves don't survive;
  the original keeps them alive in its server).

## Linux shortcuts (Mac `cmd` → Ctrl+Shift; collisions → Ctrl+Alt) — **estimated mapping**
See `KEYMAP` in src/app.rs. Examples: Ctrl+Shift+P palette (Mac Shift+Cmd+P), Ctrl+Shift+K
change session (Cmd+K), Ctrl+Shift+T new tab (Cmd+T), Ctrl+Shift+D split right (Cmd+D),
Ctrl+Shift+E split down (Shift+Cmd+D), Ctrl+Shift+Enter zoom (Shift+Cmd+Enter),
Ctrl+Shift+arrows focus (Alt+Cmd+arrows), Alt+1..9 go to tab (Cmd+1..9).

## Decompiled settings (WorkspaceSettings)
- Settings initializer `FUN_100a525fe` reads each `Workspace.*` key from user defaults.
- Terminal font size (`Workspace.terminalFontPointSize`): default **12.0** when unset
  (`DAT_101ded560`), clamped to **8.0…64.0** (`DAT_101ded4b0`, `DAT_101ded5c0`); non-finite → 12.
  Same clamp in the setter `FUN_100a4598e`.
- Settings stepper for font size: **±0.5** (`FUN_100606bd2` adds `DAT_101ded570` = 0.5,
  `FUN_100606cbd` adds `DAT_101ded728` = −0.5).
- Keyboard font increase/decrease step: **1 point** — **estimated** (Ghostty's default
  `increase_font_size:1`; the action goes through libghostty, not traced here).
- Sidebar width (`Workspace.sidebarWidth`): default **240** (`DAT_101deda98`, in `FUN_100a525fe`).
- Inactive pane content opacity (`Workspace.inactivePaneContentOpacity`): clamped
  **0.1…1.0** (`DAT_101ded548`, `DAT_101ded4a8`) in setter `FUN_100a4ee18`; default from the
  legacy fade settings in `FUN_100a4efd3`: **0.7** (`DAT_101ded5f0`), or **1.0** when fade mode
  is `none` / `styling` or `Workspace.fadesInactivePanes` is false.

## Decompiled Program Status parser (libghostty fork, `FUN_101c7ee3a`)
- Body must be shorter than **4088 bytes** (`if (len < 0xff8)`), i.e. 4096 with framing;
  otherwise logs "OSC 7501 sequence too long" (string `0x101e8a554`).
- `id`: at most **128 bytes** (`if (0x80 < len) fail`), at most **8 segments**, each at most
  **32 bytes** (`if ((7 < depth) || (0x20 < seglen)) fail`).
- Feature reply string at `0x1020f040a`:
  `]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth` — matches ours.

## Appearance
- 41 terminal themes from the original's theme list; defaults Merino Dark / Merino Light
  (**estimated**: the default theme id wasn't found).

## Remote hosts over SSH
- Docs (Remote Access): addresses are `ssh://[USER@]HOST[:PORT][/SOCKET]`; Rex runs the
  system `ssh`, so your keys, agent and ~/.ssh/config apply.
- This build: "New Session on Host…" (Ctrl+Alt+N; Mac Alt+Cmd+N), "Add Remote Host…",
  "Remove Host…". Hosts come from the saved list and concrete `Host` aliases in ~/.ssh/config.
  Every pane of a host session is `ssh -t` to it; panes share one connection
  (ControlMaster=auto, ControlPersist=60 s). A split starts in the directory the remote shell
  reported (OSC 7), else the remote home. A dropped connection leaves the pane open; Enter
  reconnects. After a restart remote panes reconnect with their saved screen.
- Programs survive a lost connection: each pane runs the remote login shell inside `dtach`
  (`$HOME/.cache/rex-dtach/rex-<pane>.sock`, `-E -z -r winch`); Enter reattaches. Without dtach
  on the remote machine the pane says so and programs end with the connection. ssh exit 255 =
  lost connection (pane kept); any other exit = the shell ended (pane closes). Closing a pane on
  purpose ends its remote programs (`pkill -HUP -f "[d]tach -A <sock>"`).
- After any restart or reconnect the pane resets input modes (Kitty keyboard, modifyOtherKeys,
  mouse, bracketed paste, alt screen) before the new process starts, as the Program Resume spec
  says a new process starts with default modes.
- **Limit**: the original talks to a Rex server on the remote machine. This build uses dtach,
  not the Rex server protocol; the `/SOCKET` part of an address is ignored.

## Rex client (real Rex servers)
Source: the protocol guide the server serves at `/llms.txt` (API revision 31), fetched from a
Rex 1.0.1 server; transport learned from the server binary (`rex __internal dial-stdio`).
- Transport: local `$XDG_RUNTIME_DIR/rex/server.sock`, or `ssh HOST rex __internal dial-stdio`
  (PATH gets `~/.local/bin`). HTTP/1.1 WebSocket upgrade over it; any Host header works.
- Control: `GET /api/control`, subprotocol `rex.control.v1`, JSON text messages.
  hello `{type:"hello", api_revision:31, client:{kind:"app", platform:"linux", name, version}}`
  → welcome; requests `{type:"request", id, method, payload}` → responses `{type:"response",
  id, seq, payload|error}`; events `{type:"event", seq, payload:{type, payload}}`.
- Flow: `session.attach_all {event_scope:"session"}`, `session.list`, `session.attach` per
  session (returns the view), `session_view_changed` (revision) → `session.view`.
- Data: `data.connect {data_ref_id:"terminal", subprotocol:"rex.data.terminal.v1"}` → ticket;
  `GET /api/data` same subprotocol; binary HELLO `0x01 + 16 ticket bytes`; WELCOME 32 bytes
  (`0x81`, token[16], 3 zero bytes, keep-ms u32 LE, nonce u64 LE); REJECT `0x82 + reason`.
  The stream: a Ghostty snapshot (loaded with libghostty), then output with
  `ESC _ rex1;<nonce>;<json> ESC \` messages (`resize`, `theme`, `child_exited`).
- Input: `com.superlogical.terminal.write {data}` — one in flight per block, the rest batched,
  because the server may run two writes in either order. Size: `session.own_block` (take) for
  shown panes, then `com.superlogical.terminal.resize`. The server's terminal answers programs'
  queries, so the app doesn't.
- Actions on a server session go to the server: split → `session.new_split`, new tab →
  `session.new_window`, close pane → `block.close {undoable}`, close tab →
  `session.close_window {undoable}`, close session → `session.destroy {undoable}`, undo →
  `client.undo_close`, zoom → `session.zoom_block`, renames → `session.set_label` /
  `session.set_window_label`, focus → `session.focus_block`.
- Plugins: on connect, `client.keymap {actions: this app's actions, server_actions: "all"}`.
  Keys in a server session are matched against its bindings first (sequences like `ctrl+b>z`
  included; `cmd`/`super` read as Ctrl+Shift on Linux). `client.key.forward` bindings (keys bound
  to Lua functions) → `client.key` with the key event and any prefix; server actions → 
  `client.action {origin:"key"}`; this app's actions run here. The command palette lists the
  server's actions (`client.action {origin:"palette"}`). `client_actions` from an action
  (`rex.client.queue`) and `client_perform_requested` events run this app's actions (reply with
  `client.reply`). `client_prompt_requested` (`rex.ui.input` / `rex.ui.pick`, multiple,
  allow_other) shows a prompt and replies `{text}` / `{ids}` / `{cancelled}`;
  `client_prompt_ended` closes it. `keymap_changed` refetches the key map.
- Floating panes: every non-tiled layer of the view (bounds as fractions of the window,
  `minimized` not drawn) is drawn over the layout. Float Pane → `session.float_block`, New
  Floating Pane → `session.new_layer`, Minimize → `session.set_layer_state`. Local sessions have
  the same actions. New floats use [0.2, 0.15, 0.6, 0.65] (**estimated**).
- Reconnecting: a dropped control connection retries (1, 2, 4, 8, 15, then every 30 s) with the
  last `reconnect_token`; on welcome the app re-syncs (attach_all, list, attach, keymap). A
  dropped data stream sends RESUME (`0x02`, token, exact byte count) within the stream's
  keep time; a refused resume starts a new stream with a new ticket.
- Not yet: key modes (bindings inside a mode are skipped), moving or resizing floating windows,
  docking a floating pane back into a server's layout.
