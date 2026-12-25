# Agent Companion desktop component

The desktop build includes the Agent Companion source in
`vendor/agent-companion/`. The component is maintained **in this repository**:
there is no upstream fetch, no vendoring script and no sibling checkout. The
Rust plugin, embedded pages and monitor runtime are all built from that
directory. The desktop build prepares and starts the native component.

`vendor/agent-companion.version.json` only records the base revision this copy
started from and the host/component `interfaceVersion`. It is provenance, not an
update input; changes to native plugin commands or window behavior still require
a host release.

## Changes maintained here

This copy is not pristine: wb-switch patches it so the component works on
Windows. Edit the files in place; nothing overwrites them later.

- `crates/agent-studio-runtime/src/main.rs`: hook commands on Windows use double
  quotes and forward slashes (`"C:/…"`). CodeBuddy IDE and the VS Code plugin run
  hooks through `cmd.exe`, which treats `'` literally, so the previous
  single-quote spelling never executed.
- `crates/agent-studio-runtime/src/integrations.rs`: installing replaces those
  legacy single-quote entries instead of appending a second command beside them.
- `crates/agent-studio-core/src/host_process.rs`: Windows host presence comes
  from the process snapshot (image names), so a force-quit VS Code/IDE still
  ends its unfinished sessions as `aborted`.
- `crates/agent-studio-desktop/src/session.rs`: a VS Code plugin session opens
  its window folder through `Code.exe` (PATH shim → standard install dirs → App
  Paths registry); the plugin history root is
  `%APPDATA%\Code\User\globalStorage\tencent-cloud.coding-copilot\genie-history`.
- `src/monitor/session-link.ts` and `collector/lib/host-process.js`: drive paths
  keep their `D:` prefix instead of becoming `/D:/…`, and the Node collector
  mirrors the Windows process probe.

## Build

`tauri dev` runs `npm run dev:desktop`. `tauri build` runs
`npm run build:desktop`. Both install the component's frontend dependencies from
its lockfile and compile its runtime with `--locked`. The build copies the complete
`dist-embed/` output under `companion/`, preserving both HTML entries and their
relative assets. Tauri bundles the matching target-specific runtime as an
external binary. Cross-target builds can set `AGENT_COMPANION_TARGET` to the
same Rust triple passed to `tauri build --target`.

The installed app contains a single wb-switch tray. The built-in component
does not create another tray or login item. The packaged files are versioned
with the host app; the integration does not download executable code at runtime.

## Process cleanup around install / update

The monitor runtime (`wb-agent-runtime`; `agent-studio-runtime` on 0.1.65 and
older) is started on demand and keeps running for 20 s after the last client
leaves. On Windows that locks the executable inside the install directory, so
NSIS fails to overwrite (`File`) or delete it — the user sees a failed update or
install. Two places cover it:

- `src-tauri/src/runtime_process.rs` terminates these processes before an update
  is installed (via the updater's `on_before_exit`: the Windows install path ends
  with `std::process::exit`, so `RunEvent::Exit` never fires), on a normal quit
  and before a relaunch, then polls until the file handles are released. Only
  processes from the install directory (and `src-tauri/binaries` in dev) are
  matched; hook copies under `~/.agent-studio/bin` and other installations are
  left alone.
- `src-tauri/installer-hooks.nsh` (`bundle > windows > nsis > installerHooks`)
  kills the main app first and the runtime second — the other order loses the
  race against the host, which respawns the runtime every second — and removes
  the stale `agent-studio-runtime.exe` left by older versions.
- Replacing the install directory by hand has no installer hook to piggyback
  on, so startup clears leftovers as well: `runtime_process::stale()` enumerates before the `tauri::Builder` is
  built and `terminate_stale()` kills from the app `setup`. The split exists
  because only plugin `setup` decides whether this process is a second instance
  — a second launch must not kill the live instance's runtime — and the PIDs are
  re-checked against their image path before killing, so PID reuse is harmless.

`installerHooks` is resolved relative to the **current working directory** by
tauri-bundler, and `tauri build` switches that to `src-tauri` before bundling —
so the path is plain `installer-hooks.nsh` next to `tauri.conf.json`.
