# Route Optimizer (`routeopt`) Agent Instructions

This repository implements `routeopt` (Route Optimizer; Cargo package, library crate, and CLI binary `routeopt`), a generic, multi-target, multi-port cross-platform CDN route optimizer with a mouse-driven TUI and dynamic OS firewall blocking.

## Architecture Boundaries

- `src/core/` (`mod.rs`, `model.rs`, `config.rs`, `probe.rs`, `engine.rs`) and `src/platform/` (`mod.rs`, `windows.rs`, `macos.rs`, `linux.rs`, `unsupported.rs`) are strictly headless. They must have zero imports from `src/tui/`, `src/cli/`, `ratatui`, or `crossterm` so future GUI frontends can depend on the headless library API without terminal coupling.
- `src/tui/` (`mod.rs`, `theme.rs`, `layout.rs`, `hit.rs`) isolates terminal rendering, palette theming, layout, and mouse/keyboard interaction.
- `src/cli/` (`mod.rs`) owns CLI argument parsing, configuration loading, signal handling, engine lifecycle wiring, and TUI or headless dispatch. `src/main.rs` stays a thin entry point delegating to `routeopt::cli::run()`.
- OS-specific APIs stay isolated behind the traits in `src/platform/mod.rs` (`ConnectionMonitor`, `RouteBlocker`, `ProcessHelper`), with `windows.rs`, `macos.rs`, `linux.rs`, and `unsupported.rs` cleanly separated so each target builds without another platform's crates.
- Keep the binary target-agnostic: do not hardcode any application name in `AppConfig::default()` or runtime defaults (`targets` defaults to empty; users supply targets via `--target` or the Settings UI).

## Runtime Safety Invariants

- Run strictly in the foreground. Do not install background daemons, launch agents, Windows services, or auto-startup entries.
- Closing the terminal or receiving termination signals (`SIGINT`, `SIGTERM`, `SIGHUP`, Windows console close events) must exit the process promptly and release every firewall rule created by the session.
- Every `RouteBlocker` implementation must clean up its dynamic session or firewall anchor both in `shutdown()` and in `Drop`.
- Blocked nodes, quarantined subnets, and cooldowns are strictly session-ephemeral in memory. Closing or exiting clears every firewall rule and never persists or re-applies blocked nodes across sessions (`config.json` persists user configuration only; there is no `state.json` block carryover).
- Windows uses dynamic WFP sessions scoped per target executable when known (`subnet_quarantine` defaults to `true`). macOS uses a dedicated `pf` anchor and Linux a dedicated `nftables` table; both block every process, so `subnet_quarantine` defaults to `false` there to avoid collateral blocking across unrelated apps.

## Build, Verification, and Release Conventions

- Keep `Cargo.toml` at version `0.0.0`; `build.rs` embeds git-derived version metadata and `.github/workflows/build_release.yml` injects the release version on `v*` tags.
- Keep existing template capabilities intact (`docker/`, `cli/nodejs/`, `cli/python/`, `.devcontainer/`, `.github/`, `Makefile`, `README*.md`, and all README badges).
- Never touch real user config directories, OS firewall state, or live processes in automated unit or integration tests; use temporary directories and mock or dry-run backends. The exceptions are `scripts/e2e_block.py`, `scripts/e2e_sudo.py` and the `#[ignore]`d live tests in the platform backends, which drive the real firewall and run only in the `Live Blocking` CI job on throwaway runners.
- Run these checks before opening or updating a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all
cargo build --locked
cargo package --locked --allow-dirty
pre-commit run -a
```

- Starting the interactive TUI without Administrator or root rights asks for them: a UAC prompt on the user's desktop on Windows, a `sudo` password prompt elsewhere. When you run the binary yourself, pass `--dry-run`, `--headless` or `--no-elevate`.
- Use short English Conventional Commits for commit messages and PR titles, without implementation details.
