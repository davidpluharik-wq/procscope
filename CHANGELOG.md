# Changelog

## 0.1.0 — 2026-12-16

Initial release.

- `procscope ps`, `tree [PID]`, `cgroups`, `sockets`, `fds PID`, `stats` and
  `snapshot` read a proc filesystem root without writing to it; `--root` and
  `--json` are accepted before or after the subcommand.
- Process metadata from `stat`, `status`, `comm`, `cmdline`, `cgroup`, `exe`
  and `cwd` with PID sorting, a parent/child forest and cgroup grouping.
- File descriptor classification (`file`, `socket`, `pipe`, `anon`) and socket
  attribution through `socket:[inode]` links with protocol and PID filters.
- IPv4, IPv6 and Unix socket tables decoded into readable endpoints and states,
  with owners sorted by PID.
- Combined snapshots and stats totals for processes, cgroups, sockets,
  attributed sockets, threads and RSS.
- Deterministic synthetic proc tree in `examples/proc`, README drift checks and
  a CI matrix for Python 3.9, 3.11, 3.13 and 3.14.
- Python 3.9+, zero runtime dependencies, 137 unit tests; MIT licensed.
