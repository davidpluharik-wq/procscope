# procscope

[![CI](https://github.com/davidpluharik-wq/procscope/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/procscope/actions/workflows/ci.yml)

Read-only Linux process-tree explorer with cgroup grouping, file descriptor
listing, socket attribution and deterministic text or JSON snapshots.

## Purpose

`procscope` reads a Linux proc filesystem root and turns it into a small set of
inspectable views: a flat process table, a parent/child forest, cgroup groups,
open file descriptors and a socket table with owning processes attached. It is
a single dependency-free command that works against the live `/proc` or against
a synthetic proc tree checked into a repository, which makes its output useful
for debugging, diagnostics and reproducible examples without root access or
kernel changes.

## Problem

Finding out which process owns a listening port usually means jumping between
`ps`, `/proc/<pid>/cgroup`, `/proc/<pid>/fd`, `/proc/<pid>/net/*` and a shell
loop that matches socket inodes to file descriptor links. The information is
all there, but it is spread across several files and formats, and the tools
that summarize it differ between machines. `procscope` reads those files in one
pass, attributes sockets to processes, and prints the same deterministic tables
or JSON whether it is pointed at `/proc` or at a fixture tree.

## Features

- **Process table** (`ps`) with PID, parent PID, UID, state, thread count, RSS
  and command line, sorted by PID.
- **Process forest** (`tree [PID]`) showing parent/child relationships with
  two-space indentation and optional focus on one PID and its descendants.
- **Cgroup grouping** (`cgroups`) with one row per cgroup path, a process count
  and sorted PIDs; missing cgroup data is grouped under `(unknown)` at the end.
- **File descriptor listing** (`fds PID`) with each descriptor number, target
  and classification (`file`, `socket`, `pipe` or `anon`).
- **Socket attribution** (`sockets`) from `/proc/net/tcp`, `tcp6`, `udp`,
  `udp6` and `unix`, with decoded IPv4/IPv6 endpoints, port numbers, TCP/UDP
  state names and owning processes matched through `socket:[inode]` links.
- **Filters** for `sockets` by protocol and by owning PID.
- **Snapshots and stats** (`snapshot`, `stats`) combining processes, forest,
  cgroups and sockets, with totals for threads, RSS and attributed sockets.
- **JSON output** on every command with `--json`, accepted before or after the
  subcommand and excluded after `--`.
- **Safe defaults**: strictly read-only, no network access, no signal or process
  control, and no hard dependency on `/proc` being mounted.
- **Deterministic example tree** in `examples/proc`, verified by the test suite
  and used by the README console blocks.

## How it works

### Process metadata

Each numeric directory under the proc root is treated as a process. `stat`
supplies the state, parent PID, thread count, start time and virtual size
fallback; `status` supplies the name, UID/GID, RSS and thread count; `comm`
and `cmdline` supply the display name and command line. When `cmdline` is empty
the command is shown in brackets, as in `[kthreadd]`. `exe` and `cwd` are read
as symlink targets without following them. Directories that disappear or cannot
be parsed are skipped, so one unreadable process does not abort a listing.

### Process forest and cgroups

The forest is built from parent PID links after all processes are loaded. Any
process whose parent is absent (or that lists itself as parent) becomes a root.
Each node carries the same process fields plus a sorted `children` list; a PID
argument restricts the forest to that process and its descendants and exits 1
if the PID is missing.

Cgroup paths come from the `cgroup` file, preferring the unified
`0::/path` hierarchy and otherwise using the first well-formed entry. Processes
with no usable cgroup file are grouped under a `null` path, which the text
renderer prints as `(unknown)` after all named groups.

### Socket attribution

Socket rows are parsed from the proc root's `net/` directory. IPv4 addresses
are stored little-endian and IPv6 addresses as four little-endian 32-bit
words; `procscope` reverses them and formats ports in decimal. TCP states use
their `/proc/net/tcp` names (`LISTEN`, `ESTABLISHED`, and so on); UDP rows with
state `07` are labeled `UNCONN`. Unix socket rows keep their raw hex state and
may have no path.

To attribute ownership, every `fd` directory is scanned for symlinks whose
target has the form `socket:[inode]`. Matching inodes receive an `owners` list
of `{"pid", "name", "command"}` objects sorted by PID. Inodes without a visible
owner remain in the table with an empty list and are counted as unattributed.

### Snapshots

`stats` and `snapshot` collect processes, cgroups and sockets once per run and
derive counts from the same data. Thread and RSS totals sum over all
processes; a missing RSS value contributes zero and is displayed as `-` in text
tables. Collection is read-only and not atomic across files: a process that
exits during a scan can make individual fields unavailable, and the tool
skips what it cannot read.

## Requirements

- Python 3.9 or newer. No third-party packages; everything comes from the
  standard library.
- A Linux-style proc filesystem layout for the given root: numeric PID
  directories with `stat`, optional `status`/`comm`/`cmdline`/`cgroup`/`exe`/
  `cwd`, optional `fd` directories and optional `net/tcp`, `net/tcp6`,
  `net/udp`, `net/udp6` and `net/unix` files.
- No root access is required to inspect processes you own; other processes may
  hide their `fd`, `exe` and `cwd` entries, which simply produces fewer
  attributed sockets and `-` fields.

The tool works entirely offline and never opens a network connection.

## Installation

From a checkout of this repository:

```bash
python -m pip install .
# or, isolated:
pipx install .
```

`procscope --version` prints `procscope 0.1.0`.

For development:

```bash
python -m pip install -e .
python -m unittest discover -s tests -t .
```

## Quick start

Run against the live proc filesystem:

```bash
procscope ps
procscope tree 1
procscope cgroups
procscope sockets --protocol tcp
procscope fds 1
procscope stats
procscope --json snapshot
```

The repository ships a deterministic synthetic proc tree so every command can
be tried without touching the host. These console blocks are reproduced from
`examples/proc` by the test suite:

```console
$ procscope ps --root examples/proc
pid  ppid   uid  state     threads  rss_kb  command
  1     0     0  sleeping        1   10240  /sbin/init
  2     0     0  sleeping        1       -  [kthreadd]
 50     1   101  sleeping        1    3072  /usr/sbin/dnsmasq --no-daemon
100     1     0  sleeping        1    5120  /usr/sbin/sshd -D
200   100  1000  sleeping        1    4096  sshd: demo
300     1     0  sleeping        1    6144  /usr/sbin/nginx -g daemon off;
301   300    33  running         1    4096  nginx: worker process
500     2     0  idle            1       -  [kworker/0:0]

8 processes
```

```console
$ procscope tree 300 --root examples/proc
300 /usr/sbin/nginx -g daemon off; (sleeping)
  301 nginx: worker process (running)

2 processes
```

```console
$ procscope cgroups --root examples/proc
cgroup                         count  pids
/                                  2  2, 500
/init.scope                        1  1
/system.slice/dnsmasq.service      1  50
/system.slice/nginx.service        2  300, 301
/system.slice/ssh.service          2  100, 200

5 cgroups
```

```console
$ procscope sockets --root examples/proc
protocol  local                remote          state         uid  inode  owners
tcp       0.0.0.0:22           0.0.0.0:0       LISTEN          0   2001  100:sshd
tcp       0.0.0.0:80           0.0.0.0:0       LISTEN          0   3001  300:nginx, 301:nginx
tcp       10.0.0.2:22          10.0.0.5:51422  ESTABLISHED  1000   2002  200:sshd
tcp6      [::]:80              [::]:0          LISTEN          0   3002  300:nginx
udp       127.0.0.53:53        0.0.0.0:0       UNCONN        101   4001  50:dnsmasq
udp6      [::1]:53             [::]:0          UNCONN        101   4002  50:dnsmasq
unix      /run/dnsmasq.sock    -               01              -   4003  50:dnsmasq
unix      /run/systemd/notify  -               01              -   1001  1:systemd
unix      /run/unowned.sock    -               01              -   9000  -

9 sockets (8 attributed)
```

```console
$ procscope fds 301 --root examples/proc
fd  kind    target
 0  file    /dev/null
 1  pipe    pipe:[7001]
 2  pipe    pipe:[7001]
 3  socket  socket:[3001]
 4  file    /var/log/nginx/access.log
 5  file    /var/log/nginx/error.log

6 file descriptors
```

```console
$ procscope --json stats --root examples/proc
{
  "ok": true,
  "proc_root": "examples/proc",
  "stats": {
    "processes": 8,
    "cgroups": 5,
    "sockets": 9,
    "attached_sockets": 8,
    "threads": 8,
    "rss_kb": 32768
  }
}
```

## CLI reference

| Command | Purpose |
| --- | --- |
| `procscope ps [options]` | List processes from the proc root sorted by PID. |
| `procscope tree [PID] [options]` | Print the process forest, or one PID and its descendants. |
| `procscope cgroups [options]` | Group processes by cgroup path with counts and PIDs. |
| `procscope sockets [--protocol P] [--pid PID] [options]` | List sockets and their owning processes. |
| `procscope fds PID [options]` | List open file descriptors and target types of one process. |
| `procscope stats [options]` | Show process, cgroup, socket, thread and RSS totals. |
| `procscope snapshot [options]` | Print all views and the stats summary in one document. |

`--root PATH` selects the proc root (default `/proc`) and may be given before or
after the subcommand. `--json` may also appear before or after the subcommand;
everything after `--` is positional and not treated as a flag. `--version`
prints `procscope 0.1.0`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | `tree PID`, `sockets --pid PID`, or `fds PID` named a process that is not present in the proc root. |
| `2` | Usage, validation, invalid proc root or unreadable file descriptor directory; errors go to stderr as `procscope: ...`. |

`fds` on a process without a readable `fd` directory (for example a kernel
thread) exits 2 with `cannot read file descriptors for process N`. An invalid
PID exits 2 with `pid must be a positive integer`.

## JSON output

Statistics from `procscope --json stats --root examples/proc`:

```json
{
  "ok": true,
  "proc_root": "examples/proc",
  "stats": {
    "processes": 8,
    "cgroups": 5,
    "sockets": 9,
    "attached_sockets": 8,
    "threads": 8,
    "rss_kb": 32768
  }
}
```

Every JSON response is an object with `"ok": true` followed by command fields:
`ps` carries `proc_root`, `count` and `processes`; `tree` adds `root_pid`,
`count` and `forest`; `cgroups` carries `count` and `cgroups`; `sockets` adds
`protocol`, `pid`, `count` and `sockets`; `fds` carries `pid`, `count` and
`fds`; `snapshot` carries `proc_root`, `stats`, `processes`, `forest`,
`cgroups` and `sockets`.

Process objects have the fixed key order `pid`, `ppid`, `name`, `command`,
`cmdline`, `state`, `state_name`, `uid`, `gid`, `threads`, `rss_kb`,
`vsize_kb`, `start_time`, `exe`, `cwd`, `cgroup`, `fd_count`. Unknown values
are `null`. Socket objects contain `protocol`, `local`, `remote`, `state`,
`uid`, `inode` and `owners`; each owner is `{"pid", "name", "command"}` sorted
by PID. Descriptor objects contain `fd`, `target`, `kind` and `socket_inode`.

## Configuration

There is no configuration file and no environment variable. Behaviour is
controlled entirely by flags:

| Option | Default | Meaning |
| --- | --- | --- |
| `--root PATH` | `/proc` | Proc filesystem root to read. |
| `--json` | off | Emit pretty-printed JSON instead of text. |
| `--protocol P` | `all` | Filter `sockets` to `all`, `tcp`, `tcp6`, `udp`, `udp6` or `unix`. |
| `--pid PID` | none | Filter `sockets` to those owned by this process. |

## Security notes

- `procscope` is strictly read-only: it opens files under the chosen root for
  reading and calls `readlink` on symlinks. It never writes to procfs, sends
  signals, changes cgroups, or opens network sockets.
- `--root` should point at a trusted proc filesystem or synthetic tree. The
  tool does not sandbox a hostile directory; symlinked files inside it are
  followed when read.
- No privilege escalation is attempted. Entries that cannot be read are
  skipped during collection, and `fds PID` reports an unreadable descriptor
  directory as an error with exit code 2.
- Command lines, paths and Unix socket names are printed as stored in procfs
  and are not escaped for terminal control characters.
- The tool never resolves UIDs/GIDs to user names and collects no credentials.

## Limitations

- Linux procfs layout only; there is no support for other operating systems,
  cgroup v1 controller hierarchy merging, or namespaces beyond what is visible
  under the chosen root.
- A snapshot is not atomic. Processes can exit or sockets can close between
  files being read, and the result reflects whatever was readable during that
  pass.
- Only `tcp`, `tcp6`, `udp`, `udp6` and `unix` tables are parsed; other
  protocols such as packet or netlink sockets are not listed.
- Socket ownership depends on readable `fd` links. Processes owned by other
  users or without permission to read `fd` show up as unattributed sockets.
- Unix socket states are shown as raw hex values, and address decoding covers
  standard IPv4/IPv6 representations only.
- There is no live watch mode, filtering for `ps`/`tree`, sorting option or
  process control; each invocation is a one-shot report.

## Development

- `python -m unittest discover -s tests -t .` runs the test suite.
- `python tools/make_demo.py --check` verifies the checked-in example proc tree.
- `python scripts/check_readme.py` verifies the documented console output.
- `ruff check .` and `ruff format --check .` run the style checks.

## License

MIT. See [LICENSE](LICENSE).
