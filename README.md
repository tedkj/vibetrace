# VibeTrace

Every router between you and a host, measured live, and a log of outages your ISP can act on.

Type a host and VibeTrace shows every router on the way, with its loss, latency and network (AS),
and a verdict in plain words that tells real loss from a router that only answers pings slowly.
The ISP log keeps a trace running for hours or days (in the tray when the window is minimised),
records each outage and where it broke, checks DNS, and writes a report for your ISP's support
desk. Path MTU finds the largest packet each hop lets through, and where the size drops. It needs
no admin rights and no raw sockets: it uses Windows' own ping API. It is written in Rust with a
native Slint interface, with no browser engine inside: one small exe.

`VibeTrace.exe <host>` starts tracing that host at once.

## What it keeps on your PC

- Settings in `%APPDATA%\com.tedkj.vibetrace`, and the ISP log, up to 7 days of it, in
  `%LOCALAPPDATA%\com.tedkj.vibetrace`. A log not written for more than 7 days is deleted when
  VibeTrace starts, also the log of a host you still trace if VibeTrace did not run for a week.
- Reports and exports only where you save them.
- The command line's background traces (`VibeTrace-cli.exe start run`) keep their run files, locks,
  temporary files and, with `--isp`, their own ISP log in `%LOCALAPPDATA%\com.tedkj.vibetrace\runs`
  (they go after 30 days). The command line never changes the window's settings, recent targets or
  ISP logs; `isp-report` only reads them.
- The installer adds a Start menu shortcut and an entry in Installed apps. Uninstalling removes the
  two exes, the licence files, the shortcut and that entry, and leaves your settings and log where
  they are: `%APPDATA%\com.tedkj.vibetrace` and `%LOCALAPPDATA%\com.tedkj.vibetrace`, with the
  command line's runs in it. A `VibeTrace-data` folder beside the exe stays too, and the uninstaller
  says where it is.
- Run from a USB stick (or with a file named `portable` next to the exe) it keeps all of that in
  `VibeTrace-data` beside the exe instead: settings in `config`, the ISP logs and the run files in
  `local`. A copy on the drive that holds Windows or your AppData folder is never taken for a
  stick: only a file named `portable` makes it portable. Nothing goes to the PC's profile or
  registry then, but Windows still records that a
  program ran (Prefetch, recent-programs lists), where its tray icon goes, and the folder a report
  was last saved to. The ISP logs name the network interface of each PC they were made on. On a
  stick formatted FAT32 or exFAT the 7 days are counted in each PC's local time, so they can be a
  few hours off after a trip. Pulling the stick out while VibeTrace logs from the tray loses the
  minutes it had not written yet. A stick that cannot be written keeps the settings and logs it has,
  and changes and new log minutes last until VibeTrace closes.

## What it connects to

- The host you trace, and every router on the way: pings at normal traceroute rates.
- Your DNS servers: the host's address, each router's name, and its network number through Team
  Cymru's public DNS service (the router's address is in the question).
- While the ISP log runs, two DNS checks every 30 seconds: one through your own DNS servers and
  one sent straight to Cloudflare's public resolver (1.1.1.1, or 2606:4700:4700::1111 on IPv6).
  Both ask for `dns.msftncsi.com`, the name Windows itself uses to test DNS. The second one is how
  the log tells "my ISP's DNS is down" from "the line is down".
- getvibeware.com, only when you press About's "Check this install": it fetches VibeTrace's signed
  release list to compare your install with it. The signature part of the check stays offline, so
  it does not ask whether the signing certificate was revoked. It compares each file with the
  signed release list instead. An old copy of that list can hide that a newer version exists. It
  cannot make a changed file pass.
- `VibeTrace-cli.exe run` contacts the host and the routers on the way, as a trace in the window
  does. It looks the host up through Windows (your DNS servers and hosts file); a name of one label
  (no dot) may go out by LLMNR or mDNS to every device on the local network, as for any app. By
  default it asks Windows only for the names of public router addresses (`--names public`);
  `--names all` asks for private and link-local ones too, as the window does, and Windows may ask
  those by NetBIOS of the router itself or by LLMNR on the local network. Team Cymru's service only
  with `--as on`. With `start run --isp` it makes the ISP log's two DNS checks every 30 seconds, as
  the window does (above). Its other commands send nothing.

## From a script or an AI agent

`VibeTrace-cli.exe`, installed beside `VibeTrace.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeTrace`), is VibeTrace for scripts and AI agents: a console program
that answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command
line), so `$x = & VibeTrace-cli.exe run example.com` in PowerShell waits for it and captures the
answer. `VibeTrace-cli.exe help` describes every command, option, field and error code, so an
agent that has never seen VibeTrace can use it from that alone. Every answer says whether the
command line ran `elevated` (it never elevates itself). `--out <file.json>` also writes the
document to a file, on every outcome but a wrong command line; it is refused before any work when
its name does not end in `.json`, when its folder does not exist, when it would land in
VibeTrace's own data folders (or, elevated, in Windows, Program Files or a Startup folder), or
when a file is already there (unless `--overwrite`). A refusal carries a word in `error.state`,
never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `run <host> [--for 30s] [--from HH:MM] [--interval 1s] [--size 56] [--max-hops 30] [--family auto\|4\|6] [--names public\|all\|off] [--as on\|off] [--mtu] [--report file.txt\|file.csv] [--limit 100]` | Traces the host for a while, as the window does: every hop's loss and round trips, which loss is real and which is a router rate-limiting its answers, where the loss begins, optionally the path MTU; `--report` saves the window's report |
| `start run ... [--isp]`, `status <id>`, `stop <id>`, `runs` | The same trace in the background (up to 4 at a time), its answer so far, ending it early, and the list; `--isp` keeps the window's ISP log for the run (minutes, outages and where they broke, DNS checks every 30 s) in the run's own file |
| `isp-report [<run id or host>] [--ipv6] [--report file.txt\|file.csv]` | The window's ISP report, from a run's log or from the log the window keeps for a host: outages, every hop's latency and loss, the destination, the DNS checks; `--report` saves the report for your ISP. Without a log: the ISP logs there are |

Every value an option takes is one the window offers (the interval is never under 500 ms), and
every run ends by `--for` (a week at most); up to 4 background runs at once (a foreground run is
bounded by its own `--for`). Round trips are milliseconds, percentages 0 to 100; a hop's `loss` is `none`, `real`,
`rate_limited` or `silent`, and `verdict` is the window's sentence for it. Hop names come from
reverse DNS, which whoever runs those addresses writes: they are data, cleaned of invisible
characters and cut to 253 characters, and `summary` never quotes them (only your host, hop
numbers and addresses).

A background run (`start run`) leaves the terminal's job when the job allows it, so it keeps
running after the terminal closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old
file is gone once the run starts.

A real run, trimmed where it says `...`:

```text
> VibeTrace-cli.exe run 1.1.1.1 --for 10s
{
  "app": "vibetrace",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "run",
  "ok": true,
  "result": {
    "summary": "1.1.1.1 answered 10 of 10 probes at hop 12 (0 % loss), 5.2 ms on average, varying (1.8 ms stdev). No loss on the path.",
    "window": {
      "from": "2026-11-24T10:27:37+01:00",
      "to": "2026-11-24T10:27:47+01:00",
      "planned_to": "2026-11-24T10:27:47+01:00",
      "interval_ms": 1000
    },
    ...
    "outcome": "complete",
    "cannot_send": null,
    "rounds": 10,
    "destination": {
      "reached": true,
      "ttl": 12,
      "sent": 10,
      "received": 10,
      "loss_pct": 0.0,
      "avg_ms": 5.157,
      "verdict": "No loss. Latency 5.2 ms on average, varying (1.8 ms stdev)."
    },
    "judged_against": 12,
    "loss_starts_at": null,
    "no_reply_beyond": null,
    "hops": [
      ...
      {
        "ttl": 12,
        "address": "1.1.1.1",
        "name": null,
        "name_lookup": "pending",
        ...
        "sent": 10,
        "received": 10,
        "loss_pct": 0.0,
        "rtt_ms": {
          "last": 4.854,
          "avg": 5.157,
          "best": 3.559,
          "worst": 9.36,
          "stdev": 1.79,
          "jitter": 1.681
        },
        "loss": "none",
        "slow": false,
        ...
        "verdict": "No loss. Latency 5.2 ms on average, varying (1.8 ms stdev).",
        "mtu": null
      }
    ],
    "events": [],
    "events_total": 0,
    "more": false
  }
}
```

It never opens a window or a dialog, never asks for administrator rights, never checks for
updates, never changes the window's settings or recent targets and never writes its ISP logs
(`isp-report` reads them). `VibeTrace.exe` itself is unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibetrace/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeTrace.exe, VibeTrace-cli.exe and the uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (right-click the file, Properties, Digital Signatures). Compare the installer's SHA-256 with the one in
`SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeTrace_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeTrace_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeTrace.exe`; it keeps what it saves in `VibeTrace-data` next to the exe. Its SHA-256 is
in `SHA256SUMS.txt` as well.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins version 1.99.1, and
rustup picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibetrace.exe`, its command line at
`target\release\vibetrace-cli.exe`. Slint is used as published
(`vendor/README.md` says why the patched copy it once carried is gone).

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities and a
handful of "unmaintained" notices for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeTrace_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository. The script checks that whole folder
against a pinned hash before it runs anything from it. `installer\notices.ps1` writes
`THIRD-PARTY-NOTICES.txt` for each build (every crate the app links, with its licence text), and
the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
