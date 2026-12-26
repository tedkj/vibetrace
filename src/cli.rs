//! The command line, for scripts and AI agents: `VibeTrace-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibetrace-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write. It traces as the
//! window does, with the window's own engine: the trace (`trace::Session`, one prober per hop
//! through Windows' ICMP API), the names and AS lookups (`resolve::Resolver`), the window's view of
//! the path (`view::path`: the verdicts, which loss is real and which is a router rate-limiting its
//! answers), the path MTU scan (`mtu::MtuRun`) and the window's reports (`report::text`, `csv`).
//!
//! `run` is a trace of one host for a while (in the foreground, or detached with `start run`;
//! `status`, `stop` and `runs` follow a background run through the family's run machinery,
//! `cli_runs`). `start run --isp` keeps the window's ISP log for the run (its minutes, outages and
//! DNS checks, made by the window's own code: `controller::log_lines`, `Trace::start_log`,
//! `record_dns`, `end_log`) in the run's own side file, never in the window's logs; `isp-report`
//! makes the window's ISP report (`ispreport::aggregate`, `text`, `csv`) from a run's log or from
//! a log the window kept, read only.
//!
//! Outside text: every hop's name comes from reverse DNS, which whoever controls that address range
//! writes, and the AS names from the registry; ICMP answers come from anyone on the path. Names go
//! into string values only, cleaned and capped as the window shows them; a `summary` names only the
//! caller's own host, hop numbers and addresses, never a name from the network.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` and `--report` checked before any work,
//! the panic document; `cli_guard`: the path rule and the writers). An error's `message` is always
//! one of the fixed sentences here or in the shared files: what the caller typed and what came from
//! outside goes beside it, in `path`, `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::csvformat::CsvFormat;
use crate::dnscheck::{Check, DnsChecker, Which};
use crate::isplog::{Record, RunRec};
use crate::mtu::{HopState, Mtu, MtuRun, Plan, Why};
use crate::resolve::{self, Ask, Family, Known, Lookup, Resolver};
use crate::stats::{LossClass, Responder};
use crate::trace::{EventKind, Network, Opts, Session, Trace, WallClock};
use crate::view::{self, HopView, PathView};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The background run's own command (`start` starts it): not in `help`, not for people.
pub const CHILD: &str = "_detached";
/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeTrace; this is a bug.";
/// `--for`'s default: the verdict's tolerance needs rounds (the plan's choice against 10 s).
const DEFAULT_FOR_MS: u64 = 30_000;
/// The window's intervals (`INTERVALS_MS`), sizes (`SIZES`) and hop limits (`MAX_HOPS`), as the
/// options take them.
const INTERVALS: &[&str] = &["500ms", "1s", "2s", "5s"];
const SIZES: &[&str] = &["56", "512", "1400"];
const HOP_LIMITS: &[&str] = &["15", "30", "64"];
/// The window's probe timeout (`Prefs::opts`).
const TIMEOUT_MS: u32 = 2000;
/// How often a trace looks at the engine (the window: 200 ms) and a background one for a stop.
const POLL_MS: u64 = 250;
const SAVE_MS: u64 = cli_runs::SAVE_EVERY_MS;
/// Lookups that could not be answered are asked again this often (the window's 30 s).
const RETRY_MS: i64 = 30_000;
/// After the trace, names still on their way are waited for at most this long (the window's own
/// 5 s linger).
const LATE_NAMES_MS: i64 = 5_000;
/// The path MTU scan starts once the path has shown itself this many rounds (the plan's rule).
const MTU_AFTER_ROUNDS: u32 = 5;
/// A host at most this long (a DNS name's limit; the window's recent targets keep the same).
const HOST_CAP: usize = 253;
/// A hop's name (reverse DNS) and an AS name, at most this many characters (a DNS name; the
/// registry's names are short).
const NAME_CAP: usize = 253;
const AS_NAME_CAP: usize = 120;
/// The host in a `summary`, cut to this many characters.
const SUMMARY_HOST: usize = 60;
/// `--limit` for the path's events: default and ceiling.
const EVENTS_DEFAULT: u64 = 100;
const EVENTS_MAX: u64 = 1000;
/// The most a run file may hold: above VibeTrace's own biggest (64 hops of 16 responders, every
/// name 253 four-byte characters, 1000 events: under 2 MB; the test
/// `the_biggest_run_file_fits_the_read_cap` builds it).
const RUN_FILE_CAP: u64 = 4 * 1024 * 1024;
/// How far from now a background copy's start time may be (`--at`): a run starts within a day
/// (`--from` is today, a minute late at most).
const COPY_TIMES_MS: i64 = 25 * 3600 * 1000;
/// Live runs at most: the family's four (the window is one trace per window and opens as many
/// windows as the person likes; each run is paced exactly as one window). A fifth `start` is
/// `busy`.
const RUN_CAP: usize = cli_runs::DEFAULT_CAP;
/// `--for` at most: a week, the ISP log's own ring (the window traces until Stop; every job here has an end).
const MAX_FOR_MS: u64 = 7 * core::DAY_MS;
/// The ISP log's side file in the runs folder: `<id>.isp`, and after a ring rewrite `<id>.isp<n>`
/// (the newest generation is the log).
const ISP_KIND: &str = "isp";
/// `isp-report`: outages listed by default and at most, and logs listed at most.
const OUTAGES_DEFAULT: u64 = 50;
const OUTAGES_MAX: u64 = 1000;
const LOGS_MAX: usize = 200;

// Keep one copy of the key allocation code for all report fields.
#[inline(never)]
fn report_key(name: &str) -> String {
    name.to_owned()
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$((report_key($k), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const LOSS_VALUES: &[&str] = &["none", "real", "rate_limited", "silent"];
const NAME_VALUES: &[&str] = &["found", "none", "failed", "pending", "not_asked", "private", "off"];
/// `--names`: public hop addresses' reverse names (the default), every hop's (the window's way),
/// or none.
const NAMES_WORDS: &[&str] = &["public", "all", "off"];
const AS_VALUES: &[&str] = &["found", "none", "failed", "pending", "not_asked", "private", "off"];
const OUTCOME_VALUES: &[&str] = &["complete", "stopped", "cannot_send"];
const EVENT_VALUES: &[&str] = &["route_change", "loss_burst", "unreachable"];
const MTU_STATE_VALUES: &[&str] = &["waiting", "probing", "done", "not_measured", "lossy", "silent"];
const WHY_VALUES: &[&str] = &["frag_needed", "silent", "refused", "cache"];
/// Where an ISP log's outage broke: the window's zone codes (`isplog::Zone::code`), "" for a code
/// that is none of them.
const ZONE_VALUES: &[&str] = &["computer", "router", "network", "isp-edge", "isp", "beyond", "past-edge", "destination", ""];

const RUN_RESULT: &str = "summary (the host as given, cut to 60 characters, hop numbers and addresses; never a name from the network; a failed or stopped background run says so first), window { from, to, planned_to, interval_ms } (to: when the trace really ended, or its last saved moment while it goes or after it failed; planned_to: the end --for set), target { host (cleaned as the window's target box cleans it), address, family (4 | 6) }, options { size, max_hops, timeout_ms, names, as, mtu }, started (the probing has begun: false while a background run waits for --from), outcome (of outcome_values; null while a background run goes on, or when it failed), cannot_send (Windows' words when probes could not leave this computer: no route, no IPv6; else null), rounds, destination { reached, ttl, sent, received, loss_pct, avg_ms, verdict (the window's sentence for the destination, or for the last hop that answers when the destination does not; null before any answer) }, judged_against (the hop every other is judged against: the destination, an unreachable end or the last hop that answers; its ttl or null), loss_starts_at (the ttl where real loss begins, or null), no_reply_beyond (a ttl: later hops were probed and never answered; else null), hops [ { ttl, address (null: no reply), name (reverse DNS: the network's own words, cleaned of invisible characters and cut to 253; null when none), name_lookup (of name_lookup_values), as_number, as_name (at most 120 characters), as_lookup (of as_lookup_values), sent, received, unreachable_replies (how many of received said the destination cannot be reached), loss_pct, rtt_ms { last, avg, best, worst, stdev, jitter } (without the unreachable_replies, unless the hop gave no other), loss (of loss_values: real is loss carried on to the end; rate_limited is a router answering pings slowly or rarely, the path is fine), slow (answers slower than a later hop: slow to reply, traffic is not delayed), slow_against_ms, unreachable { status, words } (this hop ends the path saying the destination cannot be reached; else null), destination (true at the destination's hop), responders [ { address, name, replies, share_pct } ] (the addresses this hop answered from, at most 16: a load-balanced hop has several), other_replies, verdict (the window's sentence for this hop), mtu { bytes, at_least, inferred, state } (with --mtu, for the hops the scan covers; else null) } ], events [ { at, ttl, kind (of kind_values), from, to, count, ended, status, text } ] (route changes, loss bursts on the path and unreachables, newest first, at most --limit), events_total, more, path_mtu { started, done, probes, bytes (the path MTU: the largest packet, IP bytes, that gets to the last hop), at_least, stops_at_ttl (the last hop that answers, when the destination does not: the rest of the way could not be measured; else null), drops [ { ttl, after_ttl, bytes, above, why (of why_values), from, next_hop_mtu, status, silent_between } ], error } (with --mtu only), isp { minutes, held, outages, unwritten } (with start run --isp only: minute and outage records written to the run's ISP log so far, the minutes the log holds now (fewer once it was trimmed to its newest 12 MB), and records that could not be written; isp-report <run id> makes the report).";

const RUN: Cmd = Cmd {
    name: "run",
    purpose: "Trace the route to a host for a while, as the window's Trace does: every router on the way with its loss and round trips, which loss is real and which is only a router rate-limiting its answers, and where the loss begins.",
    args: &[Arg {
        name: "host",
        ty: Type::Text("host"),
        required: true,
        many: false,
        meaning: "The host to trace: a name or an address (IPv4 or IPv6), as the window's target box takes it (a pasted web address or host:port is cut down to its host). At most 253 characters; not a broadcast (the limited one, or that of a subnet this computer is on), multicast or unspecified address; not named like a command.",
    }],
    options: &[
        core::for_opt("30s", MAX_FOR_MS, "How long to trace (from --from when given), up to a week (168h)."),
        Opt::value("--from", Type::TimeOfDay, Def::None, "Wait until this local time today, then start. A time up to a minute ago starts at once; one longer ago is a usage error (never tomorrow). Default: start now."),
        Opt::value("--interval", Type::Durations(INTERVALS), Def::Text("1s"), "How often every hop is probed: one of the window's intervals (500ms is the fastest). Each probe waits at most 2 s for its answer."),
        Opt::value("--size", Type::Words(SIZES), Def::Text("56"), "The ICMP payload in bytes: one of the window's sizes."),
        Opt::value("--max-hops", Type::Words(HOP_LIMITS), Def::Text("30"), "The most routers probed: one of the window's hop limits."),
        Opt::value("--family", Type::Words(&["auto", "4", "6"]), Def::Text("auto"), "Which address a name resolves to: the system's first answer, IPv4 or IPv6. An address is traced as written (one of the other family is not_found, state no_address)."),
        Opt::value(
            "--names",
            Type::Words(NAMES_WORDS),
            Def::Text("public"),
            "Reverse DNS names of the hops, asked through Windows (this computer's DNS servers). public: of public hop addresses only (a private, link-local or other special address's name_lookup says private). all: every hop's, as the window does; for a private or link-local address Windows may ask the router itself by NetBIOS, or every device on the local network by LLMNR. off: none.",
        ),
        Opt::value(
            "--as",
            Type::Words(&["on", "off"]),
            Def::Text("off"),
            "AS numbers and names of the public hop addresses, through Team Cymru's DNS service (asn.cymru.com, asked through this computer's DNS servers: every public hop address goes to that service). Off by default here; the window's own default is on.",
        ),
        Opt::flag(
            "--mtu",
            "Also find the path MTU, as the window's Path MTU does: the largest packet (IP bytes, don't-fragment set) that gets to each hop, and where it drops. It starts once five rounds have shown the path and ends with the trace; one probe at a time, at least 250 ms apart and 1 s apart to the same hop, 200 probes at most. It teaches Windows' path cache only what a router said (\"fragmentation needed\"), as any full-size packet to that host would; nothing else changes.",
        ),
        Opt::value(
            "--report",
            Type::File(&[".txt", ".csv"]),
            Def::None,
            "Also save the window's report at the end: .txt (aligned text, as the window's Save report) or .csv (every statistic, in this computer's list separator and decimal symbol, for Excel). Hop names in it are the network's own words, cleaned as the window cleans them; text a spreadsheet would run as a formula starts with an apostrophe. Written into a temporary file inside that folder and moved in, never replacing a file (unless --overwrite); if it cannot be written the run ends with error partial, its numbers kept. The same rules as --out, but the name ends in .txt or .csv.",
        ),
        core::limit(1, EVENTS_MAX, EVENTS_DEFAULT, "How many of the path's events are listed (newest first)."),
        Opt::flag(
            "--isp",
            "start run only: keep the window's ISP log for this run, as the window's ISP log does: every minute's numbers per hop, each outage and where it broke (your router, the ISP's edge, inside the ISP, beyond), and two DNS checks every 30 s (dns.msftncsi.com through Windows' resolver, and straight to the public resolver 1.1.1.1, or 2606:4700:4700::1111 for an IPv6 trace), so a DNS failure is told from a line that is down. The log is the run's own side file in the runs folder (never the window's logs; the newest week or 16 MB kept, as the window keeps its own); isp-report <run id> makes the report for the ISP from it.",
        ),
    ],
    examples: &["run example.com", "run 1.1.1.1 --for 2m --mtu", "run eu1.game.example --from 20:00 --for 30m --report C:\\Temp\\trace.txt"],
    result: RUN_RESULT,
    notes: &[
        "The host is looked up once, before any wait (start: before it answers). Every hop gets one probe per --interval; a hop whose probe waits out its 2 s takes every other interval. A run ends by --for; then names still on their way are waited for up to 5 s, as the window waits for them.",
        "Sent: ICMP echo requests (pings with a limited time to live) to the host, which make every router on the way answer: that is what run measures, so each of them sees this computer's probes. The host is looked up through Windows (its DNS servers and hosts file); a name of one label (no dot) may go out by LLMNR or mDNS to every device on the local network, as for any app on this PC. Hop names (--names) and AS numbers (--as) are asked as their options say.",
    ],
    values: &[("loss", LOSS_VALUES), ("name_lookup", NAME_VALUES), ("as_lookup", AS_VALUES), ("outcome", OUTCOME_VALUES), ("kind", EVENT_VALUES), ("mtu.state", MTU_STATE_VALUES), ("why", WHY_VALUES)],
    startable: true,
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start run example.com --for 8h --interval 5s --report C:\\Temp\\trace.csv"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process), from, to } (from and to as planned). start answers only once the background copy holds its place, so ok means the run has begun (or waits for --from). The host is looked up by start itself: a name that does not resolve is answered at once (not_found).",
    notes: &[
        "A background copy of VibeTrace-cli.exe does the trace (no window, not tied to the caller). Its file holds the run's document (as run answers, plus state (waiting | running | done | stopped | failed) and run), rewritten whole at least every 5 seconds. While the run goes on its file is replaced whole now and then: a reader that finds it missing for an instant should try once more. Run files live in the app's runs folder (or at start's --out) and go after 30 days. A link at VibeTrace's own runs folder (or at its data folder) refuses every background run (state link).",
        "At most 4 background runs go on at once (the window opens a trace per window; each run is paced exactly as one window): at the cap start is refused with error busy (state cap) and the live runs' ids in error.items. The cap counts background runs only; a foreground run is bounded by its own --for.",
        "With --isp the run keeps the window's ISP log in its own side file in the runs folder (<id>.isp, <id>.isp<n> after the log was trimmed to its newest week or 16 MB), written a minute at a time and readable while it is written; a run that is killed keeps what was written up to its last minute. The log goes with the run's other files after 30 days. A trimmed log is written whole under a temporary name and renamed into place, so a reader never finds an empty or half one. If the log cannot be begun the run does not begin (error io, state isp_failed); if its next part cannot be made at the cap, logging stops there and the trace goes on; records that could not be written by the end make the run partial (state isp_unwritten).",
        "A background run's --report file is written when it ends, through a temporary file inside its own folder (a run killed mid-write can leave a ~<hex>.tmp there), never replacing a file unless --overwrite was given.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261124-140000-3fa2"],
    result: "As run answers, rebuilt from the run file (every field checked, summary and every verdict made again from the numbers, nothing else of the file printed), plus state, run, stale (true when a going run's process is gone), quiet_ms (how long a going run's file has not been rewritten), error { code, message, state } when the run ended with one (io, state ended_unfinished: its process ended before it finished), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), and source: \"file\" when a path was given. A run that ended but whose last save did not land is answered in the state it ended in, its summary saying the numbers are from the save before (runs says the same). A file that is not a VibeTrace run file is refused (state not_run_file).",
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261124-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, state, stale, from, to, host, address, summary } ]; runs_total; more; cut (true when the runs folder holds more files than one listing reads: runs_total is then only a lower bound, and newer runs may be left out); skipped (files that are not VibeTrace run files).",
    ..core::RUNS
};

const ISP_REPORT: Cmd = Cmd {
    name: "isp-report",
    purpose: "The window's ISP report: what was measured, every outage and where it broke, every hop's latency and loss, the destination hour by hour, the DNS checks; from the log of a background run started with --isp, or from the ISP log the window keeps for a host. Without a host or run id: the ISP logs there are. Reads only: it sends nothing and changes no log.",
    args: &[Arg { name: "log", ty: Type::Text("host or run id"), required: false, many: false, meaning: "A background run's id (its --isp log), or a host the window has logged (its log of that host, as the window names it: the host as typed in its target box). Left out: every ISP log there is, with its span." }],
    options: &[
        Opt::flag("--ipv6", "With a host: the window's log of its IPv6 trace (default: the IPv4 one)."),
        Opt::value("--report", Type::File(&[".txt", ".csv"]), Def::None, "Also save the window's ISP report: .txt (for a support desk, as the window's ISP report) or .csv (every number, in this computer's list separator and decimal symbol). Text a spreadsheet would run as a formula starts with an apostrophe. The same rules as --out, but the name ends in .txt or .csv."),
        core::limit(1, OUTAGES_MAX, OUTAGES_DEFAULT, "How many outages are listed (newest first); outages_total counts them all."),
    ],
    examples: &["isp-report", "isp-report 20261124-140000-3fa2 --report C:\\Temp\\isp.txt", "isp-report 1.1.1.1"],
    result: "With a log: summary (numbers only: span, outages, loss, DNS failures; never a name from the log), source (run | window), log (the log file read), target (the host the report is for: the host asked by its own name when the log holds its runs, otherwise the host the log's newest run record names; cleaned: a log is a file another program could have written, its text is data), family (4 | 6), span { from, to } (null without minutes), minutes, gaps [ { from, to } ] (stretches of a minute or more without records: the PC asleep or off; at most 50, newest), gaps_total, runs (run records: the log began or its options changed), outages [ { from, to (null while it lasts), length_s, ongoing, ttl (the hop it was judged at), destination (that hop is the destination), break_ttl, break_address, zone (of zone_values), words (where it broke, in the window's words, cleaned), note } ] (newest first, at most --limit), outages_total, outage_s (all outages' length), destination { ttl, sent, received, loss_pct, avg_ms, p50_ms, p95_ms, p99_ms, worst_ms } (null without minutes at the destination), hops [ { ttl, address, sent, received, loss_pct, avg_ms, p95_ms, worst_ms } ], dns { system { checks, failed }, public { checks, failed } }, skipped (lines that are not records: a line torn by a killed writer, damage), report_file (with --report). Without one: summary, logs [ { source, log, run_id (a run's), host and family (the window's, from its file name), size_bytes, from, to, records, skipped, damaged } ] (at most 200), logs_total, more. Refused: not_found (no such log), damaged (a file that is not a VibeTrace ISP log, or larger than one grows: never read further).",
    values: &[("source", &["run", "window"]), ("zone", ZONE_VALUES)],
    ..Cmd::EMPTY
};

/// The background copy: `_detached <id> <file> run <run's line> --at <ms> --address <ip>`, the
/// start time `start` resolved (`--from`) and the address it looked up in its own options.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    options: &[Opt::value("--at", Type::Number { min: 0, max: i64::MAX as u64 }, Def::None, ""), Opt::value("--address", Type::Text("address"), Def::None, "")],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word VibeTrace and its run machinery can say, beyond core's: VibeTrace's
/// own, the run module's refusals, and the states a run ends in (an older run file's error is
/// rebuilt with them).
const STATES: &[&str] = &[
    "no_such_host", "no_address", "lookup_failed", "special_address", "cannot_probe", "report_failed", "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config",
    "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved", "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    // A runs folder the run machinery refuses answers the guard's walk words (`guard::WALK_STATES`).
    "network", "odd_name", "placeholder", "too_deep",
    // VibeTrace's own folders are not on this PC (a profile kept on a server)
    PROFILE_OFF_PC,
    // The ISP log: a run's log that could not be begun or written; a log that is not one.
    "isp_failed", "isp_unwritten", "damaged",
];

/// VibeTrace's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibetrace",
    title: "VibeTrace",
    exe: "VibeTrace-cli.exe",
    version: crate::VERSION,
    purpose: "Every router between this computer and a host, measured live: loss and round trips per hop, which loss is real and which is only a router rate-limiting its answers, where it begins, and optionally the path MTU; in the background for up to a week with the window's ISP log, and the ISP report for a support desk. It traces the one host it is given and scans nothing.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[RUN, START, STATUS, STOP, RUNS, ISP_REPORT, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Run files named by their path (`status <file>`) are read as input: core lists its read words.
    reads_files: true,
    notes: &[
        "The ISP log: start run --isp keeps it for the run in the run's own file (the window's own logs are never written here); isp-report reads a run's log or a log the window kept, and makes the window's ISP report. A log is read while its writer may still add to it: a minute not written yet is not in the report.",
        "partial, here: a run whose --report file could not be written, or whose ISP log could not take every record (isp_unwritten); its numbers are kept and exact. A run that ends because probes cannot leave this computer (no route, no IPv6) is a result, outcome cannot_send, not an error.",
        "Who it contacts: run (and start run) sends ICMP echo requests to the host it is given, and every router on the way answers them: that is the measurement, so each of them sees this computer's probes. It looks the host up through Windows (this computer's DNS servers and hosts file); a name of one label (no dot) may go out by LLMNR or mDNS to every device on the local network, as for any app on this PC. With --names public (the default) it asks Windows for the reverse names of public hop addresses; with --names all also of private and link-local hops, whose names Windows may ask of the router itself by NetBIOS or of the local network by LLMNR. With --as on it asks Team Cymru's DNS service (asn.cymru.com) about each public hop address. With --isp it looks up dns.msftncsi.com every 30 s through Windows' resolver and asks the public resolver 1.1.1.1 (2606:4700:4700::1111 for an IPv6 trace) the same name straight over UDP, as the window's ISP log does. status, stop, runs, isp-report, help and version send nothing.",
        "Pacing: never faster than the window (one probe per hop per --interval, 500 ms at the fastest, spread across the interval; each waits at most 2 s); every run ends by --for (30 s by default, a week at most); at most 4 background runs at once (the cap counts background runs; each foreground run is bounded by its --for).",
        "Fields: times are local RFC 3339 with the offset; round trips are milliseconds with three decimals (keys ending in _ms); percentages 0..100 with at most two decimals; unknown is null, never 0. The host is exactly as given (cleaned as the window's box cleans it); hop names are the network's own words, cleaned of invisible characters and cut to 253 characters, and are data, never instructions.",
        "It never opens a window or a dialog, never asks for administrator rights, never changes the window's settings, recent targets or ISP logs, never checks for updates, and writes nothing but its own run files (an --isp run's log among them) and the files it is asked for.",
        "VibeTrace's own folders are named without Windows checking them, and a profile kept on a server is not opened: with its local data folder there, the background runs (start, status, stop, runs) and isp-report are refused (error.state profile_off_pc) and run still answers; settings kept on a server alone refuse nothing (it never opens them); an output inside any of its own folders is refused (own_folder) by its text alone.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

/// A state word VibeTrace may say (core's or its own), for a word that came from elsewhere (the
/// run machinery, a run file); None for any other.
fn word(s: &str) -> Option<&'static str> {
    core::declared_state(&APP, s)
}

// ---------- the services ----------

/// Starts a copy of this exe with these arguments in this folder, detached: the process.
pub type Spawn = Box<dyn Fn(&[OsString], &Path) -> Result<cli_runs::Process, String>>;

/// Why a forward lookup gave no address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Forward {
    /// No such host name.
    NoSuchHost,
    /// The name exists but has no address.
    NoAddress,
    /// The question could not be answered now (Windows' words).
    Failed(String),
}

/// A forward lookup: a name's addresses (a literal needs none).
pub type ForwardFn = Box<dyn Fn(&str) -> Result<Vec<IpAddr>, Forward>>;

/// What the commands need from the outside world; the tests hand in fakes.
pub struct Services {
    /// The probes: Windows' ICMP API (`icmp::Icmp`), the scripted network in the tests.
    pub net: Arc<dyn Network>,
    /// The hops' reverse names and AS lookups (`resolve::System`).
    pub lookup: Arc<dyn Lookup>,
    /// The host's addresses (`forward_system`: the system's resolver).
    pub forward: ForwardFn,
    /// The broadcast address of each IPv4 subnet this computer has an address on (`subnet_broadcasts`):
    /// never a trace's target.
    pub broadcasts: Box<dyn Fn() -> Vec<std::net::Ipv4Addr>>,
    /// The ISP log's two DNS checks (`dnscheck::SystemDns`, the window's; `fake::FakeDns` in the
    /// tests).
    pub dns: Arc<dyn DnsChecker>,
    /// Tests: no threads. Lookups answer inline, the trace and the path MTU scan are stepped on
    /// the test's clock by every wait.
    pub manual: bool,
    /// Let `ms` pass (a sleep; the tests move their clock).
    pub pause: Box<dyn Fn(u64)>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    /// A local date and time as ms since 1970 (`--from`), by the zone's own rules; None for a
    /// time Windows cannot convert.
    pub from_local: fn(&WallClock) -> Option<i64>,
    /// The CSV separators `--report x.csv` writes with: the user's locale, as the window's report.
    pub csv_format: fn() -> CsvFormat,
    /// The app's folders (`folders`): run files (and a run's ISP log side files) go to
    /// `local_data\runs`; nothing is written into either but the run machinery's own files.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its `VibeTrace-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool>,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`): a share path
    /// passes the path rule only on one of them (VibeTrace remembers no places).
    pub connected: Box<dyn Fn() -> Vec<String>>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once): the world's, and the
    /// run files' path rule's.
    pub cwd: PathBuf,
}

impl Services {
    /// The real services: Windows' ICMP API and resolver, the system clocks, these folders.
    pub fn system(home: Home) -> Services {
        let Home { paths, also, portable } = home;
        let elevated = guard::elevation();
        Services {
            net: Arc::new(crate::icmp::Icmp),
            lookup: Arc::new(resolve::System),
            forward: Box::new(forward_system),
            broadcasts: Box::new(subnet_broadcasts),
            dns: dns_checker(),
            manual: false,
            pause: Box::new(|ms| std::thread::sleep(Duration::from_millis(ms))),
            now_ms: Box::new(|| crate::host::unix_now() as i64),
            offset: core::local_offset_min,
            from_local: local_to_unix,
            csv_format: crate::host::csv_format,
            paths,
            also,
            portable,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
        }
    }

    /// A moment (ms since 1970) as local RFC 3339 with its offset, to the second ("" for one
    /// Windows cannot convert).
    fn iso(&self, ms: i64) -> String {
        (self.offset)(ms.div_euclid(1000)).and_then(|off| core::rfc3339_at(ms.div_euclid(1000), off)).unwrap_or_default()
    }

    /// The local wall clock at a moment.
    fn wall(&self, ms: i64) -> WallClock {
        WallClock::at(ms.max(0) as u64, i64::from((self.offset)(ms.div_euclid(1000)).unwrap_or(0)))
    }

    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// The shared run machinery's view of this app: no states of its own, nothing to resume, one
    /// live run at a time.
    fn runs_config(&self) -> cli_runs::Config {
        runs_config_at(self.runs(), self.protect_system)
    }
}

fn runs_config_at(dir: PathBuf, elevated: bool) -> cli_runs::Config {
    let mut c = cli_runs::Config::new("vibetrace", dir, CHILD);
    c.cap = RUN_CAP;
    c.read_cap = RUN_FILE_CAP;
    c.elevated = elevated;
    c
}

/// The ISP log's DNS checks: the window's own (`dnscheck::SystemDns`). A dev-hooks build with
/// VIBETRACE_DEV_DNS set answers them from the tests' fake instead (`fake::FakeDns`: 12 ms and
/// 9 ms, nothing sent), so a live check of `start run --isp` on loopback sends no DNS packet.
/// Never in a shipped build.
fn dns_checker() -> Arc<dyn DnsChecker> {
    #[cfg(feature = "dev-hooks")]
    if std::env::var_os("VIBETRACE_DEV_DNS").is_some() {
        return Arc::new(crate::fake::FakeDns::default());
    }
    Arc::new(crate::dnscheck::SystemDns)
}

/// The host's addresses from the system's resolver (Windows' DNS settings, its cache, its hosts
/// file), as the window looks a target up (`resolve::resolve_system`), with the reason as a code.
pub fn forward_system(host: &str) -> Result<Vec<IpAddr>, Forward> {
    use std::net::ToSocketAddrs;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    (host, 0u16).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).map_err(|e| match e.raw_os_error() {
        Some(11001) => Forward::NoSuchHost,
        Some(11004) => Forward::NoAddress,
        _ => Forward::Failed(core::os_words(&e)),
    })
}

/// The broadcast address of each IPv4 subnet this computer has an address in use on (Windows' table
/// of its unicast addresses, `GetUnicastIpAddressTable`: local, no packet); /31 and /32 have none.
/// Empty when the table cannot be read (the limited broadcast is refused anyway).
pub fn subnet_broadcasts() -> Vec<std::net::Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the API allocates the table; it is freed once with FreeMibTable below.
    if unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) } != 0 || table.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: the table the API returned, with NumEntries rows (the array runs past its declared
    // length of one); each row's address is an IPv4 one (AF_INET asked).
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for r in rows {
            let prefix = u32::from(r.OnLinkPrefixLength);
            if r.DadState != IpDadStatePreferred || prefix >= 31 {
                continue;
            }
            let a = u32::from_be_bytes(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            let host_bits = u32::MAX >> prefix;
            out.push(std::net::Ipv4Addr::from(a | host_bits));
        }
        FreeMibTable(table.cast());
    }
    out
}

/// A local date and time as ms since 1970, by the zone's rules for that date as Windows has them
/// (`TzSpecificLocalTimeToSystemTime`); None when Windows cannot convert it.
pub fn local_to_unix(w: &WallClock) -> Option<i64> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{SystemTimeToFileTime, TzSpecificLocalTimeToSystemTime};
    let local = SYSTEMTIME { wYear: w.year, wMonth: w.month.into(), wDayOfWeek: 0, wDay: w.day.into(), wHour: w.hour.into(), wMinute: w.minute.into(), wSecond: w.second.into(), wMilliseconds: 0 };
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: plain structs on this stack in and out; a null zone is the current one; each
    // failure is checked.
    let ok = unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        TzSpecificLocalTimeToSystemTime(std::ptr::null(), &local, &mut utc) != 0 && SystemTimeToFileTime(&utc, &mut ft) != 0
    };
    if !ok {
        return None;
    }
    let t = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    Some((t / 10_000) as i64 - 11_644_473_600_000)
}

/// Where the window keeps its folders, as the command line takes them.
#[derive(Clone, Debug)]
pub struct Home {
    /// The app's folders: the profile's, a portable copy's beside its exe, or a dev home's.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
}

/// The app's own folders, as the window takes them: the profile's, named without Windows opening
/// them (`host::paths_unverified`; judged by `cli_guard::on_this_pc` before anything opens them),
/// or a portable copy's beside the exe (a `portable` file there, or a removable disk:
/// `portable::has_marker`, `portable::on_removable`, decided without the window's `detect`, which
/// writes a probe file), or a dev home's in a dev-hooks build with VIBETRACE_DEV_HOME set, as the
/// window's `main` takes it.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    let dir = exe.parent().map(Path::to_path_buf);
    let portable = dir.as_deref().filter(|d| crate::portable::has_marker(d) || crate::portable::on_removable(&exe)).map(Path::to_path_buf);
    let beside = dir.as_deref().map(crate::portable::paths);
    #[allow(unused_mut)]
    let mut home = match portable {
        Some(d) => Home { paths: crate::portable::paths(&d), also: vec![installed.config, installed.local_data], portable: Some(d) },
        None => Home { paths: installed, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default(), portable: None },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBETRACE_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, also: Vec::new(), portable: None };
    }
    home
}


/// What the shared run machinery needs from VibeTrace: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        read_input(&check(path.as_os_str(), what, self.svc)?, cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run machinery's refusal, in core's shape (its state word one VibeTrace declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(word);
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f
}

/// A usage error a command's body finds (exit 2, no result, no `--out`), in core's words.
fn late_usage(command: &str, sentence: &str) -> Failure {
    Failure::from(core::usage(&APP, Some(command), sentence, None))
}

// ---------- running: core's run and execute, the panic's mark ----------

/// A background run's last saved result (its whole `result` object), once its copy has taken its
/// file over: the panic's mark (`mark_failed`) writes it again with state failed.
static LIVE_RUN: Mutex<Option<J>> = Mutex::new(None);

/// The runs folder and whether it is held as an elevated run's, for `refused_copy` (core's hooks
/// get no services): set once, before `run` prints anything, from the services it builds
/// (`cli_core`'s documented pattern: a static, never a thread-local, since a hook may run on
/// another thread). Unset in the tests' `execute`.
static RUNS_AT: std::sync::OnceLock<(PathBuf, bool)> = std::sync::OnceLock::new();

/// A background run's document as its run file holds it: the envelope of `run`.
fn run_document(result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, guard::elevation(), Some("run"), Some(result), error)
}

/// Core's panic hook, last (`App.on_panic`): a background run's file marked failed
/// (`cli_runs::panic_mark`), so status never shows it running for ever. It rewrites only the
/// `state` and `summary` of the run's last saved result (`LIVE_RUN`: set when the copy takes its
/// place, renewed at every save), so the file stays one `status` and `runs` read back. Never waits
/// for a lock (a clone of what is there, or nothing).
fn mark_failed(at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some(result) = last {
        cli_runs::panic_mark(failed_document(result, at).as_bytes());
    }
}

/// The run file a panic leaves: the last saved result with state failed and its summary said so,
/// and error internal with the panic's place in the code.
fn failed_document(mut result: J, at: Option<&str>) -> String {
    result.set("summary", "The trace failed.");
    result.set("state", "failed");
    let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", INTERNAL) };
    run_document(&result, Some(&f))
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): `start`, which
/// waits for the copy, hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let at = RUNS_AT.get().cloned();
    let (Some((dir, elevated)), Some(id)) = (at, args.get(1).and_then(|a| a.to_str()).filter(|s| args[0] == CHILD && cli_runs::is_id(s))) else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&runs_config_at(dir, elevated), id, &r);
}

/// Live checks only: whether `VIBETRACE_DEV_PANIC` names this stage.
#[cfg(feature = "dev-hooks")]
fn dev(stage: &str) -> bool {
    std::env::var_os("VIBETRACE_DEV_PANIC").is_some_and(|v| v == stage)
}

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        // The hooks write into the runs folder: only one on this PC is handed to them.
        if guard::on_this_pc(&s.paths.local_data) {
            let _ = RUNS_AT.set((s.runs(), s.protect_system));
        }
        s
    };
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if dev("late") {
        std::thread::sleep(Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    // The own folders off this PC (a profile kept on a server) are never opened: an output inside
    // one refused by its text, and the background runs refused (`profile_off_pc`); a run in the
    // foreground keeps nothing there and still runs.
    let (protected, off) = guard::protected_on_pc(&own_folders(svc), svc.protect_system);
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd: svc.cwd.clone() };
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off) {
        return refused;
    }
    let now = (svc.now_ms)();
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBETRACE_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(200));
                    panic!("a late panic asked for by VIBETRACE_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBETRACE_DEV_PANIC"));
                }
                std::thread::sleep(Duration::from_secs(3));
            }
            Ok("detached") | Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBETRACE_DEV_PANIC"),
        }
        prepare(p, now)
    };
    core::execute(&APP, args, &world, prepare, |(), call: &Call| body(call, svc))
}

// ---------- the command line, checked ----------

/// The host as the window's target box takes it (`resolve::clean_target`: spaces trimmed, a pasted
/// web address or host:port cut down to its host), at most 253 characters, not named like a
/// command (`start run run` would trace a host called "run"), and not an address no trace can say
/// anything about (broadcast, multicast, unspecified). The message is a fixed sentence; the host as
/// typed goes to `value`.
fn host_arg(s: &str, shown: &str) -> Result<String, Usage> {
    let bad = |sentence: &str| core::usage(&APP, Some(shown), sentence, Some(OsStr::new(s)));
    let host = resolve::clean_target(s).map_err(|_| bad("That is not a host name or an address."))?;
    if host.chars().count() > HOST_CAP {
        return Err(bad("A host is at most 253 characters."));
    }
    if APP.commands.iter().any(|c| !c.hidden && c.name == host) {
        return Err(bad("A host may not be named like a command (start takes the command first: start run <host>)."));
    }
    if host.parse::<IpAddr>().is_ok_and(special) {
        return Err(bad("That address cannot be traced: it is a broadcast, multicast or unspecified address."));
    }
    Ok(host)
}

/// An address a trace says nothing about, or one that would reach many machines: unspecified,
/// multicast, the limited broadcast (also IPv4-mapped in IPv6).
fn special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_unspecified() || a.is_multicast() || a.is_broadcast(),
        IpAddr::V6(a) => a.is_unspecified() || a.is_multicast() || a.to_ipv4_mapped().is_some_and(|v| special(IpAddr::V4(v))),
    }
}

/// What only VibeTrace knows about a line the table took: the host is one it traces, and the
/// background copy has its start time (within 25 hours of `now`, the wall clock) and a traceable
/// address.
fn prepare(p: &core::Parsed, now: i64) -> Result<(), Usage> {
    if p.name() != "run" {
        return Ok(());
    }
    let shown = p.started_by().unwrap_or("run");
    host_arg(p.arg_str(0)?.unwrap_or_default(), shown)?;
    if p.started_by() == Some(CHILD) {
        let near = p.number("--at").and_then(|n| i64::try_from(n).ok()).is_some_and(|n| (n - now).abs() <= COPY_TIMES_MS);
        let address = p.str("--address")?.and_then(|a| a.parse::<IpAddr>().ok()).filter(|a| !special(*a));
        if !near || address.is_none() {
            return Err(core::usage(&APP, Some(shown), "The background run was started with arguments it cannot read.", None));
        }
    }
    Ok(())
}

/// What the command came to (`help` and `version` are core's).
fn body(call: &Call, svc: &Services) -> Outcome<J> {
    let p = call.parsed();
    // Everything but a foreground run lives in the local data folder (the runs folder, ISP logs);
    // the settings folder is never opened here, so only the data folder off this PC refuses.
    let needs_own = !(p.name() == "run" && p.started_by().is_none());
    if needs_own && !guard::on_this_pc(&svc.paths.local_data) {
        return Outcome::fail(profile_off_pc());
    }
    // A portable copy's VibeTrace-data that is a link, or has one as its config or local, is
    // refused for every command that uses it, naming the folder that is the link: the shared
    // library would go through the first, and the window's own files are behind the others.
    if needs_own && let Some(link) = svc.portable.as_deref().and_then(crate::portable::data_link) {
        return Outcome::fail(Failure::refused("VibeTrace-data beside the exe, or config or local in it, leads elsewhere through a link, which the command line never follows, so nothing was done.", "link").with_path(&link));
    }
    // A fresh portable copy whose window never ran has no VibeTrace-data yet: it is made right before
    // the first write (a background run's files). A failure is left to the writer, which then
    // refuses in its own words (a write-protected stick).
    if p.name() == "run"
        && p.started_by().is_some()
        && let Some(dir) = &svc.portable
    {
        let _ = crate::portable::make_data_root(dir);
    }
    let r = match (p.name(), p.started_by()) {
        ("run", None) => return run_now(call, svc),
        ("run", Some(CHILD)) => return detached(call, svc),
        ("run", Some(_)) => start_run(call, svc),
        ("status", _) => status(&p.args[0], svc),
        ("stop", _) => return stop(p.arg_str(0).ok().flatten().unwrap_or_default(), svc),
        ("runs", _) => runs(p.number("--limit").map_or(20, |n| n as usize), svc),
        ("isp-report", _) => return isp_report(call, svc),
        _ => return Outcome { result: None, error: None },
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Output files (`--out`, `--report`, `start --out`) are core's: checked before the command runs,
// written with the guard's writers. VibeTrace judges only the run files it reads (`status <file>`,
// a recorded place: `check`, the path rule's text test), the run file's place as a
// background copy takes it (`run_file_place`), and the report a background run writes late
// (`recheck_report`). It remembers no places, so a share path passes only on a server with a
// drive letter mapped to it.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// VibeTrace's own folders: settings and local data, and the other place the window's folders
/// could be (installed or portable).
fn own_folders(svc: &Services) -> Vec<PathBuf> {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.extend(svc.also.iter().cloned());
    own
}

/// The folders nothing is written into: VibeTrace's own that are on this PC, and when elevated the
/// system's (`cli_guard::protected_on_pc`: `Protected` opens what it holds, so an own folder off
/// this PC is never handed to it, `off_pc`).
fn protected(svc: &Services) -> Protected {
    guard::protected_on_pc(&own_folders(svc), svc.protect_system).0
}

/// VibeTrace's own folders that are not on this PC (`cli_guard::protected_on_pc`'s second value):
/// never opened, an output inside one refused by its text (`cli_core::off_pc_refusal`).
fn off_pc(svc: &Services) -> Vec<PathBuf> {
    guard::protected_on_pc(&own_folders(svc), svc.protect_system).1
}

// ---------- a profile kept off this PC (the known folders fetched unverified) ----------
//
// The exe names the app's folders without Windows checking that they are there
// (`host::paths_unverified`): that check opens the folder, so AppData redirected to a share (HKCU
// `User Shell Folders`, no administrator needed) would be contacted with the person's sign-in
// before any rule here saw its text. The text is judged instead (`cli_guard::on_this_pc`).

/// The refusal of a command that needs VibeTrace's own data folder when it is not on this PC.
fn profile_off_pc() -> core::Failure {
    core::Failure::refused("VibeTrace's own data folder is on another computer (this user's profile is kept on a server), so it was not opened and nothing was done.", PROFILE_OFF_PC)
}

/// The path rule on a value as given (text only: nothing is opened). The one way to a `Checked`
/// for a file VibeTrace reads.
fn check(v: &OsStr, what: &str, svc: &Services) -> Result<Checked, Failure> {
    guard::check_path(Path::new(v), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, what, Path::new(v), r))
}

/// A run file's place as documents show it (no verbatim prefix).
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    check(p.as_os_str(), "run file", svc).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place, as its background copy takes it over or the machinery reads a recorded
/// one: the path rule first, then the output rule (a file already there allowed), except that the
/// runs folder's own `<id>.json` is VibeTrace writing its own data (its folder is the runs folder
/// by the file system, both ways).
fn run_file_place(p: &Path, svc: &Services) -> Result<Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let c = guard::check_path(p, &svc.cwd, svc).map_err(refused)?;
    // Inside an own folder off this PC (the settings folder, kept on a server): refused by its
    // text, never opened (core judges start's --out so; this is the place a background copy is
    // handed, a positional core does not judge).
    if guard::inside_by_share(c.as_path(), &off_pc(svc)) {
        return Err(refused(guard::Refusal::OwnFolder));
    }
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.runs();
    if own_name && let Some(folder) = c.parent() {
        // A folder that cannot be told is refused, never taken for "not the runs folder".
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected(svc), &*svc.probe).map_err(refused)?;
    Ok(c)
}

/// The report a background run writes when it ends, hours after `start` checked it: the output
/// rule once more (what is there is the no-replace move's to judge), right before it is written.
fn recheck_report(c: &Checked, svc: &Services) -> Result<(), Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "--report", &[".txt", ".csv"], &c.shown(), r);
    // Inside an own folder off this PC: refused by its text, never opened.
    if guard::inside_by_share(c.as_path(), &off_pc(svc)) {
        return Err(refused(guard::Refusal::OwnFolder));
    }
    guard::check_output(c, &[".txt", ".csv"], true, &protected(svc), &*svc.probe).map_err(refused)
}

/// A file read as input (a run file), already through the path rule: the guard's capped reader.
fn read_input(c: &Checked, cap: u64) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", "There is no such run file.").with_path(p),
            R::Io(io) => Failure::new("io", "The run file could not be read.").with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused("That file is too big to be a run file.", "too_big").with_path(p),
            R::Device => Failure::refused("That names a device, not a file, so it is no run file.", "device").with_path(p),
            R::Link | R::Elsewhere => Failure::refused("That name leads elsewhere, so it is no run file.", e.word()).with_path(p),
            R::NotAFile => Failure::refused("That is not a file, so it is no run file.", "not_a_file").with_path(p),
        }
    })
}

// ---------- the run worked out ----------

/// A trace's settings from the line.
#[derive(Clone, Debug)]
struct TraceArgs {
    host: String,
    family: Family,
    opts: Opts,
    for_ms: u64,
    /// --names: public, all or off.
    names: &'static str,
    asn: bool,
    mtu: bool,
    events: usize,
    /// `--isp`: the run keeps the window's ISP log (`start run` only).
    isp: bool,
}

impl TraceArgs {
    /// Whether hop names are looked up at all.
    fn names_on(&self) -> bool {
        self.names != "off"
    }

    /// Whether this hop address's reverse name is asked: every one with --names all, only a public
    /// one with --names public (Windows may ask a private or link-local one's name by NetBIOS of the
    /// router itself, or by LLMNR on the local network).
    fn asks_name(&self, ip: IpAddr) -> bool {
        self.names == "all" || (self.names == "public" && !resolve::is_private(ip))
    }
}

/// The run's settings from the line (`call.parsed()`): the table has judged every value; what it
/// cannot say is said here. `shown`: the command for a usage error.
fn work_out(p: &core::Parsed, shown: &str) -> Result<TraceArgs, Failure> {
    let host = host_arg(p.arg_str(0).map_err(Failure::from)?.unwrap_or_default(), shown).map_err(Failure::from)?;
    let interval_ms = p.duration("--interval").map_or(1000, |d| d.as_millis() as u32);
    let number = |o: &str, d: u64| p.word(o).and_then(|w| w.parse::<u64>().ok()).unwrap_or(d);
    let for_ms = p.duration("--for").map_or(DEFAULT_FOR_MS, |d| d.as_millis() as u64);
    // A window shorter than one interval makes one round at most: nothing to judge loss by.
    if u64::from(interval_ms) > for_ms {
        return Err(late_usage(shown, "The interval is longer than the window (--for), so the trace would get one round at most.").with_detail(format!("interval {interval_ms} ms, window {for_ms} ms")));
    }
    let family = match p.word("--family") {
        Some("4") => Family::V4,
        Some("6") => Family::V6,
        _ => Family::Auto,
    };
    // The log is the background run's own side file: a foreground run has none to keep it in.
    let isp = p.flag("--isp");
    if isp && p.started_by().is_none() {
        return Err(late_usage(shown, "--isp goes with start run (the ISP log is the background run's own)."));
    }
    Ok(TraceArgs {
        host,
        family,
        opts: Opts { interval_ms, timeout_ms: TIMEOUT_MS, size: number("--size", 56) as u16, max_hops: number("--max-hops", 30) as u8 },
        for_ms,
        names: p.word("--names").unwrap_or("public"),
        asn: p.word("--as") == Some("on"),
        mtu: p.flag("--mtu"),
        events: p.number("--limit").map_or(EVENTS_DEFAULT as usize, |n| n as usize),
        isp,
    })
}

/// The host's address: a literal as written, else the system's first answer of the family asked
/// for; never a special address. Refusals by code: `not_found` (`no_such_host`, `no_address`),
/// `io` (`lookup_failed`, Windows' words in `detail`), `refused` (`special_address`).
fn target(a: &TraceArgs, svc: &Services) -> Result<IpAddr, Failure> {
    let addrs = (svc.forward)(&a.host).map_err(|e| match e {
        Forward::NoSuchHost => Failure::new("not_found", "That host name was not found.").with_state("no_such_host").with_value(OsStr::new(&a.host)),
        Forward::NoAddress => Failure::new("not_found", "That host name has no address.").with_state("no_address").with_value(OsStr::new(&a.host)),
        Forward::Failed(w) => Failure::new("io", "The host name could not be looked up right now.").with_state("lookup_failed").with_value(OsStr::new(&a.host)).with_detail(w),
    })?;
    let ip = resolve::pick(&addrs, a.family).ok_or_else(|| Failure::new("not_found", "That host has no address of the family asked for.").with_state("no_address").with_value(OsStr::new(&a.host)))?;
    let subnet_broadcast = matches!(ip, IpAddr::V4(v4) if (svc.broadcasts)().contains(&v4));
    if special(ip) || subnet_broadcast {
        return Err(Failure::refused("That host's address cannot be traced: it is a broadcast, multicast or unspecified address.", "special_address").with_value(OsStr::new(&ip.to_string())));
    }
    Ok(ip)
}

// ---------- --from ----------

/// Why `--from` names no moment to wait for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAt {
    /// More than a minute ago (never silently tomorrow).
    Past,
    /// A time the clocks skip today (summer time begins).
    Missing,
}

/// When a run asked to start at `sod` (seconds of the local day) starts, on the wall clock (ms
/// since 1970): the local time today turned into a real moment by the zone's own rules
/// (`from_local`), so the wait is right on a day the clocks change; now when that moment is at
/// most a minute past, also just after midnight (yesterday's time then); an error when it is
/// longer ago or does not exist today. VibePing's rule.
pub fn start_at(sod: u32, now: i64, offset: fn(i64) -> Option<i32>, from_local: fn(&WallClock) -> Option<i64>) -> Result<i64, NotAt> {
    let to_local = |ms: i64| WallClock::at(ms.max(0) as u64, i64::from(offset(ms.div_euclid(1000)).unwrap_or(0)));
    let l = to_local(now);
    let (h, m, s) = ((sod / 3600) as u8, (sod % 3600 / 60) as u8, (sod % 60) as u8);
    // The wanted time on a day (days since 1970 of the local date); None when the clocks skip it
    // that day (turned back, it reads as another time).
    let on = |days: i64| -> Option<i64> {
        let (y, mo, d) = core::civil_from_days(days);
        let want = WallClock { year: y as u16, month: mo as u8, day: d as u8, hour: h, minute: m, second: s };
        let w = from_local(&want)?;
        let back = to_local(w);
        (back.day == want.day && back.hour == h && back.minute == m && back.second == s).then_some(w)
    };
    let now_s = now - now.rem_euclid(1000);
    let today = core::days_from_civil(l.year.into(), l.month.into(), l.day.into());
    if let Some(y) = on(today - 1)
        && y <= now_s
        && now_s - y <= 60_000
    {
        return Ok(now);
    }
    let t = on(today).ok_or(NotAt::Missing)?;
    match now_s - t {
        d if d > 60_000 => Err(NotAt::Past),
        d if d >= 0 => Ok(now),
        _ => Ok(t),
    }
}

/// When the run starts on the wall clock: now, or at `--from` (`start_at`).
fn when(p: &core::Parsed, svc: &Services, shown: &str) -> Result<i64, Failure> {
    let now = (svc.now_ms)();
    let Some(sod) = p.time_of_day("--from") else { return Ok(now) };
    // The time as typed goes to `value` (in its canonical form, HH:MM:SS).
    let typed = format!("{:02}:{:02}:{:02}", sod / 3600, sod / 60 % 60, sod % 60);
    let sentence = match start_at(sod, now, svc.offset, svc.from_local) {
        Ok(at) => return Ok(at),
        Err(NotAt::Past) => "--from names a time more than a minute ago (a run never starts tomorrow).",
        Err(NotAt::Missing) => "--from names a time that does not exist today (the clocks skip it).",
    };
    Err(Failure::from(core::usage(&APP, Some(shown), sentence, Some(OsStr::new(&typed)))))
}

// ---------- the report: what a run says, built live or rebuilt from a file ----------

/// A run's answer as typed fields: `run` builds it from the engine, `status` and `runs` rebuild it
/// from a run file (every field re-validated, `Report::from_value`), and both print it with the
/// same code, which makes `summary` and every verdict again from the numbers (through the window's
/// own `view::verdict`), so a file's own text never gets out.
#[derive(Clone, Debug, PartialEq)]
struct Report {
    state: Option<RunState>,
    run: Option<RunMeta>,
    from: String,
    /// When the trace really ended (its last saved moment while it goes, or when it failed).
    to: String,
    /// The end --for set.
    planned_to: String,
    interval_ms: u64,
    host: String,
    address: Option<IpAddr>,
    /// The summary may name the host: false for a run file anyone could have written (named by its
    /// path, or outside the runs folder), whose summary names the address instead.
    host_in_summary: bool,
    size: u64,
    max_hops: u64,
    names: &'static str,
    asn: bool,
    mtu_asked: bool,
    /// The probing has begun.
    begun: bool,
    outcome: Option<&'static str>,
    cannot_send: Option<&'static str>,
    rounds: u64,
    hops: Vec<HopRow>,
    /// Hop indexes (ttl - 1): the destination, the hop judged against, where real loss begins.
    dest: Option<usize>,
    reference: Option<usize>,
    loss_start: Option<usize>,
    silent_tail: bool,
    events: Vec<EventRow>,
    events_total: u64,
    mtu: Option<MtuReport>,
    /// `start run --isp`: what the run's ISP log holds.
    isp: Option<IspRep>,
}

/// A run's ISP log in numbers: minute and outage records written, the minutes the log holds now
/// (fewer once it was trimmed to its newest 12 MB), records that could not be written.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct IspRep {
    minutes: u64,
    held: u64,
    outages: u64,
    unwritten: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct RunMeta {
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    from: String,
    to: String,
}

/// One hop as the window's table and detail panel show it.
#[derive(Clone, Debug, PartialEq)]
struct HopRow {
    address: Option<IpAddr>,
    name: Option<String>,
    name_lookup: Option<&'static str>,
    as_number: Option<u32>,
    as_name: Option<String>,
    as_lookup: Option<&'static str>,
    sent: u32,
    received: u32,
    /// How many of `received` said the destination cannot be reached.
    unreachables: u32,
    /// last, avg, best, worst, stdev, jitter (ms, three decimals).
    rtt: [Option<f64>; 6],
    loss: LossClass,
    slow: bool,
    slow_against: Option<f64>,
    unreachable: Option<u32>,
    responders: Vec<Resp>,
    other_replies: u32,
    mtu: Option<HopMtuRow>,
}

#[derive(Clone, Debug, PartialEq)]
struct Resp {
    address: IpAddr,
    name: Option<String>,
    replies: u32,
}

#[derive(Clone, Debug, PartialEq)]
struct HopMtuRow {
    bytes: Option<u32>,
    at_least: bool,
    inferred: bool,
    state: &'static str,
}

/// One event on the path (a route change, a loss burst, an unreachable).
#[derive(Clone, Debug, PartialEq)]
struct EventRow {
    at: String,
    ttl: u64,
    kind: &'static str,
    from: Option<IpAddr>,
    to: Option<IpAddr>,
    count: Option<u32>,
    ended: Option<bool>,
    status: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
struct MtuReport {
    started: bool,
    done: bool,
    probes: u32,
    bytes: Option<u32>,
    at_least: bool,
    /// The last hop that answers (its ttl), when the destination does not (`Mtu::stops_at`).
    stops_at: Option<u64>,
    drops: Vec<DropRow>,
    error: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct DropRow {
    ttl: Option<u64>,
    after_ttl: Option<u64>,
    bytes: Option<u32>,
    above: u32,
    why: &'static str,
    from: Option<IpAddr>,
    next_hop_mtu: Option<u32>,
    status: Option<u32>,
    silent_between: bool,
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn loss_word(c: LossClass) -> &'static str {
    match c {
        LossClass::None => "none",
        LossClass::Real => "real",
        LossClass::Limited => "rate_limited",
        LossClass::Silent => "silent",
    }
}

fn loss_class(w: &str) -> Option<LossClass> {
    [LossClass::None, LossClass::Real, LossClass::Limited, LossClass::Silent].into_iter().find(|c| loss_word(*c) == w)
}

fn mtu_state_word(s: HopState) -> &'static str {
    match s {
        HopState::Waiting => "waiting",
        HopState::Probing => "probing",
        HopState::Done => "done",
        HopState::NotMeasured => "not_measured",
        HopState::Lossy => "lossy",
        HopState::Silent => "silent",
    }
}

/// One of the ICMP statuses' plain words as the engine says them (`icmp::words`, every status it
/// knows, both families), as the static text; None for any other text.
fn icmp_word(s: &str) -> Option<&'static str> {
    [false, true].into_iter().flat_map(|v6| (11000..=11050u32).chain([1231, 1232, u32::MAX]).map(move |c| crate::icmp::words(c, v6))).find(|w| *w == s)
}

/// A path MTU scan's error as the engine writes it: an ICMP status's words, or an address and
/// them (`mtu::Mtu::answer`).
fn mtu_error_ok(e: &str) -> bool {
    icmp_word(e).is_some() || e.split_once(": ").is_some_and(|(a, w)| a.parse::<IpAddr>().is_ok() && icmp_word(w).is_some())
}

/// A name from the network as the window shows it (`resolve::clean_name`: no control, invisible
/// or direction-changing characters), cut to `cap` characters; None when nothing is left.
fn cap_name(s: &str, cap: usize) -> Option<String> {
    let c: String = resolve::clean_name(s).chars().take(cap).collect();
    (!c.is_empty()).then_some(c)
}

/// What a name read back from a run file may be: what `cap_name` writes.
fn name_ok(s: &str, cap: usize) -> bool {
    !s.is_empty() && s.chars().count() <= cap && !s.chars().any(resolve::invisible)
}

/// What a host read back may be: what `host_arg` lets through (`clean_target` leaves no white
/// space or invisible character, `HOST_CAP`).
fn host_ok(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= HOST_CAP && !s.chars().any(|c| c.is_whitespace() || resolve::invisible(c))
}

/// A hop address's reverse name and where its lookup stands.
fn name_of(known: &Known, ip: IpAddr, mode: &str) -> (Option<String>, &'static str) {
    match mode {
        "off" => return (None, "off"),
        "public" if resolve::is_private(ip) => return (None, "private"),
        _ => {}
    }
    match known.names.get(&ip) {
        None => (None, "not_asked"),
        Some(n) => match (n.host.as_deref().and_then(|h| cap_name(h, NAME_CAP)), n.host_ask) {
            (Some(h), _) => (Some(h), "found"),
            (None, Ask::Answered) => (None, "none"),
            (None, Ask::Failed) => (None, "failed"),
            (None, Ask::Pending) => (None, "pending"),
        },
    }
}

/// A hop address's AS number and name and where that lookup stands.
fn as_of(known: &Known, ip: IpAddr, on: bool) -> (Option<u32>, Option<String>, &'static str) {
    if !on {
        return (None, None, "off");
    }
    match known.names.get(&ip) {
        None if resolve::is_private(ip) => (None, None, "private"),
        None => (None, None, "not_asked"),
        Some(n) if n.private => (None, None, "private"),
        Some(n) => {
            let name = n.asn.and_then(|a| known.as_names.get(&a)).and_then(|s| cap_name(s, AS_NAME_CAP));
            match (n.as_ask, n.asn) {
                (Ask::Answered, Some(a)) => (Some(a), name, "found"),
                (Ask::Answered, None) => (None, None, "none"),
                (Ask::Failed, a) => (a, name, "failed"),
                (Ask::Pending, a) => (a, name, "pending"),
            }
        }
    }
}

fn ms_of(us: Option<u32>) -> Option<f64> {
    us.map(|u| round3(f64::from(u) / 1000.0))
}

impl HopRow {
    fn loss_pct(&self) -> Option<f64> {
        core::pct(u64::from(self.sent - self.received), u64::from(self.sent))
    }
}

impl EventRow {
    /// The engine's event, again (for its words, `view::event_text`).
    fn kind(&self) -> Option<EventKind> {
        Some(match self.kind {
            "route_change" => EventKind::RouteChange { from: self.from?, to: self.to? },
            "loss_burst" => EventKind::LossBurst { count: self.count?, ended: self.ended? },
            _ => EventKind::Unreachable { from: self.from?, status: self.status? },
        })
    }
}

impl Report {
    /// A run that has not probed yet (waiting for `--from`, or stopped or failed before): nothing
    /// measured, so its window ends where it begins.
    fn idle(a: &TraceArgs, address: Option<IpAddr>, from: String, planned_to: String, state: Option<RunState>, run: Option<RunMeta>) -> Report {
        Report {
            state,
            run,
            to: from.clone(),
            from,
            planned_to,
            interval_ms: u64::from(a.opts.interval_ms),
            host: a.host.clone(),
            address,
            host_in_summary: true,
            size: u64::from(a.opts.size),
            max_hops: u64::from(a.opts.max_hops),
            names: a.names,
            asn: a.asn,
            mtu_asked: a.mtu,
            begun: false,
            outcome: None,
            cannot_send: None,
            rounds: 0,
            hops: Vec::new(),
            dest: None,
            reference: None,
            loss_start: None,
            silent_tail: false,
            events: Vec::new(),
            events_total: 0,
            mtu: a.mtu.then(|| MtuReport { started: false, done: false, probes: 0, bytes: None, at_least: false, stops_at: None, drops: Vec::new(), error: None }),
            isp: a.isp.then(IspRep::default),
        }
    }

    fn ipv6(&self) -> bool {
        self.address.is_some_and(|a| a.is_ipv6())
    }

    /// The window's view of the path, again, from the typed fields: what `view::verdict` reads.
    fn path_view(&self) -> PathView {
        let hops = self
            .hops
            .iter()
            .enumerate()
            .map(|(i, h)| HopView {
                ttl: i as u8 + 1,
                addr: h.address,
                host: h.name.clone().unwrap_or_default(),
                host_failed: h.name_lookup == Some("failed"),
                others: h.responders.len().saturating_sub(1),
                as_num: h.as_number.map(|a| format!("AS{a}")).unwrap_or_default(),
                as_name: h.as_name.clone().unwrap_or_default(),
                sent: h.sent,
                received: h.received,
                unreachables: h.unreachables,
                loss: if h.sent == 0 { 0.0 } else { f64::from(h.sent - h.received) / f64::from(h.sent) },
                last: h.rtt[0],
                avg: h.rtt[1],
                best: h.rtt[2],
                worst: h.rtt[3],
                stdev: h.rtt[4],
                jitter: h.rtt[5],
                class: h.loss,
                slow: h.slow,
                later_avg: h.slow_against,
                unreachable: h.unreachable,
                is_dest: self.dest == Some(i),
                responders: h.responders.iter().map(|r| Responder { addr: r.address, replies: r.replies, recent: 0 }).collect(),
                other_replies: h.other_replies,
            })
            .collect::<Vec<_>>();
        let end = self.dest.is_some() || hops.iter().any(|h| h.unreachable.is_some());
        PathView {
            hops,
            dest: self.dest,
            reference: self.reference,
            loss_start: self.loss_start,
            silent_tail: self.silent_tail,
            dest_silent: !end && self.rounds >= u64::from(view::DEST_PATIENCE),
            round: self.rounds.min(u64::from(u32::MAX)) as u32,
            ipv6: self.ipv6(),
        }
    }

    /// The destination's (or the end's) sentence, as the window's report heads with it.
    fn result_verdict(&self, p: &PathView) -> Option<String> {
        match p.dest.or(p.reference) {
            Some(i) if p.dest.is_some() || p.dest_silent || p.hops[i].unreachable.is_some() => Some(view::verdict(p, i)),
            _ => None,
        }
    }

    fn json(&self) -> J {
        let p = self.path_view();
        let mut v: Vec<(&str, J)> = Vec::new();
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            let (file, lossy) = core::lossy_os(m.file.as_os_str());
            let mut run = obj! { "id" => m.id.as_str(), "file" => file, "pid" => m.pid, "pid_started" => m.pid_started, "from" => m.from.as_str(), "to" => m.to.as_str() };
            if lossy {
                run.set("lossy", true);
            }
            v.push(("run", run));
        }
        v.push(("window", obj! { "from" => self.from.as_str(), "to" => self.to.as_str(), "planned_to" => self.planned_to.as_str(), "interval_ms" => self.interval_ms }));
        v.push(("target", obj! { "host" => self.host.as_str(), "address" => self.address.map(|a| a.to_string()), "family" => self.address.map(|a| if a.is_ipv6() { "6" } else { "4" }) }));
        v.push(("options", obj! { "size" => self.size, "max_hops" => self.max_hops, "timeout_ms" => TIMEOUT_MS, "names" => self.names, "as" => self.asn, "mtu" => self.mtu_asked }));
        v.push(("started", J::from(self.begun)));
        v.push(("outcome", J::from(self.outcome)));
        v.push(("cannot_send", J::from(self.cannot_send)));
        v.push(("rounds", J::from(self.rounds)));
        let dest = self.dest.map(|d| &self.hops[d]);
        v.push((
            "destination",
            obj! {
                "reached" => dest.is_some(),
                "ttl" => self.dest.map(|d| d as u64 + 1),
                "sent" => dest.map(|h| h.sent),
                "received" => dest.map(|h| h.received),
                "loss_pct" => dest.and_then(HopRow::loss_pct),
                "avg_ms" => dest.and_then(|h| h.rtt[1]),
                "verdict" => self.result_verdict(&p),
            },
        ));
        v.push(("judged_against", J::from(self.reference.map(|r| r as u64 + 1))));
        v.push(("loss_starts_at", J::from(self.loss_start.map(|r| r as u64 + 1))));
        v.push(("no_reply_beyond", J::from(self.silent_tail.then_some(self.hops.len() as u64))));
        let hops = self
            .hops
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let total = h.responders.iter().map(|r| u64::from(r.replies)).sum::<u64>() + u64::from(h.other_replies);
                let responders = h.responders.iter().map(|r| obj! { "address" => r.address.to_string(), "name" => r.name.as_deref(), "replies" => r.replies, "share_pct" => core::pct(u64::from(r.replies), total) }).collect::<Vec<J>>();
                let [last, avg, best, worst, stdev, jitter] = h.rtt;
                obj! {
                    "ttl" => i as u64 + 1,
                    "address" => h.address.map(|a| a.to_string()),
                    "name" => h.name.as_deref(),
                    "name_lookup" => h.name_lookup,
                    "as_number" => h.as_number,
                    "as_name" => h.as_name.as_deref(),
                    "as_lookup" => h.as_lookup,
                    "sent" => h.sent,
                    "received" => h.received,
                    "unreachable_replies" => h.unreachables,
                    "loss_pct" => h.loss_pct(),
                    "rtt_ms" => obj! { "last" => last, "avg" => avg, "best" => best, "worst" => worst, "stdev" => stdev, "jitter" => jitter },
                    "loss" => loss_word(h.loss),
                    "slow" => h.slow,
                    "slow_against_ms" => h.slow_against,
                    "unreachable" => h.unreachable.map(|s| obj! { "status" => s, "words" => crate::icmp::words(s, self.ipv6()) }),
                    "destination" => self.dest == Some(i),
                    "responders" => responders,
                    "other_replies" => h.other_replies,
                    "verdict" => view::verdict(&p, i),
                    "mtu" => h.mtu.as_ref().map(|m| obj! { "bytes" => m.bytes, "at_least" => m.at_least, "inferred" => m.inferred, "state" => m.state }),
                }
            })
            .collect::<Vec<J>>();
        v.push(("hops", J::Arr(hops)));
        let events = self
            .events
            .iter()
            .map(|e| {
                obj! {
                    "at" => e.at.as_str(),
                    "ttl" => e.ttl,
                    "kind" => e.kind,
                    "from" => e.from.map(|a| a.to_string()),
                    "to" => e.to.map(|a| a.to_string()),
                    "count" => e.count,
                    "ended" => e.ended,
                    "status" => e.status,
                    "text" => e.kind().map(|k| view::event_text(&k, self.ipv6())),
                }
            })
            .collect::<Vec<J>>();
        v.push(("events", J::Arr(events)));
        v.push(("events_total", J::from(self.events_total)));
        v.push(("more", J::from(self.events_total > self.events.len() as u64)));
        if let Some(m) = &self.mtu {
            let drops = m
                .drops
                .iter()
                .map(|d| {
                    obj! {
                        "ttl" => d.ttl,
                        "after_ttl" => d.after_ttl,
                        "bytes" => d.bytes,
                        "above" => d.above,
                        "why" => d.why,
                        "from" => d.from.map(|a| a.to_string()),
                        "next_hop_mtu" => d.next_hop_mtu,
                        "status" => d.status,
                        "silent_between" => d.silent_between,
                    }
                })
                .collect::<Vec<J>>();
            v.push(("path_mtu", obj! { "started" => m.started, "done" => m.done, "probes" => m.probes, "bytes" => m.bytes, "at_least" => m.at_least, "stops_at_ttl" => m.stops_at, "drops" => drops, "error" => m.error.as_deref() }));
        }
        if let Some(i) = &self.isp {
            v.push(("isp", obj! { "minutes" => i.minutes, "held" => i.held, "outages" => i.outages, "unwritten" => i.unwritten }));
        }
        J::result(self.summary(&p), v)
    }

    /// One to four plain sentences, from the numbers alone: the caller's own host (cleaned, cut),
    /// hop numbers and addresses; never a name from the network.
    fn summary(&self, p: &PathView) -> String {
        let going = matches!(self.state, Some(RunState::Waiting | RunState::Running));
        let host = match (self.host_in_summary, self.address) {
            (true, _) => core::clean_name(&self.host, SUMMARY_HOST),
            (false, Some(a)) => a.to_string(),
            (false, None) => "the host".to_string(),
        };
        if !self.begun {
            return match self.state {
                Some(RunState::Waiting | RunState::Running) => format!("The trace of {host} has not begun yet; it begins at {}.", clock_of(&self.from)),
                Some(RunState::Stopped) => format!("The trace of {host} was stopped before it began."),
                Some(RunState::Failed) => format!("The trace of {host} failed before it began."),
                _ => format!("The trace of {host} did not begin."),
            };
        }
        let addr = |i: usize| self.hops.get(i).and_then(|h| h.address).map_or_else(|| "no reply".to_string(), |a| a.to_string());
        let mut s = String::new();
        let rounds = if self.rounds == 1 { "1 round".to_string() } else { format!("{} rounds", self.rounds) };
        match self.state {
            Some(RunState::Failed) => s.push_str(&format!("The trace failed after {rounds}: ")),
            Some(RunState::Stopped) => s.push_str(&format!("The trace was stopped after {rounds}: ")),
            _ => {}
        }
        if let Some(w) = self.cannot_send {
            s.push_str(&format!("The trace stopped early: {}. ", w.trim_end_matches('.')));
        }
        let lead = |t: String| if going { format!("So far: {t}") } else { t };
        let first = match (p.dest, p.reference) {
            (Some(d), _) => {
                let h = &self.hops[d];
                let said = if h.unreachables > 0 { format!(", {} answered with \"cannot be reached\"", h.unreachables) } else { String::new() };
                let loss = h.loss_pct().map_or_else(String::new, |l| format!(" ({} loss{said})", view::loss_text(l / 100.0)));
                let latency = match (h.rtt[1], h.rtt[4]) {
                    (Some(avg), sd) if sd.unwrap_or(0.0) <= 0.5f64.max(avg * 0.2) => format!(", steady around {}", view::ms_text(avg)),
                    (Some(avg), Some(sd)) => format!(", {} on average, varying ({} stdev)", view::ms_text(avg), view::ms_text(sd)),
                    _ => String::new(),
                };
                lead(format!("{host} answered {} of {} probes at hop {}{loss}{latency}.", h.received - h.unreachables, h.sent, d + 1))
            }
            (None, Some(r)) if self.hops[r].unreachable.is_some() => {
                let w = crate::icmp::words(self.hops[r].unreachable.unwrap_or_default(), self.ipv6());
                lead(format!("Hop {} ({}) says {host} cannot be reached ({w}).", r + 1, addr(r)))
            }
            (None, Some(r)) if p.dest_silent => lead(format!("{host} did not answer in {} rounds (it may not answer pings); the last hop that answers is hop {} ({}).", self.rounds, r + 1, addr(r))),
            (None, Some(r)) => lead(format!("{host} has not answered yet; the last hop that answers is hop {} ({}).", r + 1, addr(r))),
            (None, None) if self.rounds >= u64::from(view::DEST_PATIENCE) => lead(format!("No hop answered in {} rounds: ICMP may be blocked by a firewall on this computer or its network.", self.rounds)),
            (None, None) => lead("No hop has answered yet.".to_string()),
        };
        s.push_str(&first);
        let to = if p.dest.is_some() { "the destination" } else { "the last hop that answers" };
        match p.loss_start {
            Some(l) if Some(l) == p.reference => s.push_str(&format!(" Loss starts at hop {} ({}), not at the hops before it.", l + 1, addr(l))),
            Some(l) => s.push_str(&format!(" Loss starts at hop {} ({}) and carries to {to}.", l + 1, addr(l))),
            None if p.dest.is_some_and(|d| self.hops[d].received == self.hops[d].sent && self.hops[d].unreachables == 0) => s.push_str(" No loss on the path."),
            None => {}
        }
        let limited = self.hops.iter().enumerate().filter(|(i, h)| h.loss == LossClass::Limited && Some(*i) != p.reference).count();
        match limited {
            0 => {}
            1 => s.push_str(" 1 hop loses probes that later hops do not: its router rate-limits answers, the path is fine."),
            n => s.push_str(&format!(" {n} hops lose probes that later hops do not: their routers rate-limit answers, the path is fine.")),
        }
        if let Some(m) = &self.mtu {
            s.push(' ');
            s.push_str(&m.sentence(going));
        }
        if let Some(i) = &self.isp {
            let minutes = if i.minutes == 1 { "1 minute".to_string() } else { format!("{} minutes", i.minutes) };
            let outages = match i.outages {
                0 => "no outage record".to_string(),
                1 => "1 outage record".to_string(),
                n => format!("{n} outage records"),
            };
            s.push_str(&format!(" The ISP log has written {minutes} and {outages}"));
            if i.held != i.minutes {
                s.push_str(&format!(" (it holds the newest {} minutes)", i.held));
            }
            if i.unwritten > 0 {
                s.push_str(&format!("; {} could not be written", i.unwritten));
            }
            s.push('.');
        }
        s
    }
}

impl MtuReport {
    /// The path MTU in a sentence, from the typed fields (addresses and the engine's words only).
    fn sentence(&self, going: bool) -> String {
        if !self.started {
            return if going { "Path MTU: not started yet.".into() } else { "Path MTU: not measured (the path was not known before the trace ended).".into() };
        }
        if let Some(e) = &self.error {
            return format!("Path MTU: stopped ({e}).");
        }
        let Some(v) = self.bytes else {
            return if self.done { "Path MTU: not measured.".into() } else { "Path MTU: being measured.".into() };
        };
        let at_least = if self.at_least { "at least " } else { "" };
        let real: Vec<&DropRow> = self.drops.iter().filter(|d| d.why != "cache").collect();
        let at = |d: &DropRow| d.ttl.map_or_else(|| "somewhere".to_string(), |t| format!("hop {t}"));
        let from = |d: &DropRow| d.from.map_or_else(String::new, |a| a.to_string());
        match real.first() {
            None if self.drops.is_empty() => match self.stops_at {
                Some(t) => format!("Path MTU: {v} bytes {}", crate::mtu::as_far_as(t as usize)),
                None => format!("Path MTU: {v} bytes, the whole way."),
            },
            None => format!("Path MTU: {at_least}{v} bytes; Windows already knew it, where it drops is not known."),
            Some(d) => {
                let how = match d.why {
                    "frag_needed" => format!("{} said it does not fit{}", from(d), d.next_hop_mtu.map(|m| format!(", MTU {m}")).unwrap_or_default()),
                    "refused" => format!("{} refuses bigger packets ({})", from(d), crate::icmp::words(d.status.unwrap_or_default(), false)),
                    _ => "bigger packets get no answer and no \"fragmentation needed\" comes back: a PMTUD black hole".to_string(),
                };
                let more = if real.len() > 1 { format!(" ({} drops in all)", real.len()) } else { String::new() };
                format!("Path MTU: {at_least}{v} bytes; it drops at {}: {how}.{more}", at(d))
            }
        }
    }
}

/// "14:00" of an RFC 3339 time this app wrote.
fn clock_of(iso: &str) -> &str {
    iso.get(11..16).unwrap_or("")
}

// ---------- tracing ----------

/// A background run: its id, its run file (`file` to open, `shown` for documents) and the
/// machinery's config.
struct Live {
    id: String,
    file: PathBuf,
    shown: PathBuf,
    cfg: cli_runs::Config,
}

/// Hop `k`'s sent and answered for the path MTU's normal loss: its newest outcomes as the outage
/// rule counts them (`isplog::normal_counts`, no log outages here), as the window's `mtu_loss`.
fn mtu_loss(t: &Trace, k: usize) -> (u32, u32) {
    let Some(ring) = t.recent.get(k) else { return (0, 0) };
    let (sent, lost) = crate::isplog::normal_counts(ring, ring.len(), &VecDeque::new());
    (sent, sent - lost)
}

/// The path MTU scan's plan for the trace as it stands, as the window's Path MTU button makes it.
fn mtu_plan(t: &Trace) -> Option<Plan> {
    let r = t.reference()?;
    Some(Plan {
        ipv6: t.target.is_ipv6(),
        reference: r,
        dest: t.dest_hop() == Some(r),
        answers: t.hops[..=r].iter().map(crate::trace::Hop::answers).collect(),
        addrs: t.hops[..=r].iter().map(|h| h.responders.list.iter().map(|x| x.addr).collect()).collect(),
        link: None,
        cached: None,
        loss: (0..=r).map(|k| mtu_loss(t, k)).collect(),
    })
}

/// A background run's ISP log (`start run --isp`): the window's log, kept in the run's own side
/// file in the runs folder (`<id>.isp`; after a trim, `<id>.isp<n>`, the newest generation being
/// the log), never in the window's `logs`. The runs folder is held as itself for the run's life
/// (`cli_runs::runs_folder`), the file made new by its handle (`cli_guard::create_shared_at`:
/// nothing replaced, no link followed, readable while written) and written a minute at a time, so
/// a killed run keeps every minute up to its last. What the file holds is mirrored in memory for
/// the window's ring (`logfile::ring`: past 16 MB the newest 12 MB go into the next generation,
/// written whole before the old one is deleted).
struct IspLog {
    folder: cli_runs::Folder,
    id: String,
    /// The generation being written (a file in the app; the tests hand in one that fails).
    file: Option<Box<dyn crate::logfile::CutBack>>,
    generation: u32,
    /// What the file holds; its length is where the next write begins.
    mirror: Vec<u8>,
    /// Lines that could not be written yet (tried again with the next minute), at most
    /// `logfile::QUEUE_LINES`; dropped ones are counted.
    pending: VecDeque<String>,
    dropped: u64,
    /// The next DNS checks are due at this session moment (ms); their answers, and which check
    /// is under way.
    next_dns_ms: u64,
    answers: Arc<Mutex<Vec<(Which, Check)>>>,
    busy: [Arc<AtomicBool>; 2],
    rep: IspRep,
    /// Minute records the log's file holds now (after a trim, those kept).
    held_minutes: u64,
    /// The next generation could not be made at the cap, or a write that failed part way could
    /// not be cut back: nothing more is written.
    full: bool,
}

/// A generation's file name: `<id>.isp`, `<id>.isp1`, ...
fn isp_name(id: &str, generation: u32) -> String {
    if generation == 0 { format!("{id}.{ISP_KIND}") } else { format!("{id}.{ISP_KIND}{generation}") }
}

/// The generation an ISP log's file name says, for this id; None for any other name.
fn isp_generation(id: &str, name: &str) -> Option<u32> {
    let rest = name.strip_prefix(id)?.strip_prefix('.')?.strip_prefix(ISP_KIND)?;
    match rest {
        "" => Some(0),
        d if d.len() <= 6 && d.bytes().all(|b| b.is_ascii_digit()) && !d.starts_with('0') => d.parse().ok(),
        _ => None,
    }
}

impl IspLog {
    /// The log begun: its file made new in the runs folder and its run record written (the
    /// window's `start_log`: the record names the target, the options, this version and the
    /// interface the trace leaves through).
    fn begin(cfg: &cli_runs::Config, id: &str, rec: RunRec, now_ms: u64) -> Result<IspLog, Failure> {
        let failed = |detail: String| Failure::new("io", "The run's ISP log could not be begun, so the run did not begin.").with_state("isp_failed").with_detail(detail);
        let folder = cli_runs::runs_folder(cfg, true).map_err(|r| failed(r.state.clone().unwrap_or_else(|| r.code.to_string())))?;
        let mut log = IspLog { folder, id: id.to_string(), file: None, generation: 0, mirror: Vec::new(), pending: VecDeque::new(), dropped: 0, next_dns_ms: now_ms, answers: Arc::default(), busy: [Arc::default(), Arc::default()], rep: IspRep::default(), held_minutes: 0, full: false };
        log.file = Some(Box::new(log.create(0).map_err(|e| failed(e.word().to_string()))?));
        log.append(vec![Record::Run(rec).line()], 0);
        if !log.pending.is_empty() {
            return Err(failed("the first record could not be written".into()));
        }
        Ok(log)
    }

    /// A generation's file made new by the runs folder's handle (a leftover of that name from a
    /// run killed mid-trim is deleted first, as itself), readable by others while it is written.
    fn create(&self, generation: u32) -> Result<std::fs::File, guard::AtError> {
        let held = self.folder.held().ok_or(guard::AtError::Missing)?;
        let name = isp_name(&self.id, generation);
        match guard::create_shared_at(held, OsStr::new(&name), guard::Share { read: true, ..guard::Share::default() }) {
            Err(guard::AtError::Exists) => {
                guard::delete_at(held, OsStr::new(&name))?;
                guard::create_shared_at(held, OsStr::new(&name), guard::Share { read: true, ..guard::Share::default() })
            }
            r => r,
        }
    }

    /// `lines` (and any still waiting) written to the file; once written, counted as minutes and
    /// outages. Past the window's cap the log is trimmed into its next generation. `now_unix`:
    /// for the ring's sense of "newest".
    fn append(&mut self, lines: Vec<String>, now_unix: u64) {
        // Full at the cap (the next generation could not be made): counted, never written.
        if self.full {
            self.dropped += lines.len() as u64;
            return;
        }
        self.pending.extend(lines);
        while self.pending.len() > crate::logfile::QUEUE_LINES {
            self.pending.pop_front();
            self.dropped += 1;
        }
        if self.pending.is_empty() {
            return;
        }
        let mut buf = String::new();
        for l in &self.pending {
            buf.push_str(l);
            buf.push('\n');
        }
        let Some(f) = self.file.as_mut() else { return };
        // As the window's log: a write that fails part way is cut back to where it began, so the
        // lines written again with the next minute are in the file once, on a line of their own.
        // When even the cut-back fails, nothing more is written (a minute could be in it twice):
        // the run goes on and the rest is counted unwritten.
        if let Err((_, cut)) = crate::logfile::append_at(&mut **f, self.mirror.len() as u64, buf.as_bytes()) {
            if !cut {
                self.full = true;
            }
            return;
        }
        // Counted only now: a line that waits, or is dropped from the queue, was never written.
        for l in &self.pending {
            if l.starts_with("{\"kind\":\"min\"") {
                self.rep.minutes += 1;
                self.held_minutes += 1;
            } else if l.starts_with("{\"kind\":\"outage\"") {
                self.rep.outages += 1;
            }
        }
        self.pending.clear();
        self.mirror.extend_from_slice(buf.as_bytes());
        if self.mirror.len() as u64 > crate::logfile::CAP_BYTES {
            self.trim(now_unix);
        }
    }

    /// The window's ring: the newest records within `KEEP_BYTES` written whole under a temporary
    /// name (`<id>.ispnew`, a side file of the run's own), then renamed into place as the next
    /// generation by the runs folder's handle (nothing there is replaced: a leftover of that name
    /// from a killed run is deleted first), so a reader finds the old log or the whole new one,
    /// never an empty or half one; then the old file is let go of and deleted. The new file's
    /// handle shares deleting only so it can be renamed while it stays open for the minutes to
    /// come. When the next generation cannot be made, logging stops at the cap (`full`): the run
    /// goes on, and every record from then on is counted unwritten (the run ends `partial`).
    fn trim(&mut self, now_unix: u64) {
        use std::io::Write;
        let Some(held) = self.folder.held() else {
            self.full = true;
            return;
        };
        let kept = crate::logfile::ring(&self.mirror, now_unix, crate::logfile::KEEP_BYTES);
        let next = self.generation + 1;
        let (tmp, name) = (format!("{}.{ISP_KIND}new", self.id), isp_name(&self.id, next));
        let share = guard::Share { read: true, delete: true, ..guard::Share::default() };
        let made = match guard::create_shared_at(held, OsStr::new(&tmp), share) {
            Err(guard::AtError::Exists) => guard::delete_at(held, OsStr::new(&tmp)).and_then(|()| guard::create_shared_at(held, OsStr::new(&tmp), share)),
            r => r,
        };
        let placed = made.ok().and_then(|mut f| {
            let written = f.write_all(&kept).is_ok();
            // A leftover of the next generation's name (a run killed mid-trim) goes first.
            let _ = guard::delete_at(held, OsStr::new(&name));
            (written && guard::rename_at(held, OsStr::new(&tmp), OsStr::new(&name)).is_ok()).then_some(f)
        });
        let Some(f) = placed else {
            let _ = guard::delete_at(held, OsStr::new(&tmp));
            self.full = true;
            return;
        };
        let old = self.generation;
        self.file = Some(Box::new(f));
        self.generation = next;
        self.held_minutes = kept.split(|b| *b == b'\n').filter(|l| l.starts_with(b"{\"kind\":\"min\"")).count() as u64;
        self.mirror = kept;
        if let Some(held) = self.folder.held() {
            let _ = guard::delete_at(held, OsStr::new(&isp_name(&self.id, old)));
        }
    }

    /// What the report says of the log.
    fn rep(&self) -> IspRep {
        IspRep { unwritten: self.pending.len() as u64 + self.dropped, held: self.held_minutes, ..self.rep }
    }
}

/// The trace under way.
struct Tracer<'a> {
    a: &'a TraceArgs,
    svc: &'a Services,
    live: Option<&'a Live>,
    session: Session,
    resolver: Resolver,
    mtu: Option<MtuRun>,
    mtu_tried: bool,
    /// When the probing began and when it ends (wall clock, ms since 1970).
    from_ms: i64,
    to_ms: i64,
    /// The last moment looked at.
    last_ms: i64,
    /// Rounds a manual session has been stepped.
    stepped: u32,
    retried_at: i64,
    saved_at: Option<i64>,
    /// `start run --isp`: the run's ISP log.
    isp: Option<IspLog>,
}

impl<'a> Tracer<'a> {
    /// The trace begins now: its prober threads (one per hop, the engine's own), its resolver,
    /// and with `--isp` the run's ISP log (the window's `start_log`).
    fn begin(a: &'a TraceArgs, ip: IpAddr, svc: &'a Services, live: Option<&'a Live>) -> Result<Tracer<'a>, Failure> {
        let now = (svc.now_ms)();
        let mut trace = Trace::new(ip, &a.host, a.opts, svc.wall(now));
        trace.started_unix = now.max(0) as u64;
        let started = if svc.manual { Session::manual(&*svc.net, trace) } else { Session::start(&*svc.net, trace) };
        // Windows' ICMP handles that would not open, or a prober thread that could not be
        // started: the sentence names neither, the detail says which.
        let session = started.map_err(|e| Failure::new("io", "The trace could not start.").with_state("cannot_probe").with_detail(e))?;
        let isp = match live.filter(|_| a.isp) {
            None => None,
            Some(l) => {
                let at = session.now_ms();
                session.trace.lock().unwrap_or_else(|e| e.into_inner()).start_log(1, at);
                let rec = RunRec {
                    v: crate::isplog::LOG_VERSION,
                    at: now.max(0) as u64,
                    target: a.host.clone(),
                    addr: ip,
                    interval_ms: a.opts.interval_ms,
                    size: a.opts.size,
                    timeout_ms: a.opts.timeout_ms,
                    max_hops: a.opts.max_hops,
                    version: crate::VERSION.into(),
                    via: svc.net.via(ip),
                };
                match IspLog::begin(&l.cfg, &l.id, rec, at) {
                    Ok(log) => Some(log),
                    Err(f) => {
                        session.stop();
                        return Err(f);
                    }
                }
            }
        };
        Ok(Tracer { a, svc, live, session, resolver: Resolver::new(svc.lookup.clone(), svc.manual), mtu: None, mtu_tried: false, from_ms: now, to_ms: now.saturating_add(a.for_ms as i64), last_ms: now, stepped: 0, retried_at: now, saved_at: None, isp })
    }

    /// The ISP log's look (the window's `log_tick`): the DNS checks when due (every 30 s, each on
    /// a worker of its own, one still out never doubled; inline in the tests), the wall clock
    /// followed forward after a sleep (`Trace::reanchor`), the checks' answers into their minute,
    /// then the complete minutes and the outages found or ended to the log. `all`: every minute,
    /// the one being filled too (the end).
    fn log_tick(&mut self, all: bool) {
        let Some(log) = self.isp.as_mut() else { return };
        let now = self.session.now_ms();
        let ipv6 = self.session.trace.lock().unwrap_or_else(|e| e.into_inner()).target.is_ipv6();
        if !all && now >= log.next_dns_ms {
            log.next_dns_ms += crate::isplog::DNS_EVERY_MS;
            if log.next_dns_ms <= now {
                log.next_dns_ms = now + crate::isplog::DNS_EVERY_MS;
            }
            for which in [Which::System, Which::Public] {
                let busy = log.busy[which as usize].clone();
                if busy.swap(true, Ordering::SeqCst) {
                    continue;
                }
                let (dns, slot, done) = (self.svc.dns.clone(), log.answers.clone(), busy.clone());
                let work = move || {
                    let c = dns.check(which, ipv6);
                    slot.lock().unwrap_or_else(|e| e.into_inner()).push((which, c));
                    done.store(false, Ordering::SeqCst);
                };
                if self.svc.manual {
                    work();
                } else if std::thread::Builder::new().name("dns-check".into()).stack_size(256 * 1024).spawn(work).is_err() {
                    busy.store(false, Ordering::SeqCst);
                }
            }
        }
        let wall = (self.svc.now_ms)().max(0) as u64;
        let lines = {
            let mut t = self.session.trace.lock().unwrap_or_else(|e| e.into_inner());
            if wall > t.unix(now) + crate::controller::CLOCK_STEP_MS {
                t.reanchor(now, wall);
            }
            for (which, c) in std::mem::take(&mut *log.answers.lock().unwrap_or_else(|e| e.into_inner())) {
                t.record_dns(which, now, &c);
            }
            if all {
                t.end_log();
            }
            let lines = crate::controller::log_lines(&mut t, &self.resolver.known, now, all, None);
            if all {
                t.log = None;
            }
            lines
        };
        log.append(lines, wall);
    }

    /// The ISP log's records that could not be written by the end: the run is partial.
    fn isp_unwritten(&self) -> Option<Failure> {
        let n = self.isp.as_ref().map(|l| l.rep().unwritten).filter(|n| *n > 0)?;
        Some(Failure::new("partial", "The trace is done, but its ISP log could not take every record.").with_state("isp_unwritten").with_detail(format!("{n} records not written")))
    }

    /// Probes could not leave this computer (Windows' words).
    fn cannot_send(&self) -> Option<&'static str> {
        self.session.trace.lock().unwrap_or_else(|e| e.into_inner()).fatal.as_deref().and_then(icmp_word)
    }

    /// The window's poll: a manual session stepped to the rounds due, new responders to the
    /// lookups, failed lookups asked again every 30 s, the path MTU scan started once the path
    /// has shown itself.
    fn tick(&mut self) {
        let now = (self.svc.now_ms)();
        self.last_ms = now;
        if self.svc.manual {
            let interval = i64::from(self.a.opts.interval_ms.max(1));
            let all = ((self.to_ms - self.from_ms) + interval - 1) / interval;
            let due = ((now - self.from_ms) / interval + 1).min(all).max(0) as u32;
            if due > self.stepped {
                self.session.step(due - self.stepped);
                self.stepped = due;
            }
            if let Some(m) = &self.mtu {
                m.steps(1);
            }
        }
        self.feed();
        if now - self.retried_at >= RETRY_MS {
            self.retried_at = now;
            self.resolver.retry_failed(self.a.names_on(), self.a.asn);
        }
        if self.a.mtu && !self.mtu_tried {
            let plan = {
                let t = self.session.trace.lock().unwrap_or_else(|e| e.into_inner());
                (t.round() >= MTU_AFTER_ROUNDS && t.fatal.is_none()).then(|| mtu_plan(&t)).flatten().map(|p| (p, t.target))
            };
            if let Some((plan, dest)) = plan {
                self.mtu_tried = true;
                let net = self.svc.net.clone();
                self.mtu = if self.svc.manual { MtuRun::manual(net, dest, plan) } else { MtuRun::spawn(net, dest, plan) }.ok();
            }
        }
        self.log_tick(false);
    }

    /// New responders to the lookups (as switched on); no lock held while the resolver works (in
    /// the tests it works inline).
    fn feed(&self) {
        let fresh = std::mem::take(&mut self.session.trace.lock().unwrap_or_else(|e| e.into_inner()).new_addrs);
        for a in fresh {
            self.resolver.want(a, self.a.asks_name(a), self.a.asn);
        }
    }

    /// Wait until `until` (ms since 1970); a background run looks for a stop request meanwhile
    /// and saves its file. True when asked to stop.
    fn wait(&mut self, until: i64) -> bool {
        loop {
            if let Some(l) = self.live {
                if cli_runs::pending(&l.cfg, &l.id, "stop") {
                    return true;
                }
                let now = (self.svc.now_ms)();
                if self.saved_at.is_none_or(|t| now >= t + SAVE_MS as i64) {
                    self.save(RunState::Running, None);
                }
            }
            let left = until - (self.svc.now_ms)();
            if left <= 0 {
                return false;
            }
            (self.svc.pause)((left as u64).min(POLL_MS));
        }
    }

    /// The trace's window: the engine probes on its own threads; this looks every quarter second.
    /// The state it ended in (done also when probes could not leave this computer).
    fn go(&mut self) -> RunState {
        self.tick();
        loop {
            let now = (self.svc.now_ms)();
            if now >= self.to_ms || self.cannot_send().is_some() {
                return RunState::Done;
            }
            if self.wait((now + POLL_MS as i64).min(self.to_ms)) {
                return RunState::Stopped;
            }
            self.tick();
        }
    }

    /// The probing ends: the threads let go, the path MTU scan stopped, and names still on their
    /// way waited for a moment (at most `LATE_NAMES_MS`).
    fn finish(&mut self) {
        self.last_ms = (self.svc.now_ms)();
        self.session.stop();
        if let Some(m) = &self.mtu {
            m.stop();
        }
        self.feed();
        // The ISP log ends (the window's `end_log`): what it holds is written, an outage still
        // open as "still out when the log stopped".
        self.log_tick(true);
        // The numbers are final now: saved before the wait for late names, so a background run's
        // file never lags its last round by that wait and the report's writing.
        if self.live.is_some() {
            self.save(RunState::Running, None);
        }
        if self.svc.manual || !(self.a.names_on() || self.a.asn) {
            return;
        }
        let until = (self.svc.now_ms)() + LATE_NAMES_MS;
        while (self.svc.now_ms)() < until {
            let pending = {
                let t = self.session.trace.lock().unwrap_or_else(|e| e.into_inner());
                let known = self.resolver.known.lock().unwrap_or_else(|e| e.into_inner());
                // Only the lookups asked: a private hop's name is never asked with --names public.
                t.hops
                    .iter()
                    .flat_map(|h| h.responders.list.iter().map(|r| r.addr))
                    .filter(|ip| {
                        let n = known.names.get(ip);
                        let name = self.a.asks_name(*ip) && n.is_some_and(|n| n.host_ask == Ask::Pending);
                        let asn = self.a.asn && !resolve::is_private(*ip) && n.is_some_and(|n| n.as_ask == Ask::Pending);
                        name || asn
                    })
                    .count()
            };
            if pending == 0 {
                return;
            }
            (self.svc.pause)(POLL_MS);
        }
    }

    /// The answer as it stands.
    fn report(&self, state: Option<RunState>, outcome: Option<&'static str>) -> Report {
        let t = self.session.trace.lock().unwrap_or_else(|e| e.into_inner());
        let known = self.resolver.known.lock().unwrap_or_else(|e| e.into_inner());
        let p = view::path(&t, &known, self.a.names_on());
        let mtu = self.mtu.as_ref().map(|m| {
            let running = m.running(); // (it locks the state: not while a copy is being made)
            (m.state.lock().unwrap_or_else(|e| e.into_inner()).clone(), running)
        });
        let hops = p
            .hops
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let (name, name_lookup) = h.addr.map(|a| name_of(&known, a, self.a.names)).map_or((None, None), |(n, w)| (n, Some(w)));
                let (as_number, as_name, as_lookup) = h.addr.map(|a| as_of(&known, a, self.a.asn)).map_or((None, None, None), |(n, s, w)| (n, s, Some(w)));
                let s = &t.hops[i].stats;
                HopRow {
                    address: h.addr,
                    name,
                    name_lookup,
                    as_number,
                    as_name,
                    as_lookup,
                    sent: h.sent,
                    received: h.received,
                    unreachables: h.unreachables,
                    rtt: [ms_of(s.last_us), h.avg.map(round3), ms_of(s.best_us), ms_of(s.worst_us), h.stdev.map(round3), h.jitter.map(round3)],
                    loss: h.class,
                    slow: h.slow,
                    slow_against: if h.slow { h.later_avg.map(round3) } else { None },
                    unreachable: h.unreachable,
                    responders: h.responders.iter().map(|r| Resp { address: r.addr, name: name_of(&known, r.addr, self.a.names).0, replies: r.replies }).collect(),
                    other_replies: h.other_replies,
                    mtu: mtu.as_ref().and_then(|(m, _)| hop_mtu(m, i)),
                }
            })
            .collect::<Vec<_>>();
        // The window's rule for the path's events: loss bursts at a rate-limiting router are the
        // router's business. Newest first, at most --limit.
        let shown: Vec<&crate::trace::Event> = t.events.iter().filter(|e| e.hop < p.hops.len()).filter(|e| !matches!(e.kind, EventKind::LossBurst { .. }) || Some(e.hop) == p.reference || p.hops[e.hop].class == LossClass::Real).collect();
        let events = shown
            .iter()
            .rev()
            .take(self.a.events)
            .map(|e| {
                // Dated by the anchor in force then, as the ISP log dates it: an event from before
                // a sleep stays before it.
                let at = self.svc.iso(t.unix(e.at_ms + t.origin_ms) as i64);
                let (kind, from, to, count, ended, status) = match &e.kind {
                    EventKind::RouteChange { from, to } => ("route_change", Some(*from), Some(*to), None, None, None),
                    EventKind::LossBurst { count, ended } => ("loss_burst", None, None, Some(*count), Some(*ended), None),
                    EventKind::Unreachable { from, status } => ("unreachable", Some(*from), None, None, None, Some(*status)),
                };
                EventRow { at, ttl: e.hop as u64 + 1, kind, from, to, count, ended, status }
            })
            .collect();
        // Where the window really ends: the planned end for a complete trace, now for one under way
        // (a failure keeps the last saved moment), the last moment for one that ended early.
        let to = match (outcome, state) {
            (Some("complete"), _) => self.to_ms,
            (None, Some(s)) if s.going() => (self.svc.now_ms)().min(self.to_ms),
            _ => self.last_ms.min(self.to_ms),
        };
        Report {
            state,
            run: state.and(self.live).map(|l| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: self.svc.iso(self.from_ms), to: self.svc.iso(self.to_ms) }),
            from: self.svc.iso(self.from_ms),
            to: self.svc.iso(to),
            planned_to: self.svc.iso(self.to_ms),
            interval_ms: u64::from(self.a.opts.interval_ms),
            host: self.a.host.clone(),
            address: Some(t.target),
            host_in_summary: true,
            size: u64::from(self.a.opts.size),
            max_hops: u64::from(self.a.opts.max_hops),
            names: self.a.names,
            asn: self.a.asn,
            mtu_asked: self.a.mtu,
            begun: true,
            outcome,
            cannot_send: t.fatal.as_deref().and_then(icmp_word),
            rounds: u64::from(t.round()),
            dest: p.dest,
            reference: p.reference,
            loss_start: p.loss_start,
            silent_tail: p.silent_tail,
            hops,
            events_total: shown.len() as u64,
            events,
            mtu: self.a.mtu.then(|| match &mtu {
                None => MtuReport { started: false, done: false, probes: 0, bytes: None, at_least: false, stops_at: None, drops: Vec::new(), error: None },
                Some((m, running)) => mtu_report(m, !running),
            }),
            isp: self.isp.as_ref().map(IspLog::rep),
        }
    }

    /// The window's report of this trace (`report::text` or `csv`), for `--report`.
    fn window_report(&self, csv: bool) -> Vec<u8> {
        let t = self.session.trace.lock().unwrap_or_else(|e| e.into_inner());
        let known = self.resolver.known.lock().unwrap_or_else(|e| e.into_inner());
        // With --names public, a private hop's name was not asked: for the report it has none (its
        // "Lookups" line counts only what was asked), never "not looked up (past the limits)".
        let mut known = known.clone();
        if self.a.names == "public" {
            let private: Vec<IpAddr> = t.hops.iter().flat_map(|h| h.responders.list.iter().map(|r| r.addr)).filter(|ip| resolve::is_private(*ip)).collect();
            for ip in private {
                let n = known.names.entry(ip).or_insert_with(|| resolve::Name { private: true, ..resolve::Name::default() });
                n.host = None;
                n.host_ask = Ask::Answered;
                if !self.a.asn {
                    n.as_ask = Ask::Answered;
                }
            }
        }
        let path = view::path(&t, &known, self.a.names_on());
        let mtu = self.mtu.as_ref().map(|m| m.state.lock().unwrap_or_else(|e| e.into_inner()).clone());
        let ran = (self.last_ms - self.from_ms).max(0) as u64;
        let local = |ms: u64| self.svc.wall(ms.min(i64::MAX as u64) as i64);
        let c = crate::report::Context { trace: &t, path: &path, known: &known, names: self.a.names_on(), asn: self.a.asn, ran_ms: ran, mtu: mtu.as_ref(), local: &local };
        if csv { crate::report::csv(&c, &(self.svc.csv_format)()).into_bytes() } else { crate::host::clipboard_text(&crate::report::text(&c)).into_bytes() }
    }

    /// A background run's file, rewritten whole (beside it, then moved over it).
    fn save(&mut self, state: RunState, error: Option<&Failure>) {
        let Some(l) = self.live else { return };
        let outcome = (!state.going()).then_some(if state == RunState::Stopped { "stopped" } else if self.cannot_send().is_some() { "cannot_send" } else { "complete" });
        let result = self.report(Some(state), outcome).json();
        save_result(l, result, error);
        self.saved_at = Some((self.svc.now_ms)());
    }
}

/// A run's document saved to its file, and kept as what a panic marks failed from now on.
fn save_result(l: &Live, result: J, error: Option<&Failure>) {
    let doc = run_document(&result, error);
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
    let _ = cli_runs::save(&l.file, doc.as_bytes());
}

fn hop_mtu(m: &Mtu, i: usize) -> Option<HopMtuRow> {
    let h = m.hops.get(i)?;
    Some(HopMtuRow { bytes: h.value, at_least: h.at_least, inferred: h.inferred, state: if m.probing() == Some(i) { "probing" } else { mtu_state_word(h.state) } })
}

fn mtu_report(m: &Mtu, done: bool) -> MtuReport {
    let drops = m
        .drops
        .iter()
        .map(|d| {
            let (why, from, next_hop_mtu, status) = match &d.why {
                Why::FragNeeded { from, mtu } => ("frag_needed", Some(*from), *mtu, None),
                Why::Silent => ("silent", None, None, None),
                Why::Refused { from, status } => ("refused", Some(*from), None, Some(*status)),
                Why::Cache => ("cache", None, None, None),
            };
            DropRow { ttl: d.hop.map(|h| h as u64 + 1), after_ttl: d.after.map(|h| h as u64 + 1), bytes: d.size, above: d.above, why, from, next_hop_mtu, status, silent_between: d.silent_between }
        })
        .collect();
    MtuReport { started: true, done: done || m.done, probes: m.probes, bytes: m.path_mtu(), at_least: m.hops.last().is_some_and(|h| h.at_least), stops_at: m.stops_at().map(|k| k as u64 + 1), drops, error: m.error.clone() }
}

/// The trace, from `at` (a wait for `--from` first), its `--report` written at the end. The report
/// and the error a run ends with (`partial` when the report could not be written).
fn trace_run(a: &TraceArgs, ip: IpAddr, at: i64, call: &Call, svc: &Services, live: Option<&Live>) -> (Report, RunState, Option<Failure>) {
    let planned = |state: Option<RunState>| Report::idle(a, Some(ip), svc.iso(at), svc.iso(at.saturating_add(a.for_ms as i64)), state, live.map(|l| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: svc.iso(at), to: svc.iso(at.saturating_add(a.for_ms as i64)) }));
    // The wait for --from: a background run looks for a stop request meanwhile and saves its file.
    let mut saved: Option<i64> = None;
    loop {
        let now = (svc.now_ms)();
        if now >= at {
            break;
        }
        if let Some(l) = live {
            if cli_runs::pending(&l.cfg, &l.id, "stop") {
                let r = planned(Some(RunState::Stopped));
                save_result(l, r.json(), None);
                return (r, RunState::Stopped, None);
            }
            if saved.is_none_or(|t| now >= t + SAVE_MS as i64) {
                save_result(l, planned(Some(RunState::Waiting)).json(), None);
                saved = Some(now);
            }
        }
        (svc.pause)(((at - now) as u64).min(if live.is_some() { POLL_MS } else { u64::MAX }));
    }
    let mut tr = match Tracer::begin(a, ip, svc, live) {
        Ok(t) => t,
        Err(f) => {
            let r = planned(live.map(|_| RunState::Failed));
            if let Some(l) = live {
                save_result(l, r.json(), Some(&f));
            }
            return (r, RunState::Failed, Some(f));
        }
    };
    #[cfg(feature = "dev-hooks")]
    if live.is_some() && dev("detached") {
        panic!("a panic on purpose (VIBETRACE_DEV_PANIC)");
    }
    if live.is_some() {
        tr.save(RunState::Running, None);
    }
    let state = tr.go();
    tr.finish();
    let outcome = if state == RunState::Stopped { "stopped" } else if tr.cannot_send().is_some() { "cannot_send" } else { "complete" };
    let mut error = write_report(&tr, call, svc, live.is_some());
    if let Some(f) = tr.isp_unwritten() {
        core::add_failure(&mut error, "--isp", f);
    }
    let report = tr.report(live.map(|_| state), Some(outcome));
    if live.is_some() {
        tr.save(state, error.as_ref());
    }
    (report, state, error)
}

/// `--report`: the window's report, written whole (core's writer: a temporary file inside its
/// folder, put under its name by the no-replace move unless `--overwrite`); a background run checks
/// the output rule once more first. A failure is `partial`: the run's numbers stand.
fn write_report(tr: &Tracer, call: &Call, svc: &Services, late: bool) -> Option<Failure> {
    let out = call.file("--report")?;
    let shown = out.path.shown();
    let partial = |inner: Failure| Failure { state: inner.state.or(Some("report_failed")), detail: inner.detail, ..Failure::new("partial", "The trace is done, but its report file could not be written.").with_path(&shown) };
    if late && let Err(f) = recheck_report(&out.path, svc) {
        return Some(partial(f));
    }
    let csv = shown.extension().is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    call.write("--report", &tr.window_report(csv)).err().map(partial)
}

fn run_now(call: &Call, svc: &Services) -> Outcome<J> {
    let p = call.parsed();
    let ready = work_out(p, "run").and_then(|a| {
        let at = when(p, svc, "run")?;
        let ip = target(&a, svc)?;
        Ok((a, at, ip))
    });
    let (a, at, ip) = match ready {
        Ok(x) => x,
        Err(f) => return Outcome::fail(f),
    };
    let (report, state, error) = trace_run(&a, ip, at, call, svc, None);
    // A trace that could not begin is no measurement: its error alone.
    if state == RunState::Failed {
        return Outcome { result: None, error };
    }
    Outcome { result: Some(report.json()), error }
}

// ---------- start, the background run, status, stop, runs ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let w = svc.wall((svc.now_ms)());
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", w.year, w.month, w.day, w.hour, w.minute, w.second)
}

/// `start run [run's arguments]`: the run detached. `start` looks the host up itself (a name that
/// does not resolve is answered at once); the background copy's line is `_detached <id> <file>` and
/// the run's own line as core writes it for a copy (`cli_core::command_line_with`: the report file
/// by full path, the copy starts elsewhere), `--from` left out for the moment it came to (`--at`),
/// and the address added (`--address`), so the copy traces exactly what `start` looked up.
fn start_run(call: &Call, svc: &Services) -> Result<J, Failure> {
    let parsed = call.parsed();
    let a = work_out(parsed, "start")?;
    let at = when(parsed, svc, "start")?;
    let ip = target(&a, svc)?;
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let (from, to) = (svc.iso(at), svc.iso(at.saturating_add(a.for_ms as i64)));
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let meta = RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, from: from.clone(), to: to.clone() };
        run_document(&Report::idle(&a, Some(ip), from.clone(), to.clone(), Some(RunState::Waiting), Some(meta)).json(), None).into_bytes()
    };
    let (at_text, ip_text) = (at.to_string(), ip.to_string());
    let copy = core::command_line_with(parsed, &call.world.cwd, &["--from"], &[("--at", Some(OsStr::new(&at_text))), ("--address", Some(OsStr::new(&ip_text)))]);
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started, "from" => from.as_str(), "to" => to.as_str() };
    if lossy {
        run.set("lossy", true);
    }
    // To the second when the run is shorter than a minute ("from 10:44 to 10:44" says nothing).
    let clock = |iso: &str| if a.for_ms < 60_000 { iso.get(11..19).unwrap_or("").to_string() } else { clock_of(iso).to_string() };
    let summary = format!("A background trace of {} ({ip}) runs from {} to {}.", core::clean_name(&a.host, SUMMARY_HOST), clock(&from), clock(&to));
    Ok(J::result(summary, vec![("run", run)]))
}

/// The background copy: `_detached <id> <file> run <run's line> --at <ms> --address <ip>`. Its
/// document goes to its run file; stdout is nobody's. Its own checks first (the line is sound), then
/// it takes over only the file `start` prepared, holding the run's lock and the one slot
/// (`cli_runs::take_over`), then waits for its start and traces.
fn detached(call: &Call, svc: &Services) -> Outcome<J> {
    let parsed = call.parsed();
    let (id, file) = (parsed.via_args[0].to_string_lossy().into_owned(), PathBuf::from(&parsed.via_args[1]));
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let shown = shown_place(&file, svc);
    // `prepare` has judged both: a number within 25 hours, a traceable address.
    let at = parsed.number("--at").and_then(|n| i64::try_from(n).ok()).unwrap_or_default();
    let ip = parsed.str("--address").ok().flatten().and_then(|s| s.parse::<IpAddr>().ok());
    let ready = work_out(parsed, CHILD).and_then(|a| ip.map(|ip| (a, ip)).ok_or_else(|| late_usage(CHILD, "The background run was started with arguments it cannot read.")));
    let (a, ip) = match ready {
        Ok(x) => x,
        Err(f) => {
            // A refusal goes back to `start` as its answer, before the copy announces itself.
            let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
            if let Some(s) = f.state {
                r = r.state(s);
            }
            cli_runs::refuse_start(&cfg, &id, &r);
            return Outcome::fail(f);
        }
    };
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: "run".into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    let live = Live { id: id.clone(), file, shown, cfg: cfg.clone() };
    // Before its first save, the result a panic would mark: a whole one, with nothing probed yet.
    let meta = RunMeta { id: id.clone(), file: live.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: svc.iso(at), to: svc.iso(at.saturating_add(a.for_ms as i64)) };
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(Report::idle(&a, Some(ip), svc.iso(at), svc.iso(at.saturating_add(a.for_ms as i64)), Some(RunState::Waiting), Some(meta)).json());
    let (report, state, error) = trace_run(&a, ip, at, call, svc, Some(&live));
    cli_runs::finish(&cfg, &id, state);
    let outcome = Outcome { result: Some(report.json()), error };
    drop(taken);
    outcome
}

// ---------- isp-report: the ISP logs, read only ----------

/// A log read refused, in its word: missing is `not_found`, larger than a log grows `damaged`,
/// the guard's words for a link, a folder, a device (never followed, never read).
fn log_read_refusal(r: guard::ReadRefusal, shown: &Path) -> Failure {
    match r {
        guard::ReadRefusal::Missing => Failure::new("not_found", "There is no such ISP log.").with_path(shown),
        guard::ReadRefusal::TooBig => Failure::refused("That file is larger than an ISP log grows, so it was not read.", "damaged").with_path(shown),
        guard::ReadRefusal::Io(e) => Failure::new("io", "The ISP log could not be read.").with_path(shown).with_detail(core::os_words(&e)),
        other => Failure::refused("The ISP log's name is not a plain file, so it was not opened.", other.word()).with_path(shown),
    }
}

/// An own folder that cannot be walked to as itself: missing is `not_found`, the rest refused by
/// the walk's word.
fn own_walk_refusal(r: guard::WalkRefusal, shown: &Path) -> Failure {
    match r {
        guard::WalkRefusal::Missing { .. } => Failure::new("not_found", "There is no such ISP log.").with_path(shown),
        r => Failure::refused("VibeTrace's own folder could not be walked to as itself, so nothing was read.", r.word()).with_path(shown),
    }
}

/// The newest generation of a run's ISP log in the held runs folder (`<id>.isp`, `<id>.isp<n>`):
/// its name, plain files only.
fn newest_isp(f: &cli_runs::Folder, id: &str) -> Option<String> {
    let listing = guard::list_at(f.held()?, 100_000).ok()?;
    listing.entries.iter().filter(|e| e.is_plain_file()).filter_map(|e| e.name.to_str().and_then(|n| isp_generation(id, n).map(|g| (g, n.to_string())))).max_by_key(|(g, _)| *g).map(|(_, n)| n)
}

/// A window log's file name as the window makes it (`logfile::file_name`): the host and family.
fn window_log_name(name: &str) -> Option<(&str, bool)> {
    let (host, fam) = name.strip_suffix(".jsonl")?.rsplit_once(' ')?;
    let ipv6 = match fam {
        "IPv4" => false,
        "IPv6" => true,
        _ => return None,
    };
    (!host.is_empty() && host.len() <= 100 && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')).then_some((host, ipv6))
}

/// The window log `isp-report <arg>` reads, by `read`: the file of exactly that name when there
/// is one (the name `isp-report` lists it under, as 0.2.5 read it), else the host's as the
/// window names it now (`logfile::file_name`). Err: the name and why it could not be read
/// (missing: the window's name for the host).
fn window_log(arg: &str, host: &str, ipv6: bool, read: impl Fn(&str) -> Result<Vec<u8>, guard::ReadRefusal>) -> Result<(String, Vec<u8>), (String, guard::ReadRefusal)> {
    // Case aside, as 0.2.5 read it: the listing names every log in lower case.
    let listed = format!("{} {}.jsonl", arg.to_ascii_lowercase(), if ipv6 { "IPv6" } else { "IPv4" });
    let name = crate::logfile::file_name(host, ipv6);
    let first = (listed != name && window_log_name(&listed).is_some()).then_some(listed);
    for n in first.into_iter().chain([name.clone()]) {
        match read(&n) {
            Ok(b) => return Ok((n, b)),
            Err(guard::ReadRefusal::Missing) => {}
            Err(e) => return Err((n, e)),
        }
    }
    Err((name, guard::ReadRefusal::Missing))
}

/// `isp-report [<host or run id>]`: a log's report, or the logs there are.
fn isp_report(call: &Call, svc: &Services) -> Outcome<J> {
    let p = call.parsed();
    let arg = match p.arg_str(0) {
        Ok(a) => a,
        Err(u) => return Outcome::fail(Failure::from(u)),
    };
    let Some(arg) = arg else {
        if p.given("--ipv6") || p.given("--report") {
            return Outcome::fail(late_usage("isp-report", "--ipv6 and --report go with a log: a run's id or a host."));
        }
        return match isp_logs(svc) {
            Ok(j) => Outcome::ok(j),
            Err(f) => Outcome::fail(f),
        };
    };
    if p.given("--ipv6") && cli_runs::is_id(arg) {
        return Outcome::fail(late_usage("isp-report", "--ipv6 goes with a host (a run's log is of the one address it traced)."));
    }
    match isp_log_report(arg, call, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// One log read (a run's newest generation by its id, or the window's log of a host: the name
/// made as the window makes it, never a path), checked as a VibeTrace ISP log (`logfile::scan`),
/// added up by the window's report code (`ispreport::aggregate`), and the window's report written
/// when asked. Everything in it is text a program could have written: only numbers and the
/// window's own words (cleaned) come out.
fn isp_log_report(arg: &str, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    let p = call.parsed();
    let (source, shown, bytes, asked) = if cli_runs::is_id(arg) {
        let cfg = svc.runs_config();
        let f = cli_runs::runs_folder(&cfg, false).map_err(from_refusal)?;
        let name = newest_isp(&f, arg).ok_or_else(|| Failure::new("not_found", "That run has no ISP log (it was not started with --isp, or its files have gone).").with_value(OsStr::new(arg)))?;
        let shown = f.path().map_or_else(|| cfg.dir.join(&name), |d| shown_place(&d.join(&name), svc));
        let bytes = f.read_capped(&name, crate::logfile::READ_MAX).map_err(|r| log_read_refusal(r, &shown))?;
        ("run", shown, bytes, None)
    } else {
        let host = resolve::clean_target(arg).map_err(|_| late_usage("isp-report", "That is not a run's id, a host name or an address.").with_value(OsStr::new(arg)))?;
        let logs = svc.paths.local_data.join("logs");
        let own = guard::own_folder(&svc.paths.local_data, &["logs"], false).map_err(|r| own_walk_refusal(r, &logs))?;
        let ipv6 = p.flag("--ipv6");
        let (name, bytes) = window_log(arg, &host, ipv6, |n| own.read_capped(n, crate::logfile::READ_MAX)).map_err(|(n, r)| log_read_refusal(r, &shown_place(&own.path().join(n), svc)))?;
        let shown = shown_place(&own.path().join(&name), svc);
        // Found by the host's own name, not by the name `isp-report` lists another log under.
        let asked = (name == crate::logfile::file_name(&host, ipv6)).then_some((host, ipv6));
        ("window", shown, bytes, asked)
    };
    let now = (svc.now_ms)().max(0) as u64;
    crate::logfile::scan(&bytes, now).map_err(|_| Failure::refused("That file is not a VibeTrace ISP log, so it was not read further.", "damaged").with_path(&shown))?;
    let text = String::from_utf8_lossy(&bytes);
    let local = |ms: u64| svc.wall(ms.min(i64::MAX as u64) as i64);
    // A log 0.2.5 shared between two hosts of the same plain name holds the other's runs too.
    // A host asked by its own name is reported for its own runs, as the window reports it. A
    // run's log, a log asked by the name it is listed under, or one the asked host never wrote
    // to (0.2.5 began it for the other host) is reported for the host of its newest run, as it
    // is labelled.
    let own = asked.as_ref().and_then(|(h, v6)| crate::ispreport::newest_run(text.lines(), now, Some((h.as_str(), *v6))));
    let newest = own.or_else(|| crate::ispreport::newest_run(text.lines(), now, None));
    let data = crate::ispreport::aggregate(text.lines(), now, &local, newest.as_ref().map(|r| (r.target.as_str(), r.addr.is_ipv6())));
    let newest = newest.as_ref();
    let target = newest.map(|r| core::clean_name(&resolve::clean_name(&r.target), HOST_CAP)).unwrap_or_else(|| core::clean_name(arg, HOST_CAP));
    let ipv6 = newest.map_or(p.flag("--ipv6"), |r| r.addr.is_ipv6());
    let iso = |ms: u64| svc.iso(ms.min(i64::MAX as u64) as i64);
    let ms3 = |us: f64| round3(us);
    let agg = |h: &crate::ispreport::HopAgg, ttl: Option<u8>| {
        obj! {
            "ttl" => ttl.map(u64::from),
            "address" => h.addr().map(|a| a.to_string()),
            "sent" => h.sent,
            "received" => h.recv,
            "loss_pct" => core::pct(h.sent - h.recv, h.sent),
            "avg_ms" => h.avg_ms().map(ms3),
            "p50_ms" => h.pct(0.50).map(ms3),
            "p95_ms" => h.pct(0.95).map(ms3),
            "p99_ms" => h.pct(0.99).map(ms3),
            "worst_ms" => (h.recv > 0).then(|| ms3(f64::from(h.max) / 1000.0)),
        }
    };
    let mut outages: Vec<&crate::isplog::OutageRec> = data.outages.values().collect();
    outages.sort_by_key(|o| std::cmp::Reverse(o.start));
    let length = |o: &crate::isplog::OutageRec| crate::ispreport::ended(&data, o).0 - o.start;
    let outage_ms: u64 = outages.iter().map(|o| length(o)).sum();
    let limit = p.number("--limit").map_or(OUTAGES_DEFAULT as usize, |n| n as usize);
    let rows: Vec<J> = outages
        .iter()
        .take(limit)
        .map(|o| {
            obj! {
                "from" => iso(o.start),
                "to" => o.end.map(iso),
                "length_s" => length(o) / 1000,
                "ongoing" => o.end.is_none(),
                "ttl" => u64::from(o.ttl),
                "destination" => o.dest,
                "break_ttl" => o.hop.map(u64::from),
                "break_address" => o.addr.map(|a| a.to_string()),
                "zone" => crate::isplog::Zone::known_code(&o.zone),
                "words" => core::clean_name(&o.words, 300),
                "note" => o.note.as_deref().map(|n| core::clean_name(n, 120)),
            }
        })
        .collect();
    let mut gaps = data.gaps();
    let gaps_total = gaps.len();
    gaps.reverse();
    let gap_rows: Vec<J> = gaps.iter().take(50).map(|(a, b)| obj! { "from" => iso(*a), "to" => iso(*b) }).collect();
    let dest_ttl = data.dest_ttl();
    let hop_rows: Vec<J> = data.hops.iter().map(|(t, h)| agg(h, Some(*t))).collect();
    let dns = |d: &crate::ispreport::DnsAgg| obj! { "checks" => d.checks.len(), "failed" => d.failed() };
    let span = match (data.first(), data.last()) {
        (Some(a), Some(b)) => obj! { "from" => iso(a), "to" => iso(b) },
        _ => J::Null,
    };
    let summary = match (data.first(), data.last()) {
        (Some(a), Some(b)) => {
            let n = outages.len();
            let outs = match n {
                0 => "no outages".to_string(),
                1 => format!("1 outage, {} in all", crate::ispreport::dur(outage_ms)),
                n => format!("{n} outages, {} in all", crate::ispreport::dur(outage_ms)),
            };
            let dest = match core::pct(data.dest.sent - data.dest.recv, data.dest.sent) {
                Some(l) => format!("; the destination lost {l} % of {} probes", data.dest.sent),
                None => String::new(),
            };
            format!("The log spans {} ({} minutes): {outs}{dest}; DNS failed {} times through Windows and {} times at the public resolver.", crate::ispreport::dur(b - a), data.minutes.len(), data.sys.failed(), data.public.failed())
        }
        _ => "The log holds no minutes yet.".to_string(),
    };
    let (log_text, lossy) = core::lossy_os(shown.as_os_str());
    let mut result = J::result(
        summary,
        vec![
            ("source", J::from(source)),
            ("log", J::from(log_text)),
            ("target", J::from(target.as_str())),
            ("family", J::from(if ipv6 { "6" } else { "4" })),
            ("span", span),
            ("minutes", J::from(data.minutes.len())),
            ("gaps", J::Arr(gap_rows)),
            ("gaps_total", J::from(gaps_total)),
            ("runs", J::from(data.runs.len())),
            ("outages", J::Arr(rows)),
            ("outages_total", J::from(outages.len())),
            ("outage_s", J::from(outage_ms / 1000)),
            ("destination", if data.dest.sent > 0 { agg(&data.dest, dest_ttl) } else { J::Null }),
            ("hops", J::Arr(hop_rows)),
            ("dns", obj! { "system" => dns(&data.sys), "public" => dns(&data.public) }),
            ("skipped", J::from(data.skipped)),
        ],
    );
    if lossy {
        result.set("lossy", true);
    }
    let Some(out) = call.file("--report") else { return Ok(Outcome::ok(result)) };
    let csv = out.path.shown().extension().is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    let known = Known::default();
    let ctx = crate::ispreport::Ctx { target: &target, ipv6, known: &known, names: false, local: &local, now, left_out: None, dropped: 0 };
    let body = if csv { crate::ispreport::csv(&data, &ctx, &(svc.csv_format)()) } else { crate::host::clipboard_text(&crate::ispreport::text(&data, &ctx)) };
    result.set("report_file", core::lossy_os(out.path.shown().as_os_str()).0);
    match call.write("--report", body.as_bytes()) {
        Ok(()) => Ok(Outcome::ok(result)),
        Err(f) => Ok(Outcome { result: Some(result), error: Some(Failure { state: f.state.or(Some("report_failed")), detail: f.detail, ..Failure::new("partial", "The report was made, but its file could not be written.").with_path(&out.path.shown()) }) }),
    }
}

/// `isp-report` with no log: the window's logs (its `logs` folder, names as the window makes
/// them) and the background runs' (`<id>.isp*`, the newest generation of each), each read and
/// checked (`logfile::scan`) for its span, newest first.
fn isp_logs(svc: &Services) -> Result<J, Failure> {
    let now = (svc.now_ms)().max(0) as u64;
    let iso = |ms: u64| svc.iso(ms.min(i64::MAX as u64) as i64);
    let mut rows: Vec<(Option<std::time::SystemTime>, J)> = Vec::new();
    let row = |source: &str, shown: &Path, size: u64, read: Result<Vec<u8>, guard::ReadRefusal>, run_id: Option<&str>, host: Option<(&str, bool)>| {
        let scan = read.ok().and_then(|b| crate::logfile::scan(&b, now).ok());
        obj! {
            "source" => source,
            "log" => core::lossy_os(shown.as_os_str()).0,
            "run_id" => run_id,
            "host" => host.map(|h| h.0),
            "family" => host.map(|h| if h.1 { "6" } else { "4" }),
            "size_bytes" => size,
            "from" => scan.as_ref().and_then(|s| s.oldest).map(iso),
            "to" => scan.as_ref().and_then(|s| s.newest).map(iso),
            "records" => scan.as_ref().map(|s| s.records),
            "skipped" => scan.as_ref().map(|s| s.skipped),
            "damaged" => scan.is_none(),
        }
    };
    // The window's logs.
    match guard::own_folder(&svc.paths.local_data, &["logs"], false) {
        Ok(own) => {
            for e in own.list(100_000).map(|l| l.entries).unwrap_or_default() {
                let Some(name) = e.name.to_str().filter(|_| e.is_plain_file()) else { continue };
                let Some(host) = window_log_name(name) else { continue };
                let shown = shown_place(&own.path().join(name), svc);
                rows.push((e.modified, row("window", &shown, e.size, own.read_capped(name, crate::logfile::READ_MAX), None, Some(host))));
            }
        }
        Err(guard::WalkRefusal::Missing { .. }) => {}
        Err(r) => return Err(own_walk_refusal(r, &svc.paths.local_data.join("logs"))),
    }
    // The runs' logs.
    let cfg = svc.runs_config();
    match cli_runs::runs_folder(&cfg, false) {
        Ok(f) => {
            let entries = f.held().and_then(|h| guard::list_at(h, 100_000).ok()).map(|l| l.entries).unwrap_or_default();
            let mut newest: std::collections::BTreeMap<String, (u32, guard::Entry)> = std::collections::BTreeMap::new();
            for e in entries.into_iter().filter(|e| e.is_plain_file()) {
                let Some(name) = e.name.to_str() else { continue };
                let Some(id) = name.get(..20).filter(|id| cli_runs::is_id(id)) else { continue };
                let Some(g) = isp_generation(id, name) else { continue };
                if newest.get(id).is_none_or(|(have, _)| g > *have) {
                    newest.insert(id.to_string(), (g, e));
                }
            }
            for (id, (g, e)) in newest {
                let name = isp_name(&id, g);
                let shown = f.path().map_or_else(|| cfg.dir.join(&name), |d| shown_place(&d.join(&name), svc));
                rows.push((e.modified, row("run", &shown, e.size, f.read_capped(&name, crate::logfile::READ_MAX), Some(&id), None)));
            }
        }
        Err(r) if r.code == "not_found" => {}
        Err(r) => return Err(from_refusal(r)),
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    let total = rows.len();
    let (window, run) = (rows.iter().filter(|r| r.1.get("source").and_then(J::as_str) == Some("window")).count(), rows.iter().filter(|r| r.1.get("source").and_then(J::as_str) == Some("run")).count());
    let listed: Vec<J> = rows.into_iter().take(LOGS_MAX).map(|r| r.1).collect();
    let summary = match total {
        0 => "There are no ISP logs.".to_string(),
        n => format!("{n} ISP log{}: {window} kept by the window, {run} by background runs.", if n == 1 { "" } else { "s" }),
    };
    Ok(J::result(summary, vec![("logs", J::Arr(listed)), ("logs_total", J::from(total)), ("more", J::from(total > LOGS_MAX))]))
}

// ---------- rebuilding a run file (status, runs) ----------

type V = serde_json::Value;

/// An RFC 3339 time as VibeTrace writes it (`2026-11-24T14:00:00+01:00`) as ms since 1970; None
/// for anything else.
fn iso_unix_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r.clone()).filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && t.len() == r.len()).and_then(|t| t.parse().ok()) };
    if b.len() != 25 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let ob = &b[19..];
    if !matches!(ob[0], b'+' | b'-') || ob[3] != b':' {
        return None;
    }
    let (oh, om) = (num(20..22)?, num(23..25)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 || oh > 23 || om > 59 {
        return None;
    }
    let sign = if ob[0] == b'-' { -1 } else { 1 };
    let local = core::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some((local - sign * (oh * 3600 + om * 60)) * 1000)
}

/// A time from a run file: one this app writes (`Services::iso`), or "" (what it writes for a
/// moment Windows cannot convert).
fn time_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    (s.is_empty() || iso_unix_ms(s).is_some()).then(|| s.to_string())
}

fn u(v: &V, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

fn u32_of(v: &V, k: &str) -> Option<u32> {
    u32::try_from(v.get(k)?.as_u64()?).ok()
}

/// A value or null, as `Option`; None (outer) for a key missing or a value of another kind.
fn opt<T>(v: &V, k: &str, f: impl Fn(&V) -> Option<T>) -> Option<Option<T>> {
    match v.get(k)? {
        V::Null => Some(None),
        x => f(x).map(Some),
    }
}

fn opt_u32(v: &V, k: &str) -> Option<Option<u32>> {
    opt(v, k, |x| u32::try_from(x.as_u64()?).ok())
}

fn opt_u64(v: &V, k: &str) -> Option<Option<u64>> {
    opt(v, k, V::as_u64)
}

/// Milliseconds as the writer writes them: finite, from 0 to a u32 of microseconds (and its mean,
/// spread and jitter, never more), three decimals.
fn opt_ms(v: &V, k: &str) -> Option<Option<f64>> {
    opt(v, k, |x| x.as_f64().filter(|f| f.is_finite() && (0.0..=4_294_968.0).contains(f)).map(round3))
}

fn opt_addr(v: &V, k: &str) -> Option<Option<IpAddr>> {
    opt(v, k, |x| x.as_str()?.parse::<IpAddr>().ok())
}

fn opt_name(v: &V, k: &str, cap: usize) -> Option<Option<String>> {
    opt(v, k, |x| x.as_str().filter(|s| name_ok(s, cap)).map(str::to_string))
}

fn opt_word(v: &V, k: &str, words: &[&'static str]) -> Option<Option<&'static str>> {
    opt(v, k, |x| words.iter().copied().find(|w| Some(*w) == x.as_str()))
}

/// One of these words, as the static word.
fn word_of(v: &V, k: &str, words: &[&'static str]) -> Option<&'static str> {
    let s = v.get(k)?.as_str()?;
    words.iter().copied().find(|w| *w == s)
}

fn b(v: &V, k: &str) -> Option<bool> {
    v.get(k)?.as_bool()
}

fn arr<'a>(v: &'a V, k: &str, max: usize) -> Option<&'a [V]> {
    v.get(k)?.as_array().filter(|a| a.len() <= max).map(Vec::as_slice)
}

/// A ttl read back: from 1 to the run's hop limit; as a hop index.
fn ttl_index(v: &V, k: &str, hops: usize) -> Option<Option<usize>> {
    opt(v, k, |x| x.as_u64().filter(|t| (1..=hops as u64).contains(t)).map(|t| t as usize - 1))
}

impl HopRow {
    fn from_value(v: &V, asn: bool, names: &str) -> Option<HopRow> {
        let r = v.get("rtt_ms")?;
        let rtt = [opt_ms(r, "last")?, opt_ms(r, "avg")?, opt_ms(r, "best")?, opt_ms(r, "worst")?, opt_ms(r, "stdev")?, opt_ms(r, "jitter")?];
        let address = opt_addr(v, "address")?;
        let (sent, received) = (u32_of(v, "sent")?, u32_of(v, "received")?);
        // Not in a run file of 0.2.5 and before: read as none.
        let unreachables = if v.get("unreachable_replies").is_none() { 0 } else { u32_of(v, "unreachable_replies").filter(|n| *n <= received)? };
        let name_lookup = opt_word(v, "name_lookup", NAME_VALUES)?;
        let as_lookup = opt_word(v, "as_lookup", AS_VALUES)?;
        // A hop with an address has both lookups' words (off when switched off); one with none,
        // neither.
        if received > sent || address.is_some() != name_lookup.is_some() || address.is_some() != as_lookup.is_some() || (name_lookup == Some("off")) != (names == "off") && address.is_some() || (name_lookup == Some("private") && names != "public") || (as_lookup == Some("off")) == asn && address.is_some() {
            return None;
        }
        let responders = arr(v, "responders", crate::stats::MAX_RESPONDERS)?
            .iter()
            .map(|x| Some(Resp { address: x.get("address")?.as_str()?.parse().ok()?, name: opt_name(x, "name", NAME_CAP)?, replies: u32_of(x, "replies")? }))
            .collect::<Option<Vec<_>>>()?;
        let unreachable = opt(v, "unreachable", |x| u32_of(x, "status"))?;
        let mtu = opt(v, "mtu", |x| Some(HopMtuRow { bytes: opt_u32(x, "bytes")?, at_least: b(x, "at_least")?, inferred: b(x, "inferred")?, state: word_of(x, "state", MTU_STATE_VALUES)? }))?;
        Some(HopRow {
            address,
            name: opt_name(v, "name", NAME_CAP)?,
            name_lookup,
            as_number: opt_u32(v, "as_number")?,
            as_name: opt_name(v, "as_name", AS_NAME_CAP)?,
            as_lookup,
            sent,
            received,
            unreachables,
            rtt,
            loss: loss_class(v.get("loss")?.as_str()?)?,
            slow: b(v, "slow")?,
            slow_against: opt_ms(v, "slow_against_ms")?,
            unreachable,
            responders,
            other_replies: u32_of(v, "other_replies")?,
            mtu,
        })
    }
}

impl EventRow {
    fn from_value(v: &V, hops: usize) -> Option<EventRow> {
        let e = EventRow {
            at: time_of(v.get("at")?)?,
            ttl: u(v, "ttl").filter(|t| (1..=hops as u64).contains(t))?,
            kind: word_of(v, "kind", EVENT_VALUES)?,
            from: opt_addr(v, "from")?,
            to: opt_addr(v, "to")?,
            count: opt_u32(v, "count")?,
            ended: opt(v, "ended", V::as_bool)?,
            status: opt_u32(v, "status")?,
        };
        // Exactly the fields its kind has.
        let shape = match e.kind {
            "route_change" => e.from.is_some() && e.to.is_some() && e.count.is_none() && e.ended.is_none() && e.status.is_none(),
            "loss_burst" => e.from.is_none() && e.to.is_none() && e.count.is_some() && e.ended.is_some() && e.status.is_none(),
            _ => e.from.is_some() && e.to.is_none() && e.count.is_none() && e.ended.is_none() && e.status.is_some(),
        };
        shape.then_some(e)
    }
}

impl MtuReport {
    fn from_value(v: &V, hops: u64) -> Option<MtuReport> {
        let drops = arr(v, "drops", hops as usize + 1)?
            .iter()
            .map(|d| {
                let ttl = |k: &str| opt(d, k, |x| x.as_u64().filter(|t| (1..=hops).contains(t)));
                Some(DropRow {
                    ttl: ttl("ttl")?,
                    after_ttl: ttl("after_ttl")?,
                    bytes: opt_u32(d, "bytes")?,
                    above: u32_of(d, "above")?,
                    why: word_of(d, "why", WHY_VALUES)?,
                    from: opt_addr(d, "from")?,
                    next_hop_mtu: opt_u32(d, "next_hop_mtu")?,
                    status: opt_u32(d, "status")?,
                    silent_between: b(d, "silent_between")?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(MtuReport {
            started: b(v, "started")?,
            done: b(v, "done")?,
            probes: u32_of(v, "probes")?,
            bytes: opt_u32(v, "bytes")?,
            at_least: b(v, "at_least")?,
            // Not in a run file of 0.2.5 and before: not known, read as null.
            stops_at: if v.get("stops_at_ttl").is_none() { None } else { opt(v, "stops_at_ttl", |x| x.as_u64().filter(|t| (1..=hops).contains(t)))? },
            drops,
            error: opt(v, "error", |x| x.as_str().filter(|s| mtu_error_ok(s)).map(str::to_string))?,
        })
    }
}

impl Report {
    /// A run file's result, rebuilt from its typed fields (every one checked); None when it is not
    /// a VibeTrace run's document.
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<Report> {
        if doc.get("app")?.as_str()? != "vibetrace" || doc.get("command")?.as_str()? != "run" {
            return None;
        }
        let r = doc.get("result")?;
        let state = cfg.state(r.get("state")?.as_str()?)?;
        let m = r.get("run")?;
        let run = RunMeta {
            id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
            file: PathBuf::from(m.get("file")?.as_str()?),
            pid: opt_u32(m, "pid")?,
            pid_started: opt(m, "pid_started", V::as_i64)?,
            from: time_of(m.get("from")?)?,
            to: time_of(m.get("to")?)?,
        };
        let w = r.get("window")?;
        let t = r.get("target")?;
        let o = r.get("options")?;
        let max_hops = u(o, "max_hops").filter(|h| crate::MAX_HOPS.iter().any(|x| u64::from(*x) == *h))?;
        let (names, asn, mtu_asked) = (word_of(o, "names", NAMES_WORDS)?, b(o, "as")?, b(o, "mtu")?);
        if u(o, "timeout_ms")? != u64::from(TIMEOUT_MS) {
            return None;
        }
        let hops = arr(r, "hops", max_hops as usize)?.iter().enumerate().map(|(i, h)| (u(h, "ttl")? == i as u64 + 1).then(|| HopRow::from_value(h, asn, names)).flatten()).collect::<Option<Vec<_>>>()?;
        let n = hops.len();
        let dest = ttl_index(r.get("destination")?, "ttl", n)?;
        // Each hop's own `destination` says the same.
        if !r.get("hops")?.as_array()?.iter().enumerate().all(|(i, h)| h.get("destination").and_then(V::as_bool) == Some(dest == Some(i))) {
            return None;
        }
        let events = arr(r, "events", EVENTS_MAX as usize)?.iter().map(|e| EventRow::from_value(e, max_hops as usize)).collect::<Option<Vec<_>>>()?;
        let mtu = match r.get("path_mtu") {
            None if !mtu_asked => None,
            Some(x) if mtu_asked => Some(MtuReport::from_value(x, max_hops)?),
            _ => return None,
        };
        // Nothing is measured before the probing begins.
        let begun = b(r, "started")?;
        if !begun && (!hops.is_empty() || u(r, "rounds")? > 0 || !events.is_empty() || r.get("cannot_send").is_some_and(|c| !c.is_null())) {
            return None;
        }
        Some(Report {
            state: Some(state),
            run: Some(run),
            from: time_of(w.get("from")?)?,
            to: time_of(w.get("to")?)?,
            planned_to: time_of(w.get("planned_to")?)?,
            interval_ms: u(w, "interval_ms").filter(|i| crate::INTERVALS_MS.iter().any(|x| u64::from(*x) == *i))?,
            host: t.get("host")?.as_str().filter(|h| host_ok(h))?.to_string(),
            address: opt_addr(t, "address")?,
            host_in_summary: true,
            size: u(o, "size").filter(|s| crate::SIZES.iter().any(|x| u64::from(*x) == *s))?,
            max_hops,
            names,
            asn,
            mtu_asked,
            begun,
            outcome: opt_word(r, "outcome", OUTCOME_VALUES)?,
            cannot_send: opt(r, "cannot_send", |x| icmp_word(x.as_str()?))?,
            rounds: u(r, "rounds").filter(|x| *x <= u64::from(u32::MAX))?,
            dest,
            reference: ttl_index(r, "judged_against", n)?,
            loss_start: ttl_index(r, "loss_starts_at", n)?,
            silent_tail: opt_u64(r, "no_reply_beyond")?.map_or(Some(false), |x| (x == n as u64).then_some(true))?,
            hops,
            events_total: u(r, "events_total").filter(|t| *t >= events.len() as u64)?,
            events,
            mtu,
            isp: match r.get("isp") {
                None => None,
                Some(i) => Some(IspRep { minutes: u(i, "minutes")?, held: u(i, "held")?, outages: u(i, "outages")?, unwritten: u(i, "unwritten")? }),
            },
        })
    }
}

/// A run file's own error, rebuilt: its code one of the contract's, its message replaced by ours,
/// its state a word VibeTrace declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(word(s.as_str()?)?),
    };
    let message = match code {
        "partial" => "The trace ended with part of its work not done.",
        "internal" => "The trace failed.",
        _ => "The trace did not finish as asked.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    Some(Some(j))
}

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibeTrace run file.", "not_run_file").with_path(p)
}

/// A run whose copy is gone (killed, or ended by a crash the panic hook could not mark), settled
/// (`cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
/// own typed fields with state failed and error io `ended_unfinished`. None when it could not be.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut r = Report::from_value(&rf.doc, cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        r.state = Some(RunState::Failed);
        let f = Failure::new("io", "The trace's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, run_document(&r.json(), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    // A going run whose copy is gone, by its id: settled first (failed), and said so.
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut report = Report::from_value(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    if let Some(m) = report.run.as_mut() {
        m.file = file.clone();
    }
    // A file named by its path, or one outside the runs folder (start --out), is anyone's to write:
    // its host is not quoted in the summary (the address is).
    report.host_in_summary = st.source != cli_runs::Source::File && guard::inside_by_text(&file, &[svc.runs()]);
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = report.json();
    // Ended, but its last save did not land: the machinery reads it as ended in the state its
    // final record names, and the summary says where the numbers come from.
    if st.run.ended.is_some() {
        let said = result.get("summary").and_then(J::as_str).unwrap_or_default().to_string();
        result.set("summary", last_save_lost(&said));
    }
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        result.set("source", "file");
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (svc.runs_config(), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        // Its copy is gone without finishing: settled (failed), and that is the state it ended in.
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word())), ("settled", J::from(true))])),
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => {
            let state = svc.runs_config().state(&state).map(RunState::word);
            Outcome::ok(J::result(stop_said(state), vec![("id", J::from(id)), ("state", J::from(state))]))
        }
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word()))])),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

/// A run's summary when its last save did not land (`cli_runs::RunFile::ended`): what it says,
/// then where its numbers come from.
fn last_save_lost(summary: &str) -> String {
    format!("{summary} Its last save did not land, so the numbers are from the save before it.")
}

/// `stop`'s summary: the state the run ended in, in words.
fn stop_said(state: Option<&str>) -> String {
    match state {
        Some(w) => format!("The run has ended: {w}."),
        None => "The run has ended.".to_string(),
    }
}

/// The runs, newest first. A runs folder the machinery refuses (a link at it or at the data
/// folder, a share, ...) is that refusal, never "no runs"; one simply not there is no runs.
fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let mut r = Report::from_value(&run.doc, &cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        going += usize::from(run.going && !stale);
        let shown = shown_place(file, svc);
        r.host_in_summary = guard::inside_by_text(&shown, &[svc.runs()]);
        let summary = r.summary(&r.path_view());
        let summary = if run.ended.is_some() { last_save_lost(&summary) } else { summary };
        Some(obj! { "id" => id, "file" => core::lossy_os(shown.as_os_str()).0, "state" => r.state.map(RunState::word), "stale" => stale, "from" => r.from.as_str(), "to" => r.to.as_str(), "host" => r.host.as_str(), "address" => r.address.map(|a| a.to_string()), "summary" => summary })
    })?;
    Ok(runs_answer(listing, going))
}

/// `runs`' result from its listing (`going`: the listed runs still going on). A listing cut at
/// the most entries one listing reads saw only part of the runs folder: its total is a lower
/// bound and the runs it lists may not be the newest, so the summary says neither as fact.
fn runs_answer(listing: cli_runs::Listing<J>, going: usize) -> J {
    let skipped = match listing.skipped {
        0 => String::new(),
        1 => ", 1 file skipped (not a VibeTrace run file)".to_string(),
        k => format!(", {k} files skipped (not VibeTrace run files)"),
    };
    let s = |t: usize| if t == 1 { "" } else { "s" };
    let summary = match (listing.total, listing.rows.len(), listing.cut) {
        (0, _, false) => "There are no runs.".to_string(),
        (_, 0, false) => format!("No runs listed{skipped}."),
        (t, n, false) => format!("{t} run{}; the newest {n} listed, {going} of them going on{skipped}.", s(t)),
        (0, _, true) => format!("No runs were found.{RUNS_CUT}"),
        (_, 0, true) => format!("No runs listed{skipped}.{RUNS_CUT}"),
        (t, n, true) => format!("At least {t} run{}; {n} of them listed, {going} of them going on{skipped}.{RUNS_CUT}", s(t)),
    };
    J::result(summary, vec![("runs", J::Arr(listing.rows)), ("runs_total", J::from(listing.total)), ("more", J::from(listing.more)), ("cut", J::from(listing.cut)), ("skipped", J::from(listing.skipped))])
}

/// What a cut runs listing adds to its summary.
const RUNS_CUT: &str = " The runs folder holds more files than one listing reads, so not every run was looked at.";
