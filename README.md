# qnxrt-guard

**Find realtime determinism bugs in QNX 8.0 projects before hardware does.**

qnxrt-guard is a host-side static analyzer for systems built on the QNX 8.0 realtime operating system. It reads your C/C++ sources and QNX boot-image buildfiles the way a hard-realtime reviewer would — looking for the specific defects that destroy determinism on QNX Neutrino: priority inversion through non-inheriting mutexes, heap and stdio inside realtime loops, relative-sleep period drift, blocking IPC inside deadlines, ISR discipline violations, monotonic-clock mistakes, and missing adaptive partitioning in the boot image.

Zero dependencies. Python 3.9+. Runs on macOS, Linux, and Windows — no QNX installation required, because the bugs it hunts are visible in the source long before the target ever boots.

```console
$ pip install .
$ qnxrt examples/vulnerable-rt-app
☠ CRITICAL QNX-PI-001
   src/servo_control.c:29:1
   mutex 'axis_mutex' uses PTHREAD_MUTEX_INITIALIZER — priority inheritance is OFF
   fix: initialize with pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) + pthread_mutex_init()
   doc: https://www.qnx.com/developers/docs/8.0/...
...
qnxrt-guard: 10 findings (5 critical, 3 error, 2 warning)

$ qnxrt examples/fixed-rt-app
qnxrt-guard: clean — no realtime correctness issues found
```

## Why this exists

QNX guarantees that *the kernel* is deterministic: priority-based preemptive scheduling, bounded interrupt latency, synchronous IPC with priority inheritance. What the kernel cannot guarantee is that your application doesn't hand that determinism back — a `malloc` in a control loop, a `printf` inside a deadline, a mutex that doesn't inherit priority, a relative `usleep` that turns your 1 kHz loop into a 900 Hz loop under load.

These defects don't fail in testing. They fail in the field, at maximum load, once. They are also almost impossible to review for by hand, because each one looks completely innocent: it's just a `printf`. It's just a mutex. It's just a sleep.

qnxrt-guard encodes the review a senior QNX systems engineer would do — the rules below cite the exact kernel semantics they enforce, with links into the QNX SDP 8.0 documentation.

## Rule catalog

| Rule | Severity | What it catches |
|---|---|---|
| **QNX-PI-001** | critical | Mutex without `PTHREAD_PRIO_INHERIT` — unbounded priority inversion (the Mars Pathfinder failure mode) |
| **QNX-PI-002** | error | Condvar waits in files with ≥64-priority threads — condvars have no inheritance; pulses carry priority on QNX |
| **QNX-PI-003** | warning | Thread priorities ≥250 competing with `procnto` kernel threads |
| **QNX-ND-001** | critical | `malloc`/`free`/`new`/`delete` inside realtime loops — arena locks and page faults are unbounded |
| **QNX-ND-002** | error | `printf`-family in realtime threads — stdout on QNX is synchronous IPC to a resource manager |
| **QNX-TM-001** | error | Relative `usleep`/`nanosleep` in control loops — period drifts by scheduling latency every cycle |
| **QNX-TM-002** | error | `CLOCK_REALTIME` in timing paths — NTP steps corrupt control math |
| **QNX-TM-003** | warning | Absolute-time loops that never measure their own deadline overruns |
| **QNX-IS-001** | critical | Blocking calls (`printf`, `malloc`, `pthread_mutex_lock`, `MsgSend`…) inside an ISR |
| **QNX-IS-002** | warning | `InterruptAttach` where `InterruptAttachEvent` + worker thread is the correct pattern |
| **QNX-IS-003** | warning | `ThreadCtl(_NTO_TCTL_IO)` at process scope — I/O privilege leaks beyond the driver thread |
| **QNX-IP-001** | error | Blocking `MsgSend` in realtime threads — your deadline now depends on the server's schedule |
| **QNX-IP-002** | error | Pulse counting for flow control — pulses coalesce, counts lose events under burst |
| **QNX-IP-003** | warning | Unchecked `ChannelCreate`/`ConnectAttach`/`name_attach` — silent IPC topology failures |
| **QNX-TT-001** | warning | `SIGEV_SIGNAL` timer delivery — signals inject unplanned preemption |
| **QNX-TT-002** | error | Unchecked `timer_create` — systems that boot clean and do nothing |
| **QNX-BF-001** | warning | Boot image without adaptive partitioning (APS) — no CPU-share guarantee under overload |
| **QNX-BF-002** | info | Image processes launched without explicit `[priority=]` |

Every finding includes the kernel-level rationale, a concrete fix, and the QNX 8.0 documentation anchor — so the report doubles as a tutorial in realtime correctness.

## Usage

```bash
qnxrt <path>                  # human-readable report (default)
qnxrt <path> --format sarif   # SARIF 2.1.0 for GitHub code scanning
qnxrt <path> --format json    # machine-readable
qnxrt --rules                 # rule catalog
qnxrt <path> --fail-on error  # CI gate: exit 1 on error-or-above (default)
qnxrt <path> --severity warning   # minimum severity to report
```

Suppress a finding deliberately (with justification, in code review):

```c
pthread_mutex_t buf_mutex = PTHREAD_MUTEX_INITIALIZER;  // qnxrt:ignore QNX-PI-001 — single-threaded scope, proven in design doc §3
```

### GitHub Action

```yaml
- uses: Till3005/qnxrt-guard@main
  with:
    path: .
    fail-on: error
    sarif-out: qnxrt.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: qnxrt.sarif
```

## Evidence it works — the vulnerable/fixed pair

`examples/vulnerable-rt-app` is a realistic 1 kHz servo control application for QNX 8.0: priority-separated control and logger threads, a true ISR, a boot-image buildfile for a QEMU x86_64 target. It compiles and would mostly *run* — while carrying ten latent realtime defects across eight rule families.

`examples/fixed-rt-app` implements the identical functionality with the architecture corrected: priority-inheriting mutex, pulse-delivered interrupt, lock-free telemetry ring instead of stdio and synchronous IPC, absolute-time monotonic activation with overrun counting, scoped I/O privilege. **qnxrt-guard reports it clean.**

The diff between the two is a complete lesson in QNX realtime design — see [docs/codelab.md](docs/codelab.md).

## How it analyzes

qnxrt-guard is not a grep script. It runs a context-aware lexical pass over your sources — comments and literals stripped without losing positions, function boundaries brace-matched — and extracts intra-file dataflow facts: which mutexes were configured with which attribute blocks, which functions are spawned at which priorities, whether a given `malloc` sits inside a loop body inside a realtime thread. Buildfiles (`.build`) are parsed for image-level configuration: APS partitions, launch priorities.

It is honest about its limits: cross-file priority-flow analysis is heuristic, and when the tool cannot prove a context is realtime it says so rather than guessing. Suppression is explicit and auditable — `// qnxrt:ignore RULE-ID` in source, visible in review.

## Relationship to QNX 8.0

This is a host-side developer tool: it analyzes software *targeting* QNX 8.0 and requires no QNX installation. The QNX connection is direct and verifiable — the rules encode QNX Neutrino semantics (priority inheritance protocol defaults, pulse coalescing, the IPC priority-boost behavior of `MsgReceive`-blocked servers, APS partitioning, `procnto` priority bands), the examples are QNX target applications with QNX API usage throughout (`ThreadCtl`, `InterruptAttachEvent`, `ChannelCreate`, `MsgSend`, `clock_nanosleep`/`TIMER_ABSTIME`, buildfiles for `mkifs`), and every finding links to the QNX SDP 8.0 documentation section it enforces.

## License

Apache-2.0 — see [LICENSE](LICENSE).
