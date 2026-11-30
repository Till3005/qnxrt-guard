# Codelab: Hunting Realtime Bugs in QNX Applications with qnxrt-guard

**Time to complete:** ~45 minutes
**Prerequisites:** Python 3.9+, git. No QNX installation required — qnxrt-guard is a host-side static analyzer and runs anywhere.
**What you will build:** hands-on fluency in the six most common realtime correctness defects in QNX 8.0 applications, how to detect them automatically, and how to fix each one the way QNX's own documentation prescribes.

---

## Step 1 — Why this matters (5 min)

Realtime systems don't fail the way normal software fails. A control loop that misses its deadline doesn't crash — it silently degrades, and the failure shows up weeks later as a vibration in a motor, a glitch in a sensor fusion pipeline, or a valve that actuates 3 ms late. The canonical example is the **Mars Pathfinder (1997)**: the lander kept resetting itself in flight because a low-priority task held a mutex that a high-priority task needed, and the mutex did not inherit priority. The fix, radioed to Mars, was to enable priority inheritance — a one-line change that the QNX-family of realtime POSIX systems had supported all along.

The six defect classes you'll hunt in this codelab:

| Class | What goes wrong | QNX mechanism involved |
|---|---|---|
| Priority inversion | High-prio thread waits behind low-prio thread | `PTHREAD_PRIO_INHERIT` mutexes |
| Heap nondeterminism | `malloc` in the RT loop takes unpredictable time | QNX allocator lock + paging |
| Relative-sleep drift | `usleep`/`nanosleep` periods slide over time | `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` |
| ISR overreach | printf/mutexes in interrupt context stall the system | `InterruptAttachEvent` vs `InterruptAttach` |
| Blocking IPC in RT | `MsgSend` blocks the control loop on the server | pulses, `MsgSendPulse`, dedicated proxy threads |
| Buildfile hygiene | no APS partition, no explicit priorities | `.build` files, adaptive partitioning scheduler |

qnxrt-guard encodes each of these as lint rules — but the point of this codelab is not the tool, it's the *mental model*. The tool is how you verify you've internalized it.

## Step 2 — Setup (3 min)

```bash
git clone https://github.com/Till3005/qnxrt-guard
cd qnxrt-guard
pip install -e .
qnxrt --help
```

You should see the CLI with `--format text|json|sarif` options. Test on the vulnerable example:

```bash
qnxrt examples/vulnerable-rt-app
```

Expect roughly 10 findings across the source and the buildfile. If you get zero, something's wrong — stop here and re-check the install.

## Step 3 — Read the scan like a QNX developer (10 min)

Run with full detail and read each finding end to end:

```bash
qnxrt examples/vulnerable-rt-app --format text | less
```

Each finding has four parts. Take the first one — `QNX-PI-001`, the statically-initialized `axis_mutex`:

- **message** — what was matched (`pthread_mutex_t axis_mutex = PTHREAD_MUTEX_INITIALIZER`)
- **rationale** — *why it matters on QNX specifically*: static initialization gives you a default mutex that never inherits priority. When the priority-10 logger holds it while writing to a slow serial console, the priority-130 control thread inverts behind it — Pathfinder exactly.
- **fix** — the concrete repair: `pthread_mutexattr_settype` + `pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT)`.
- **qnx_doc** — the authoritative reference in QNX's own documentation.

**Exercise:** before moving on, find the `logger_thread` and `control_thread` in `examples/vulnerable-rt-app/src/servo_control.c` and trace, by hand, the exact inversion scenario: logger locks mutex → control thread wakes at 1 kHz → blocks → logger descheduled by mid-priority work → control thread misses deadline. You should be able to say the story out loud. This narrative skill is what separates RT engineers from people who merely know the API names.

## Step 4 — The heap is not your friend (5 min)

Find finding `QNX-ND-001` — the `malloc(4 * sizeof(double))` inside the control loop.

Why is heap allocation in a realtime loop a defect? Three compounding reasons on QNX:

1. The allocator takes an internal lock — you've reintroduced a hidden shared resource, with inversion potential worse than your explicit mutex because you can't attach `PTHREAD_PRIO_INHERIT` semantics to it reliably.
2. Allocation time is data-dependent: fragmentation makes the 10,000th call slower than the first.
3. Under memory pressure, a fresh mapping can involve the kernel in ways that are unbounded.

The fix is almost always one of: hoist the allocation out of the loop, use a static/preallocated buffer, or use a memory pool sized at init. Look at `examples/fixed-rt-app/src/servo_control.c` — the gain matrix became a `static const`. That's it. Zero runtime cost, defect gone.

**Exercise:** in the vulnerable file, apply the fix yourself, re-run `qnxrt`, confirm `QNX-ND-001` disappears. This loop — *scan, understand, fix, rescan* — is the codelab's core rhythm. Repeat it for every remaining step.

## Step 5 — Time is a resource: clocks, drift, overruns (8 min)

Three findings here form a family:

**QNX-TM-001 — relative sleep in the loop.** `usleep(1000000 / CONTROL_HZ)` sleeps *at least* 1 ms, plus scheduling latency, plus the time the loop body itself took. Your 1 kHz loop is actually a ~980 Hz loop with jitter, and the phase drifts. On QNX the correct primitive is:

```c
clock_gettime(CLOCK_MONOTONIC, &next);
for (;;) {
    /* ... loop body ... */
    next.tv_nsec += 1000000;   /* 1 ms in ns, normalize as needed */
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
}
```

Absolute deadlines computed by addition of the period — drift is impossible by construction.

**QNX-TM-002 — CLOCK_REALTIME in RT code.** `CLOCK_REALTIME` follows NTP corrections, user `date` changes, leap smears. `CLOCK_MONOTONIC` never steps backward. Any timestamp used for control or measurement must come from the monotonic clock.

**QNX-TM-003 — no overrun detection.** Even with absolute timing, if your loop body ever exceeds its period you'll silently cascade. The professional pattern: after each `clock_nanosleep`, compare `CLOCK_MONOTONIC` now against the intended deadline and count overruns. Expose the counter — it's the single most valuable health metric in any RT system. The fixed example does exactly this.

**Exercise:** convert the vulnerable loop to absolute timing with overrun counting, using the fixed example as reference but writing the code yourself. Rescan until all three TM findings clear.

## Step 6 — Interrupt discipline (8 min)

The vulnerable example attaches a *true ISR* with `InterruptAttach` and then commits the classic sins inside it: `printf`, `pthread_mutex_lock`, real computation. Findings `QNX-IS-001` and `QNX-IS-002`.

The model to internalize: on QNX an ISR runs in a context where almost nothing is legal — no kernel calls that can block, no standard library that might allocate or lock. The design intent of the microkernel is that interrupt handlers do the minimum possible — typically just capture data or clear the hardware — and then *return a sigevent* that wakes a thread, where all real work happens at a proper priority with the full API available.

That's `InterruptAttachEvent`: the "ISR" is just the kernel delivering your pre-registered event. Zero code of yours runs in interrupt context at all. The fixed example restructures around this: interrupt → pulse → worker thread at controlled priority → lock-free handoff to the control loop. Study the SPSC ring buffer in the fixed example — single-producer single-consumer, no locks, correct memory ordering via the event ordering itself.

**QNX-IS-003** is subtler: `ThreadCtl(_NTO_TCTL_IO, 0)` at process init grants I/O privilege to the *whole process forever*. Scope it: enable around the specific in/out operations, or isolate hardware-touching code in a dedicated process. Least privilege applies to RT systems too.

## Step 7 — IPC without blocking (6 min)

`MsgSend` is QNX's synchronous, kernel-mediated IPC — beautiful primitive, wrong place. Finding `QNX-IP-001`: calling it from inside the control loop means your 1 kHz deadline now depends on whatever the telemetry server is doing. The fix pattern in the fixed example is the **proxy thread**: a dedicated non-RT thread owns all `MsgSend` operations; the control loop hands data to it through the lock-free ring. The control loop never blocks on anyone.

`QNX-IP-002` (pulse counting) teaches that pulses don't queue infinitely and don't carry ordering guarantees with payloads — they're notifications, not data channels. `QNX-IP-003` is hygiene: `ChannelCreate`/`ConnectAttach` return `-1` on failure, and unchecked channel IDs cascade into bizarre failures far from the cause.

## Step 8 — Buildfiles and system-level RT (5 min)

Scan output included findings for `servo-x86_64.build`. QNX systems are composed at image build time, and two omissions matter enormously:

- **QNX-BF-001 — no APS**: without the adaptive partitioning scheduler configured, one runaway process starves everything. APS partitions are how you guarantee CPU to your control loop even under attack or bug.
- **QNX-BF-002 — no explicit priorities**: priorities in buildfiles and launch scripts are part of your system's correctness specification, not tuning knobs.

## Step 9 — CI integration: never regress (5 min)

Generate SARIF and wire the GitHub Action:

```bash
qnxrt . --format sarif --output results.sarif
```

```yaml
# .github/workflows/qnxrt.yml
- uses: Till3005/qnxrt-guard@main
  with:
    path: .
    fail-on: error
```

SARIF uploads make findings appear as PR annotations — the bugs you just fixed become impossible to reintroduce silently. This is how individual knowledge becomes team-level immunity.

## Step 10 — Prove it on real code (10 min)

Final exercise, unguided: clone any real repository targeting QNX (QNX's own `qnx-ports` GitHub org is ideal — try `lighttpd` or `cpuinfo`), scan it, and triage what you find. Our validation runs are in `docs/validation/` — compare your triage against ours. You'll find real defects; you'll also find findings you judge to be false positives in context. Both outcomes mean the codelab worked: you now have the model, and the tool has a calibrated operator.

## What you learned

- The six killer defect classes of QNX realtime applications and their kernel-level mechanisms
- Why static analysis for *correctness* (not style) is different in RT systems: the defects are legal C, compile clean, and often pass testing
- The canonical fix patterns: `PTHREAD_PRIO_INHERIT`, `InterruptAttachEvent` + worker threads, absolute-time `clock_nanosleep` with overrun accounting, lock-free handoff rings, proxy threads owning blocking IPC, APS partitioning
- How to enforce all of it continuously in CI

**Next steps:** run qnxrt-guard against your own QNX project, read the QNX System Architecture guide chapters on priority inheritance and adaptive partitioning, and try extending the analyzer — the rule plugin API is in `qnxrt/rules/`.
