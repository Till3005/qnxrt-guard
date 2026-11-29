/*
 * servo_control.c — 1 kHz servo control loop, realtime-correct edition.
 *
 * This is the FIXED counterpart of examples/vulnerable-rt-app: same
 * functionality, architecture corrected per qnxrt-guard findings:
 *
 *   - mutex initialized with PTHREAD_PRIO_INHERIT
 *   - interrupt delivered as a pulse to a worker thread (InterruptAttachEvent)
 *   - zero heap / zero stdio in the control loop; telemetry via lock-free ring
 *   - absolute-time periodic activation on CLOCK_MONOTONIC, overrun-counted
 *   - no synchronous IPC in the realtime thread — a proxy thread owns MsgSend
 *   - I/O privilege scoped to the driver worker only
 *   - every channel/connection/timer return checked at startup
 *
 * Target: QNX SDP 8.0, x86_64 or aarch64 (QEMU), gcc 12 toolchain.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>

#define CONTROL_HZ        1000
#define CONTROL_PRIO      130
#define LOGGER_PRIO       10
#define PROXY_PRIO        40
#define SERVO_IRQ         11
#define PERIOD_NS         (1000000000L / CONTROL_HZ)
#define RING_LEN          256

/* ---- shared state -------------------------------------------------- */

static pthread_mutex_t axis_mutex;
static volatile double axis_position[2];
static volatile double axis_setpoint[2];

/* lock-free single-producer/single-consumer telemetry ring */
struct telemetry_sample {
    uint64_t mono_ns;
    double   pos[2];
    double   u[2];
    uint32_t overruns;
};
static struct telemetry_sample ring[RING_LEN];
static volatile uint32_t ring_head;   /* written by producer only */
static volatile uint32_t ring_tail;   /* written by consumer only */

static void ring_push(const struct telemetry_sample *s)
{
    uint32_t next = (ring_head + 1) % RING_LEN;
    if (next == ring_tail)
        return; /* full: drop — telemetry is lossy by design, control is not */
    ring[ring_head] = *s;
    __sync_synchronize();
    ring_head = next;
}

/* ---- interrupt side ------------------------------------------------- */

static struct sigevent isr_event;
static int irq_id = -1;

/* the ISR body if microsecond response were truly needed: three lines.
   here we use InterruptAttachEvent, so the kernel does even this much. */
static void *servo_worker(void *arg)
{
    int chid = *(int *)arg;
    struct _pulse pulse;
    /* I/O privilege scoped to exactly the thread touching hardware */
    if (ThreadCtl(_NTO_TCTL_IO, 0) == -1) {
        /* fail fast: no privilege, no driver */
        exit(10);
    }
    for (;;) {
        if (MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL) == -1)
            continue;
        axis_position[0] += 0.001;  /* real driver would read the encoder */
    }
    return NULL;
}

/* ---- telemetry proxy: the ONLY thread allowed to MsgSend ------------- */

static void *proxy_thread(void *arg)
{
    int coid = *(int *)arg;
    struct {
        unsigned type;
        double   pos[2];
    } report;
    uint32_t tail = 0;
    for (;;) {
        /* drain whatever accumulated — never blocks the producer */
        while (tail != ring_head) {
            const struct telemetry_sample *s = &ring[tail];
            report.type   = 1;
            report.pos[0] = s->pos[0];
            report.pos[1] = s->pos[1];
            /* blocking here is fine: this thread owns no deadline */
            if (MsgSend(coid, &report, sizeof(report), NULL, 0) == -1)
                break;
            tail = (tail + 1) % RING_LEN;
        }
        ring_tail = tail;
        struct timespec nap = { .tv_sec = 0, .tv_nsec = 5 * 1000 * 1000 };
        nanosleep(&nap, NULL);
    }
    return NULL;
}

/* ---- control loop ---------------------------------------------------- */

static void *control_thread(void *arg)
{
    (void)arg;
    /* gain matrix preallocated at init — the loop touches no heap */
    static const double k[4] = { 12.5, 0.8, 0.0, 9.1 };
    struct timespec next;
    uint32_t overruns = 0;

    clock_gettime(CLOCK_MONOTONIC, &next);

    for (;;) {
        /* absolute-time periodic activation: no drift, measurable jitter */
        next.tv_nsec += PERIOD_NS;
        if (next.tv_nsec >= 1000000000L) {
            next.tv_nsec -= 1000000000L;
            next.tv_sec  += 1;
        }
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);

        /* measure our own deadline fidelity */
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long late_ns = (now.tv_sec - next.tv_sec) * 1000000000L
                     + (now.tv_nsec - next.tv_nsec);
        if (late_ns > PERIOD_NS / 2)
            overruns++;

        pthread_mutex_lock(&axis_mutex);
        double err0 = axis_setpoint[0] - axis_position[0];
        double err1 = axis_setpoint[1] - axis_position[1];
        double u0 = k[0] * err0 + k[1] * err1;
        double u1 = k[2] * err0 + k[3] * err1;
        axis_position[0] += u0 * 0.001;
        axis_position[1] += u1 * 0.001;
        pthread_mutex_unlock(&axis_mutex);

        struct telemetry_sample s = {
            .mono_ns  = (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec,
            .pos      = { axis_position[0], axis_position[1] },
            .u        = { u0, u1 },
            .overruns = overruns,
        };
        ring_push(&s);   /* lock-free, never blocks: control keeps its deadline */
    }
    return NULL;
}

int main(void)
{
    pthread_t ctl, srvw, prx;
    pthread_attr_t attr;
    struct sched_param sp;
    int chid, coid;
    pthread_mutexattr_t mattr;

    /* channel topology first, every return checked, fail fast */
    chid = ChannelCreate(0);
    if (chid == -1) { perror("ChannelCreate"); return 1; }
    coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) { perror("ConnectAttach"); return 1; }

    /* mutex configured for cross-priority sharing: inheritance ON */
    pthread_mutexattr_init(&mattr);
    pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&axis_mutex, &mattr);
    pthread_mutexattr_destroy(&mattr);

    /* interrupt as a pulse: kernel queues sigevent, worker thread does the work */
    SIGEV_PULSE_INIT(&isr_event, coid, CONTROL_PRIO - 1, 1, 0);
    irq_id = InterruptAttachEvent(SERVO_IRQ, &isr_event, 0);
    if (irq_id == -1) { perror("InterruptAttachEvent"); return 1; }

    pthread_attr_init(&attr);
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);

    sp.sched_priority = CONTROL_PRIO - 1;
    pthread_attr_setschedparam(&attr, &sp);
    pthread_create(&srvw, &attr, servo_worker, &chid);

    sp.sched_priority = CONTROL_PRIO;
    pthread_attr_setschedparam(&attr, &sp);
    pthread_create(&ctl, &attr, control_thread, NULL);

    sp.sched_priority = PROXY_PRIO;
    pthread_attr_setschedparam(&attr, &sp);
    pthread_create(&prx, &attr, proxy_thread, &coid);

    pthread_join(ctl, NULL);
    return 0;
}
