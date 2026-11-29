/*
 * servo_control.c — 1 kHz servo control loop for a 2-axis positioning stage.
 *
 * This file is the VULNERABLE reference example for qnxrt-guard: it compiles
 * and even runs, but violates a stack of realtime correctness rules on QNX.
 * Every planted defect is annotated in tests/expected-findings.json.
 *
 * Target: QNX SDP 8.0, x86_64 or aarch64 (QEMU), gcc 12 toolchain.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>
#include <sys/mman.h>
#include <hw/inout.h>

#define CONTROL_HZ        1000
#define CONTROL_PRIO      130
#define LOGGER_PRIO       10
#define SERVO_IRQ         11

/* ---- shared state -------------------------------------------------- */

/* BUG-DEMO: static initializer => mutex never inherits priority (QNX-PI-001) */
pthread_mutex_t axis_mutex = PTHREAD_MUTEX_INITIALIZER;

static volatile double axis_position[2];
static volatile double axis_setpoint[2];

/* the low-priority logger also takes axis_mutex to snapshot positions */
static void *logger_thread(void *arg)
{
    (void)arg;
    char line[128];
    for (;;) {
        pthread_mutex_lock(&axis_mutex);
        double x = axis_position[0];
        double y = axis_position[1];
        pthread_mutex_unlock(&axis_mutex);

        snprintf(line, sizeof(line), "pos %.4f %.4f\n", x, y);
        /* slow serial console — holds nothing, but runs long at low prio */
        write(STDOUT_FILENO, line, strlen(line));
        usleep(100000);
    }
    return NULL;
}

/* BUG-DEMO: true ISR doing real work, printing and taking a mutex (QNX-IS-001/002) */
static const struct sigevent *servo_isr(void *area, int id)
{
    (void)area; (void)id;
    static int count = 0;
    count++;
    if ((count % 1000) == 0) {
        printf("isr alive %d\n", count);           /* <- stdio in interrupt context */
    }
    pthread_mutex_lock(&axis_mutex);               /* <- blocking primitive in ISR  */
    axis_position[0] += 0.001;
    pthread_mutex_unlock(&axis_mutex);
    return NULL;                                    /* no event: nobody ever runs   */
}

/* ---- control loop ---------------------------------------------------- */

/* BUG-DEMO: malloc + printf inside the realtime loop (QNX-ND-001/002),
   relative usleep timing (QNX-TM-001), blocking MsgSend (QNX-IP-001),
   plus the priority inversion against the logger above. */
static void *control_thread(void *arg)
{
    int coid = *(int *)arg;
    struct {
        unsigned type;
        double  pos[2];
    } report;

    for (;;) {
        pthread_mutex_lock(&axis_mutex);

        double err0 = axis_setpoint[0] - axis_position[0];
        double err1 = axis_setpoint[1] - axis_position[1];

        /* every cycle allocates a scratch gain matrix on the heap */
        double *k = malloc(4 * sizeof(double));   /* <- heap in RT loop */
        k[0] = 12.5; k[1] = 0.8; k[2] = 0.0; k[3] = 9.1;
        double u0 = k[0] * err0 + k[1] * err1;
        double u1 = k[2] * err0 + k[3] * err1;
        free(k);

        axis_position[0] += u0 * 0.001;
        axis_position[1] += u1 * 0.001;
        pthread_mutex_unlock(&axis_mutex);

        if ((rand() % 250) == 0) {
            printf("ctrl u=%.3f %.3f\n", u0, u1);  /* <- stdio in RT loop */
        }

        /* synchronous IPC to the telemetry server inside the deadline */
        report.type = 1;
        report.pos[0] = axis_position[0];
        report.pos[1] = axis_position[1];
        MsgSend(coid, &report, sizeof(report), NULL, 0);   /* <- blocking send */

        usleep(1000000 / CONTROL_HZ);              /* <- relative sleep, drift */
    }
    return NULL;
}

int main(void)
{
    pthread_t ctl, logt;
    pthread_attr_t attr;
    struct sched_param sp;
    int chid, coid;

    /* BUG-DEMO: I/O privilege granted process-wide at init (QNX-IS-003) */
    ThreadCtl(_NTO_TCTL_IO, 0);

    chid = ChannelCreate(0);        /* <- unchecked (QNX-IP-003) */
    coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);

    InterruptAttach(SERVO_IRQ, servo_isr, NULL, 0, 0);   /* <- unchecked, true ISR */

    pthread_attr_init(&attr);
    sp.sched_priority = CONTROL_PRIO;
    pthread_attr_setschedparam(&attr, &sp);
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_create(&ctl, &attr, control_thread, &coid);

    sp.sched_priority = LOGGER_PRIO;
    pthread_attr_setschedparam(&attr, &sp);
    pthread_create(&logt, &attr, logger_thread, NULL);

    pthread_join(ctl, NULL);
    return 0;
}
