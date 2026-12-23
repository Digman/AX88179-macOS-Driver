#include <assert.h>
#include <spawn.h>
#include <sys/wait.h>
#include <net/if.h>
#include <string.h>
#include <sys/ioctl.h>

static unsigned interfaces[2], removals;
static int fail_second, child_status, replace_second;
static int peer_status, peer_calls, flush_error;
static void during_peer(void);
static int test_ioctl(int fd, unsigned long request, void *arg) {
    (void)fd; (void)request; (void)arg;
    return flush_error;
}
static unsigned test_if_index(const char *name) {
    return interfaces[!strcmp(name, "feth1")];
}
static int test_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                      const posix_spawnattr_t *attributes, char *const args[], char *const env[]) {
    (void)actions; (void)attributes; (void)env;
    assert(!strcmp(path, "/sbin/ifconfig"));
    if (!strcmp(args[2], "peer")) {
        assert(!strcmp(args[1], "feth0") && !strcmp(args[3], "feth1"));
        peer_calls++;
        during_peer();
        *pid = 123;
        child_status = peer_status;
        return 0;
    }
    assert(!strcmp(args[2], "destroy"));
    unsigned i = !strcmp(args[1], "feth1");
    child_status = i && fail_second ? 256 : 0;
    if (!child_status) { interfaces[i] = 0; removals++; }
    if (!i && replace_second) interfaces[1] = 99;
    *pid = 123;
    return 0;
}
static pid_t test_waitpid(pid_t pid, int *status, int options) {
    (void)options; *status = child_status; return pid;
}
#include <sys/sysctl.h>
#include <sys/time.h>
static struct timeval wake;
static int wake_error;
static int read_wake(const char *name, void *value, size_t *size, void *input, size_t len) {
    (void)input; (void)len;
    assert(!strcmp(name, "kern.waketime") && *size == sizeof(wake));
    memcpy(value, &wake, sizeof(wake));
    return wake_error;
}
#define sysctlbyname read_wake
#define ioctl test_ioctl
#define if_nametoindex test_if_index
#define posix_spawn test_spawn
#define waitpid test_waitpid
#define main driver_main
#include "../ax88179_driver.c"
#undef main
#undef waitpid

// The launcher's signal mask survives fork/exec. Send real signals across processes.
static int stop_child(int signo, bool blocked, int wait_ms) {
    int ready[2], status;
    sigset_t mask, original;
    sigemptyset(&mask);
    sigaddset(&mask, signo);
    sigaddset(&mask, SIGUSR1);
    assert(pthread_sigmask(SIG_BLOCK, &mask, &original) == 0);
    assert(pipe(ready) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(ready[0]);
        if (!blocked) {
            sigdelset(&mask, SIGUSR1);
            assert(pthread_sigmask(SIG_UNBLOCK, &mask, NULL) == 0);
        }
        assert(pipe(g_wakeup_fd) == 0);
        for (int i = 0; i < 2; i++) assert(fcntl(g_wakeup_fd[i], F_SETFL, O_NONBLOCK) == 0);
        assert(install_stop_handlers() == 0);
        assert(pthread_sigmask(SIG_BLOCK, NULL, &mask) == 0 && sigismember(&mask, SIGUSR1));
        assert(write(ready[1], "1", 1) == 1);
        close(ready[1]);
        wait_wakeup(wait_ms);
        _exit(g_running ? 10 : 0);
    }
    assert(pthread_sigmask(SIG_SETMASK, &original, NULL) == 0);
    close(ready[1]);
    char byte;
    assert(read(ready[0], &byte, 1) == 1);
    close(ready[0]);
    assert(kill(child, signo) == 0);
    assert(waitpid(child, &status, 0) == child);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void test_open_retry(void) {
    struct open_retry retry = {0};
    const int delays[] = {50, 100, 200, 500, 1000, 1000, 1000};
    for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
        assert(open_retry_delay(&retry, kIOReturnExclusiveAccess, true) == delays[i]);
        assert(retry.probe == (delays[i] < 1000));
    }
    // SIGTERM must interrupt the fast-probe wait even with an inherited signal mask.
    struct open_retry fast = {.step = 3};
    int delay = open_retry_delay(&fast, kIOReturnExclusiveAccess, true);
    assert(fast.probe && delay == 500 && stop_child(SIGTERM, true, delay) == 0);
    // No matching device: reset contention and wait for a hotplug notification.
    assert(open_retry_delay(&retry, kIOReturnSuccess, true) == -1 && !retry.probe);
    assert(open_retry_delay(&retry, kIOReturnExclusiveAccess, true) == 50 && retry.probe);
    assert(open_retry_delay(&retry, kIOReturnNotReady, true) == 1000 && !retry.probe);
    assert(open_retry_delay(&retry, kIOReturnSuccess, false) == 1000);
    assert(open_retry_delay(&retry, kIOReturnExclusiveAccess, false) == 50);
}

static bool fail_during_peer, frame_during_peer, bad_during_peer;
static void during_peer(void) {
    assert(g_rx_probe != PROBE_OFF && pthread_mutex_trylock(&g_tx_lock) == EBUSY);
    if (fail_during_peer) rx_usb_failure("test completion", kIOReturnNotResponding);
    if (frame_during_peer) probe_sample(PROBE_IDLE, true);
    if (bad_during_peer) probe_sample(PROBE_IDLE, false);
}

static void test_publish(void) {
    bool peered = false;
    enum rx_probe probe = PROBE_IDLE;
    g_rx_probe = probe;
    g_running = g_session_active = g_link_ready = true;
    flush_error = -1;
    assert(!publish_link(&peered, &probe) && !peered && !peer_calls && g_rx_probe == PROBE_IDLE);
    flush_error = 0;
    peer_status = 256;
    assert(!publish_link(&peered, &probe) && !peered && peer_calls == 1 && g_rx_probe == PROBE_IDLE);
    peer_status = 0;
    fail_during_peer = true;
    assert(!publish_link(&peered, &probe) && peered && !g_session_active && g_rx_probe == PROBE_IDLE);
    fail_during_peer = peered = false;
    g_session_active = true;
    bad_during_peer = true;
    assert(!publish_link(&peered, &probe) && peered && g_rx_probe == PROBE_INVALID);
    bad_during_peer = peered = false;
    g_rx_probe = probe = PROBE_IDLE;
    assert(publish_link(&peered, &probe) && peered && probe == PROBE_IDLE && g_rx_probe == PROBE_OFF);
    peered = false;
    g_rx_probe = probe = PROBE_IDLE;
    frame_during_peer = true;
    assert(publish_link(&peered, &probe) && peered && probe == PROBE_VALID && g_rx_probe == PROBE_OFF);
    probe_sample(PROBE_IDLE, false);
    assert(g_rx_probe == PROBE_OFF);
    frame_during_peer = peered = false;
    g_rx_probe = probe = PROBE_VALID;
    assert(publish_link(&peered, &probe) && peered && probe == PROBE_VALID && g_rx_probe == PROBE_OFF);
    g_session_active = g_link_ready = false;
}

static void test_session_retry(void) {
    struct session_retry retry = {0};
    const uint64_t original = 0x100000001ULL, next = 0x200000001ULL;
    uint64_t now = 100;
    assert(!session_device(&retry, original, now));
    assert(!retry.step && session_retry_delay(&retry, false, now) == 1000);
    const int expected[] = {1000, 5000, 15000, 60000};
    for (unsigned i = 0; i < 127; i++) {
        unsigned step = i < 4 ? i : 3;
        assert(session_retry_delay(&retry, true, now) == expected[step]);
        // Open success, a missing registry ID, or an unrelated session
        // failure must not make a flapping device look healthy.
        assert(session_device(&retry, 0, now) == expected[step]);
        assert(session_device(&retry, original, retry.deadline - 1) == 1);
        now = retry.deadline;
        assert(!session_device(&retry, original, now));
        assert(retry.step == step + 1 && session_retry_delay(&retry, false, now) == expected[step]);
        now = retry.deadline;
    }
    assert(stop_child(SIGTERM, true, session_retry_delay(&retry, false, now)) == 0);
    assert(!session_device(&retry, next, now + 1));
    assert(!retry.step && retry.registry_id == next);
    assert(session_retry_delay(&retry, true, now) == 1000);
    assert(!session_stable(&retry, 59999999999ULL, 8, 9));
    assert(!session_stable(&retry, 60000000000ULL, 8, 8));
    assert(session_stable(&retry, 60000000000ULL, 8, 9));

    uint64_t since = 0;
    assert(probe_decision(PROBE_OFF, 1, &since) == PROBE_PUBLISH);
    assert(probe_decision(PROBE_ARMING, 10000000000ULL, &since) == PROBE_WAIT && since == 0);
    uint64_t start = 12000000000ULL;
    assert(probe_decision(PROBE_IDLE, start, &since) == PROBE_WAIT && since == start);
    assert(probe_decision(PROBE_VALID, start + 4999999999ULL, &since) == PROBE_WAIT);
    assert(probe_decision(PROBE_VALID, start + 5000000000ULL, &since) == PROBE_PUBLISH);
    assert(probe_decision(PROBE_IDLE, start + 9999999999ULL, &since) == PROBE_WAIT);
    assert(probe_decision(PROBE_IDLE, start + 10000000000ULL, &since) == PROBE_PUBLISH);
    assert(probe_decision(PROBE_INVALID, start + 10000000000ULL, &since) == PROBE_RETRY);
}

static void test_dhcp_window(void) {
    const uint64_t second = 1000000000ULL;
    const unsigned attempts[][4] = {
        {0, 61, 69, 77}, // A new request arrives as the old window expires.
        {0, 50, 65, 72}, // Keep the 50s sample when the 0s sample expires.
        {0, 10, 11, 60}, // The reply grace period can cross the window edge.
    };
    g_running = g_session_active = g_link_ready = true;
    for (size_t i = 0; i < sizeof(attempts) / sizeof(*attempts); i++) {
        struct session_retry retry = {0};
        struct dhcp_watch watch = {0};
        g_rx_stats.packets = g_dhcp_batches = 0;
        for (unsigned j = 0; j < 4; j++) {
            g_dhcp_batches++;
            assert(!retry_dhcp_stall(&retry, &watch, attempts[i][j] * second));
        }
        uint64_t deadline = (attempts[i][3] + 3) * second;
        if (i == 1) g_dhcp_batches++; // A retry during grace must not move the deadline.
        assert(!retry_dhcp_stall(&retry, &watch, deadline - 1));
        assert(retry_dhcp_stall(&retry, &watch, deadline));
    }
    g_session_active = g_link_ready = false;
}

static void test_dhcp_stall(void) {
    const uint64_t second = 1000000000ULL;
    struct session_retry retry = {.registry_id = 7};
    struct dhcp_watch watch = {0};
    g_running = g_session_active = g_link_ready = true;
    g_rx_stats.packets = g_dhcp_batches = 0;
    // An idle wire and ordinary outbound traffic are not failures.
    g_tx_stats.packets = 981;
    assert(!retry_dhcp_stall(&retry, &watch, 0));
    assert(!retry_dhcp_stall(&retry, &watch, 1800 * second));
    // Model the repeated wake where the kernel timestamp stayed unchanged.
    struct timeval previous = wake;
    assert(!system_woke(&previous));
    g_dhcp_batches = 5;
    assert(!retry_dhcp_stall(&retry, &watch, 1801 * second) && watch.observations == 1);
    g_dhcp_batches++;
    assert(!retry_dhcp_stall(&retry, &watch, 1804 * second));
    g_dhcp_batches++;
    assert(!retry_dhcp_stall(&retry, &watch, 1807 * second));
    assert(!retry_dhcp_stall(&retry, &watch, 1816 * second)); // No sustained retry yet.
    assert(!system_woke(&previous));
    g_dhcp_batches++;
    assert(!retry_dhcp_stall(&retry, &watch, 1816 * second));
    assert(!retry_dhcp_stall(&retry, &watch, 1819 * second - 1));
    g_running = false;
    assert(!retry_dhcp_stall(&retry, &watch, 1819 * second));
    g_running = true;
    assert(retry_dhcp_stall(&retry, &watch, 1819 * second));
    assert(session_retry_delay(&retry, true, 1819 * second) == 1000);

    // A missing DHCP server must not cause a second teardown on a new
    // session, even after many more retries or another missed wake.
    assert(!session_device(&retry, 7, 1820 * second));
    watch = (struct dhcp_watch){.batches = g_dhcp_batches};
    for (unsigned i = 0; i < 120; i++) {
        if (i % 5 == 0) g_dhcp_batches++;
        assert(!retry_dhcp_stall(&retry, &watch, (1820 + i) * second));
    }
    assert(!session_stable(&retry, 120 * second, 0, 0) && retry.dhcp_retried);
    g_rx_stats.packets++;
    assert(session_stable(&retry, 120 * second, 0, 1) && !retry.dhcp_retried);
    assert(!retry_dhcp_stall(&retry, &watch, 1940 * second) && !watch.observations);

    // A reply in the grace interval cancels all accumulated evidence.
    for (unsigned i = 0; i < 3; i++) {
        g_dhcp_batches++;
        assert(!retry_dhcp_stall(&retry, &watch, (1941 + 8 * i) * second));
    }
    g_rx_stats.packets++;
    assert(!retry_dhcp_stall(&retry, &watch, 1960 * second) && !watch.observations);
    g_dhcp_batches++;
    assert(!retry_dhcp_stall(&retry, &watch, 1961 * second));
    assert(!retry_dhcp_stall(&retry, &watch, 2022 * second) && !watch.observations);
    retry.dhcp_retried = true;
    assert(!session_device(&retry, 0, 2023 * second) && retry.dhcp_retried);
    assert(!session_device(&retry, 8, 2023 * second) && !retry.dhcp_retried);
    g_session_active = g_link_ready = false;
}

int main(void) {
    test_open_retry();
    test_session_retry();
    test_publish();
    test_dhcp_window();
    test_dhcp_stall();
    int failures = 0;
    const int stop_signals[] = {SIGTERM, SIGINT, SIGHUP};
    for (int i = 0; i < 3; i++) {
        int normal = stop_child(stop_signals[i], false, 1000);
        int masked = stop_child(stop_signals[i], true, 1000);
        printf("signal %d: unmasked exit=%d, inherited blocked exit=%d\n", stop_signals[i], normal, masked);
        if (normal || masked) failures++;
    }
    if (failures) return 1;
    // A termination signal can arrive immediately before the hotplug loop drains its pipe.
    assert(pipe(g_wakeup_fd) == 0);
    assert(fcntl(g_wakeup_fd[0], F_SETFL, O_NONBLOCK) == 0);
    sig_handler(SIGTERM);
    drain_wakeup();
    alarm(2);
    wait_wakeup(-1);
    alarm(0);
    close(g_wakeup_fd[0]);
    close(g_wakeup_fd[1]);
    g_wakeup_fd[0] = g_wakeup_fd[1] = -1;
    g_running = 1;
    struct timeval baseline = { .tv_sec = -1 };
    assert(!system_woke(&baseline)); // Booted, no sleep so far.
    wake.tv_sec = 10;
    assert(system_woke(&baseline) && !system_woke(&baseline));
    wake_error = -1;
    wake.tv_usec++;
    assert(!system_woke(&baseline));
    wake_error = 0;
    assert(system_woke(&baseline) && !system_woke(&baseline));
    char path[] = "/private/tmp/ax88179-lifecycle.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    struct timeval boot = { .tv_sec = 123, .tv_usec = 456 };
    unsigned owned[] = {41, 42};
    assert(recover_stale_interfaces(fd, &boot) == 0);
    interfaces[0] = 41; interfaces[1] = 42;
    assert(recover_stale_interfaces(fd, &boot) == -1 && removals == 0);
    assert(write(fd, "1234\n", 5) == 5); // Legacy PID files prove no interface ownership.
    assert(recover_stale_interfaces(fd, &boot) == -1 && removals == 0);
    assert(save_interface_state(fd, &boot, owned) == 0);
    struct timeval other_boot = boot; other_boot.tv_usec++;
    assert(recover_stale_interfaces(fd, &other_boot) == -1 && removals == 0);
    interfaces[1] = 99; // The name now belongs to a different interface.
    assert(recover_stale_interfaces(fd, &boot) == -1 && removals == 0 && interfaces[0] == 41);
    interfaces[1] = 42;
    fail_second = 1;
    assert(recover_stale_interfaces(fd, &boot) == -1 && interfaces[0] == 0 && interfaces[1] == 42);
    fail_second = 0;
    assert(recover_stale_interfaces(fd, &boot) == 0 && interfaces[1] == 0);
    interfaces[0] = 51;
    unsigned partial[] = {51, 0};
    assert(save_interface_state(fd, &boot, partial) == 0);
    assert(recover_stale_interfaces(fd, &boot) == 0 && interfaces[0] == 0);
    interfaces[0] = 51; interfaces[1] = 99;
    assert(remove_owned_interfaces(partial) == 0 && interfaces[0] == 0 && interfaces[1] == 99);
    interfaces[0] = 41; interfaces[1] = 42;
    replace_second = 1;
    assert(remove_owned_interfaces(owned) == -1 && interfaces[0] == 0 && interfaces[1] == 99);
    assert(save_interface_state(-1, &boot, owned) == -1);
    close(fd); unlink(path);
    puts("Crash recovery, boot identity, partial cleanup, and foreign-interface protection passed.");
}
