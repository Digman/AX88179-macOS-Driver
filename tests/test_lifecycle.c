#include <assert.h>
#include <spawn.h>
#include <sys/wait.h>
#include <net/if.h>
#include <string.h>

static unsigned interfaces[2], removals;
static int fail_second, child_status, replace_second;
static unsigned test_if_index(const char *name) {
    return interfaces[!strcmp(name, "feth1")];
}
static int test_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                      const posix_spawnattr_t *attributes, char *const args[], char *const env[]) {
    (void)actions; (void)attributes; (void)env;
    assert(!strcmp(path, "/sbin/ifconfig") && !strcmp(args[2], "destroy"));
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

int main(void) {
    test_open_retry();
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
