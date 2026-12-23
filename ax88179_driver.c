#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <float.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <spawn.h>
#include <dispatch/dispatch.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <libkern/OSByteOrder.h>
#include <mach/mach_time.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <net/if.h>
#include <net/bpf.h>
#include <netinet/bootp.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include "ax88179_usb.h"

#ifndef AX88179_VERSION
#define AX88179_VERSION "development"
#endif

// ============================================================================
// ASIX AX88179 Hardware Constants
// ============================================================================
#define AX_ACCESS_MAC           0x01
#define AX_ACCESS_PHY           0x02
#define AX88179_PHY_ID          0x03

#define AX_RX_CTL               0x0b
    #define AX_RX_CTL_DROPCRCERR 0x0100
    #define AX_RX_CTL_IPE       0x0200
    #define AX_RX_CTL_START     0x0080
    #define AX_RX_CTL_AP        0x0020
    #define AX_RX_CTL_AB        0x0008
    #define AX_RX_CTL_AMALL     0x0002

#define AX_NODE_ID              0x10

#define AX_MEDIUM_STATUS_MODE   0x22
    #define AX_MEDIUM_GIGAMODE  0x01
    #define AX_MEDIUM_FULL_DUPLEX 0x02
    #define AX_MEDIUM_EN_125MHZ 0x08
    #define AX_MEDIUM_RXFLOW_CTRLEN 0x10
    #define AX_MEDIUM_TXFLOW_CTRLEN 0x20
    #define AX_MEDIUM_RECEIVE_EN 0x100
    #define AX_MEDIUM_PS        0x200

#define AX_PHYPWR_RSTCTL        0x26
    #define AX_PHYPWR_RSTCTL_IPRL 0x0020

#define AX_RX_BULKIN_QCTRL      0x2e
#define AX_CLK_SELECT           0x33
    #define AX_CLK_SELECT_BCS   0x01
    #define AX_CLK_SELECT_ACS   0x02

#define AX_RXCOE_CTL            0x34
#define AX_TXCOE_CTL            0x35

#define AX_PAUSE_WATERLVL_HIGH  0x54
#define AX_PAUSE_WATERLVL_LOW   0x55

#define MII_BMCR                0x00
    #define BMCR_ANENABLE       0x1000
    #define BMCR_ANRESTART      0x0200

#define MII_BMSR                0x01
    #define BMSR_LSTATUS        0x0004

#define MII_ADVERTISE           0x04
#define MII_CTRL1000            0x09

#define GMII_PHY_PHYSR          0x11
    #define GMII_PHY_PHYSR_SMASK 0xc000
    #define GMII_PHY_PHYSR_GIGA 0x8000
    #define GMII_PHY_PHYSR_100  0x4000
    #define GMII_PHY_PHYSR_FULL 0x2000
    #define GMII_PHY_PHYSR_LINK 0x0400

#define PHYSICAL_LINK_STATUS    0x02
#define AX_USB_SS               0x04
#define AX_USB_HS               0x02
#define MAX_FRAME_SIZE          1518

#define USB_RX_BUF_SIZE         65536
#ifndef USB_RX_DEPTH
#define USB_RX_DEPTH            4
#endif
_Static_assert(USB_RX_DEPTH == 4 || USB_RX_DEPTH == 6 || USB_RX_DEPTH == 8,
               "Supported USB RX queue depths: 4, 6, 8");
#if defined(__arm64__)
#define USB_BUFFER_ALIGNMENT    16384
#else
#define USB_BUFFER_ALIGNMENT    4096
#endif
#define USB_TX_BATCH_SIZE       16384
#define BPF_BUF_SIZE            262144
#define BPF_RX_BATCH_SIZE       16384

// The signal handler, session owner and RX recovery path share the stop flag.
_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "Signal handler requires lock-free stop flag");
static atomic_bool g_running = true;
static int g_wakeup_fd[2] = {-1, -1};
static atomic_bool g_session_active;
static atomic_bool g_link_ready;
// Recovery only. The owner starts and ends a probe. RX acknowledges a fully
// submitted queue and the first valid frame without publishing it to BPF.
enum rx_probe { PROBE_OFF, PROBE_ARMING, PROBE_IDLE, PROBE_INVALID, PROBE_VALID };
static _Atomic enum rx_probe g_rx_probe;
static pthread_mutex_t g_tx_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_bool g_rx_busy;
static IOUSBDeviceInterface182 **g_dev;
static IOUSBInterfaceInterface550 **g_intf;
static UInt8 g_bulk_in, g_bulk_out;
static UInt16 g_max_packet;
static int g_bpf_fd = -1;
static bool g_bpf_batch, g_bpf_batch_failed; // Mode changes only while workers are stopped.
static u_int g_bpf_buf_size;

// Statistics are read by the session owner, but never synchronize link state.
// Keep the two writers on separate cache lines even on Apple silicon.
struct io_stats {
    atomic_uint_fast64_t packets, errors, writes;
};
_Alignas(128) static struct io_stats g_rx_stats;
_Alignas(128) static struct io_stats g_tx_stats;
static atomic_uint_fast64_t g_dhcp_batches;
static atomic_uint_fast64_t g_rx_crc, g_rx_bad_length;
static atomic_uint_fast64_t g_rx_bpf_busy, g_rx_bpf_error, g_rx_usb_error, g_rx_forward_error;

static void log_timestamp(char at[32]) {
    time_t now = time(NULL);
    struct tm local;
    if (!localtime_r(&now, &local) || !strftime(at, 32, "%Y-%m-%dT%H:%M:%S%z", &local))
        strlcpy(at, "unknown", 32);
}

static void sig_handler(int sig) {
    (void)sig;
    g_running = 0;
    if (g_wakeup_fd[1] >= 0) {
        ssize_t unused = write(g_wakeup_fd[1], "", 1);
        (void)unused;
    }
}

static int install_stop_handlers(void) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction action = { .sa_handler = sig_handler };
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGINT);
    sigaddset(&action.sa_mask, SIGTERM);
    sigaddset(&action.sa_mask, SIGHUP);
    if (sigaction(SIGINT, &action, NULL) < 0 || sigaction(SIGTERM, &action, NULL) < 0 ||
        sigaction(SIGHUP, &action, NULL) < 0) return -1;
    // A launcher can leave termination signals blocked across exec. Install handlers first.
    int rc = pthread_sigmask(SIG_UNBLOCK, &action.sa_mask, NULL);
    if (rc != 0) { errno = rc; return -1; }
    return 0;
}

static int run_ifconfig(const char *interface, const char *action, const char *value) {
    char *args[] = { "/sbin/ifconfig", (char *)interface, (char *)action, (char *)value, NULL };
    char *env[] = { "PATH=/usr/sbin:/sbin:/usr/bin:/bin", NULL };
    pid_t pid;
    int rc = posix_spawn(&pid, args[0], NULL, NULL, args, env);
    if (rc != 0) {
        fprintf(stderr, "[-] ifconfig: %s\n", strerror(rc));
        return -1;
    }
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[-] ifconfig %s %s failed\n", interface, action);
        return -1;
    }
    return 0;
}

static const char *feth_names[] = { "feth0", "feth1" };

static int save_interface_state(int fd, const struct timeval *boot, const unsigned owned[2]) {
    char state[128];
    int length = snprintf(state, sizeof(state), "%d AX88179-v1 %lld %d %u %u\n", getpid(),
                          (long long)boot->tv_sec, boot->tv_usec, owned[0], owned[1]);
    if (pwrite(fd, state, (size_t)length, 0) != length || ftruncate(fd, length) < 0) {
        perror("[-] Save interface ownership");
        return -1;
    }
    return 0;
}

static int remove_owned_interfaces(const unsigned owned[2]) {
    for (unsigned i = 0; i < 2; i++) {
        unsigned current = if_nametoindex(feth_names[i]);
        if (owned[i] && current && current != owned[i]) {
            fprintf(stderr, "[-] %s was replaced; refusing to remove another interface.\n", feth_names[i]);
            return -1;
        }
    }
    for (unsigned i = 0; i < 2; i++) {
        if (!owned[i]) continue;
        unsigned current = if_nametoindex(feth_names[i]);
        if (!current) continue;
        if (current != owned[i]) {
            fprintf(stderr, "[-] %s changed during cleanup; leaving it intact.\n", feth_names[i]);
            return -1;
        }
        if (run_ifconfig(feth_names[i], "destroy", NULL) != 0) return -1;
    }
    return 0;
}

static int recover_stale_interfaces(int fd, const struct timeval *boot) {
    unsigned current[] = { if_nametoindex("feth0"), if_nametoindex("feth1") };
    if (!current[0] && !current[1]) return 0;
    char state[128] = {0};
    int pid, usec;
    long long seconds;
    unsigned owned[2];
    ssize_t length = pread(fd, state, sizeof(state) - 1, 0);
    if (length <= 0 || sscanf(state, "%d AX88179-v1 %lld %d %u %u", &pid, &seconds, &usec, &owned[0], &owned[1]) != 5 ||
        pid <= 0 || seconds != boot->tv_sec || usec != boot->tv_usec ||
        (current[0] && current[0] != owned[0]) || (current[1] && current[1] != owned[1])) {
        fprintf(stderr, "[-] Unverified feth0/feth1 interfaces exist; inspect their owner before removing them.\n");
        return -1;
    }
    printf("[*] Recovering interfaces left by the previous driver process.\n");
    return remove_owned_interfaces(owned);
}

static int ax_read_cmd(uint8_t cmd, uint16_t value, uint16_t index, uint16_t len, void *data) {
    IOUSBDevRequestTO req = {0};
    req.bmRequestType = 0xC0;
    req.bRequest = cmd;
    req.wValue = value;
    req.wIndex = index;
    req.wLength = len;
    req.pData = data;
    req.noDataTimeout = 500;
    req.completionTimeout = 1000;
    IOReturn kr = (*g_dev)->DeviceRequestTO(g_dev, &req);
    if (kr != kIOReturnSuccess || req.wLenDone != len) {
        fprintf(stderr, "[-] USB read cmd=0x%02x reg=0x%04x: 0x%08x (%u/%u bytes)\n",
                cmd, value, kr, req.wLenDone, len);
        return -1;
    }
    return 0;
}

static int ax_write_cmd(uint8_t cmd, uint16_t value, uint16_t index, uint16_t len, const void *data) {
    IOUSBDevRequestTO req = {0};
    req.bmRequestType = 0x40;
    req.bRequest = cmd;
    req.wValue = value;
    req.wIndex = index;
    req.wLength = len;
    req.pData = (void *)data;
    req.noDataTimeout = 500;
    req.completionTimeout = 1000;
    IOReturn kr = (*g_dev)->DeviceRequestTO(g_dev, &req);
    if (kr != kIOReturnSuccess || req.wLenDone != len) {
        fprintf(stderr, "[-] USB write cmd=0x%02x reg=0x%04x: 0x%08x (%u/%u bytes)\n",
                cmd, value, kr, req.wLenDone, len);
        return -1;
    }
    return 0;
}

static int ax_write_word(uint8_t cmd, uint16_t reg, uint16_t index, uint16_t value) {
    value = OSSwapHostToLittleInt16(value);
    return ax_write_cmd(cmd, reg, index, 2, &value);
}

static int ax_mdio_read(uint16_t reg, uint16_t *value) {
    uint16_t raw;
    if (ax_read_cmd(AX_ACCESS_PHY, AX88179_PHY_ID, reg, 2, &raw) != 0) return -1;
    *value = OSSwapLittleToHostInt16(raw);
    return 0;
}

static int open_raw_bpf(const char *ifname) {
    int fd = -1;
    for (int i = 0; i < 256; i++) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/bpf%d", i);
        fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) break;
        if (errno != EBUSY) return -1;
    }
    if (fd < 0) return -1;
    g_bpf_buf_size = BPF_BUF_SIZE;
    struct ifreq ifr = {0};
    strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
    u_int on = 1, off = 0;
    if (ioctl(fd, BIOCSBLEN, &g_bpf_buf_size) < 0 ||
        ioctl(fd, BIOCSETIF, &ifr) < 0 || ioctl(fd, BIOCGBLEN, &g_bpf_buf_size) < 0 ||
        ioctl(fd, BIOCIMMEDIATE, &on) < 0 || ioctl(fd, BIOCSHDRCMPLT, &on) < 0 ||
        ioctl(fd, BIOCSSEESENT, &off) < 0) {
        perror("[-] Configure BPF");
        close(fd);
        return -1;
    }
    return fd;
}

// Private Darwin BPF ioctls (XNU bpf_private.h). Probe only a fresh descriptor
// with BIOCSHDRCMPLT set. Never change record formats on a live descriptor.
#define AX_BIOCGBATCHWRITE _IOR('B', 142, int)
#define AX_BIOCSBATCHWRITE _IOW('B', 143, int)

static int enable_batch_write(int fd) {
    int mode = -1, on = 1;
    if (ioctl(fd, AX_BIOCGBATCHWRITE, &mode) < 0) return 0;
    if (mode != 0 || ioctl(fd, AX_BIOCSBATCHWRITE, &on) < 0 ||
        ioctl(fd, AX_BIOCGBATCHWRITE, &mode) < 0 || mode != 1) return -1;
    return 1;
}

static int open_bpf_on_interface(const char *ifname, bool allow_batch) {
    int fd = open_raw_bpf(ifname);
    if (fd < 0) return -1;
    int mode = allow_batch ? enable_batch_write(fd) : 0;
    if (mode < 0) {
        // The SET may have succeeded even if readback failed.
        close(fd);
        fd = open_raw_bpf(ifname);
        if (fd < 0) return -1;
    }
    g_bpf_batch = mode == 1;
    printf("[BPF] Injection mode: %s\n", g_bpf_batch ? "batch" : "single");
    return fd;
}

// The RX thread publishes all drop details for a transfer together.
// No per-frame operation acquires the reporting lock.
struct rx_sample {
    uint64_t bytes, gap_ticks;
};
// RX worker only. Pair the start of a drop run with the preceding clean
// transfer in submission order. A zero byte count invalidates the reference.
static struct rx_sample g_previous_rx;

// The RX worker increments one cell per clean transfer. A report can split
// adjacent cells at the window boundary, but never the size and queue sample
// of a single transfer. Marked transfers use the existing drop lock.
enum { RX_BINS = 5, RX_SAMPLE_PERIOD = 67 };
static atomic_uint_fast64_t g_clean_rx[USB_RX_DEPTH][RX_BINS];

static unsigned rx_size_bin(size_t bytes) {
    return (bytes > 2048) + (bytes > 4096) + (bytes > 8192) + (bytes > 16384);
}

struct rx_timing {
    uint64_t samples, process, resubmit, max_process, max_resubmit;
};

struct drop_window {
    uint64_t small, medium, large, batches;
    uint64_t max_gap_ticks;
    size_t max_usb_bytes;
    uint64_t pairs;
    struct rx_sample clean_sum, drop_sum;
    uint64_t marked[RX_BINS], empty;
    unsigned min_pending;
};
static pthread_mutex_t g_drop_lock = PTHREAD_MUTEX_INITIALIZER;
static struct drop_window g_drops;
static struct rx_timing g_rx_timing;
static uint64_t g_rx_dropped;

// Publish only after successful resubmission. The elapsed time since the
// callback includes waiting for earlier slots to retire in order.
static void record_rx_timing(uint64_t process, uint64_t resubmit) {
    pthread_mutex_lock(&g_drop_lock);
    g_rx_timing.samples++;
    g_rx_timing.process += process;
    g_rx_timing.resubmit += resubmit;
    if (process > g_rx_timing.max_process) g_rx_timing.max_process = process;
    if (resubmit > g_rx_timing.max_resubmit) g_rx_timing.max_resubmit = resubmit;
    pthread_mutex_unlock(&g_drop_lock);
}

struct rx_counts {
    size_t packets, errors, writes;
    unsigned small, medium, large;
};

static void publish_rx_errors(const struct rx_counts *counts, size_t bytes, uint64_t gap_ticks,
                              unsigned pending) {
    unsigned dropped = counts->small + counts->medium + counts->large;
    if (!dropped) {
        g_rx_stats.errors += counts->errors;
        return;
    }
    pthread_mutex_lock(&g_drop_lock);
    g_rx_dropped += dropped;
    g_drops.small += counts->small;
    g_drops.medium += counts->medium;
    g_drops.large += counts->large;
    g_drops.marked[rx_size_bin(bytes)]++;
    if (!pending) g_drops.empty++;
    if (!g_drops.batches || pending < g_drops.min_pending) g_drops.min_pending = pending;
    g_drops.batches++;
    if (g_previous_rx.bytes && g_previous_rx.gap_ticks && gap_ticks) {
        g_drops.pairs++;
        g_drops.clean_sum.bytes += g_previous_rx.bytes;
        g_drops.clean_sum.gap_ticks += g_previous_rx.gap_ticks;
        g_drops.drop_sum.bytes += bytes;
        g_drops.drop_sum.gap_ticks += gap_ticks;
    }
    if (bytes > g_drops.max_usb_bytes) g_drops.max_usb_bytes = bytes;
    if (gap_ticks > g_drops.max_gap_ticks) g_drops.max_gap_ticks = gap_ticks;
    g_rx_stats.errors += counts->errors;
    pthread_mutex_unlock(&g_drop_lock);
}

// Count a delivery only when the complete write is confirmed. A short or
// failed batch may have reached the interface in part. Do not replay it.
static int inject_rx(const uint8_t *data, size_t length, size_t frames, struct rx_counts *counts) {
    ssize_t sent;
    do {
        counts->writes++;
        sent = write(g_bpf_fd, data, length);
    } while (!g_bpf_batch && sent < 0 && errno == EINTR);
    if (sent == (ssize_t)length) {
        counts->packets += frames;
        return 0;
    }
    counts->errors += frames;
    if (sent < 0 && (errno == EAGAIN || errno == ENOBUFS)) {
        g_rx_bpf_busy += frames;
        return 0;
    }
    g_rx_bpf_error += frames;
    if (sent < 0) perror("[-] Inject Ethernet frame");
    if (g_bpf_batch) {
        g_bpf_batch_failed = true;
        return -1;
    }
    return sent < 0 ? -1 : 0;
}

_Static_assert(BPF_WORDALIGN(sizeof(struct bpf_hdr) + MAX_FRAME_SIZE) <= BPF_RX_BATCH_SIZE,
               "BPF batch must fit one maximum-size frame");

struct rx_batch {
    size_t length, frames;
    uint8_t data[BPF_RX_BATCH_SIZE];
};

static int flush_rx_batch(struct rx_batch *batch, struct rx_counts *counts) {
    if (!batch->frames) return 0;
    int rc = inject_rx(batch->data, batch->length, batch->frames, counts);
    batch->length = batch->frames = 0;
    return rc;
}

static int deliver_rx_frame(struct rx_batch *batch, struct rx_counts *counts,
                            const uint8_t *frame, size_t length) {
    if (!g_bpf_batch) return inject_rx(frame, length, 1, counts);
    size_t span = BPF_WORDALIGN(sizeof(struct bpf_hdr) + length);
    if (batch->length + span > sizeof(batch->data) && flush_rx_batch(batch, counts) != 0)
        return -1;

    struct bpf_hdr header;
    memset(&header, 0, sizeof(header));
    header.bh_hdrlen = sizeof(header);
    header.bh_caplen = header.bh_datalen = (bpf_u_int32)length;
    uint8_t *dest = batch->data + batch->length;
    memcpy(dest, &header, sizeof(header));
    // Clear the final aligned word. The payload restores all overlapping bytes.
    memset(dest + span - BPF_ALIGNMENT, 0, BPF_ALIGNMENT);
    memcpy(dest + sizeof(header), frame, length);
    batch->length += span;
    batch->frames++;
    return 0;
}

static uint32_t read_le32(const uint8_t *data) {
    uint32_t value;
    memcpy(&value, data, sizeof(value));
    return OSSwapLittleToHostInt32(value);
}

// Only RX advances the evidence. The owner may concurrently finish the
// probe, so a late completion must never switch a published link back.
static void probe_sample(enum rx_probe probe, bool valid) {
    if (probe == PROBE_IDLE || (probe == PROBE_INVALID && valid))
        atomic_compare_exchange_strong(&g_rx_probe, &probe, valid ? PROBE_VALID : PROBE_INVALID);
}

static int rx_format_error(const char *field, size_t length) {
    fprintf(stderr, "[RX-FORMAT] invalid=%s length=%zu\n", field, length);
    return -1;
}

static int forward_rx_packets(const uint8_t *data, size_t length, uint64_t gap_ticks, unsigned pending) {
    if (length < 4) {
        g_previous_rx.bytes = 0;
        return length ? rx_format_error("trailer", length) : 0;
    }
    uint32_t trailer = read_le32(data + length - 4);
    size_t count = trailer & 0xffff, headers = trailer >> 16, offset = 0;
    if (!count || headers + count * 4 > length - 4) {
        g_previous_rx.bytes = 0;
        return rx_format_error("table", length);
    }

    // Publish once per USB transfer, including frames delivered before a malformed tail.
    struct rx_counts counts = {0};
    enum rx_probe probe = atomic_load_explicit(&g_rx_probe, memory_order_relaxed);
    struct rx_batch batch;
    batch.length = batch.frames = 0;
    int result = 0;
    for (size_t i = 0; i < count; i++) {
        uint32_t meta = read_le32(data + headers + i * 4);
        size_t packet_length = (meta >> 16) & 0x1fff;
        if (!packet_length) continue; // Alignment-only descriptor.
        size_t padded = (packet_length + 7) & ~(size_t)7;
        if (offset + padded > headers) { result = rx_format_error("offset", length); break; }
        const uint8_t *frame = data + offset + 2;
        offset += padded;
        if (probe != PROBE_OFF) {
            if (!(meta & 0xa0000000) && packet_length >= 16 && packet_length <= MAX_FRAME_SIZE + 2)
                counts.packets++;
            continue;
        }
        if (meta & 0x20000000) {
            g_rx_crc++;
        } else if (meta & 0x80000000) {
            // Exclude the two-byte IP alignment prefix from Ethernet lengths.
            if (packet_length <= 66) counts.small++;
            else if (packet_length <= 514) counts.medium++;
            else counts.large++;
        } else if (packet_length < 16 || packet_length > MAX_FRAME_SIZE + 2) {
            g_rx_bad_length++;
        } else {
            if (deliver_rx_frame(&batch, &counts, frame, packet_length - 2) != 0) {
                result = -1;
                break;
            }
            continue;
        }
        counts.errors++;
    }
    if (probe != PROBE_OFF) {
        // A quiet-link timeout can publish concurrently. Never turn probing
        // back on or forward part of a transfer received during the check.
        if (!result) probe_sample(probe, counts.packets != 0);
        g_previous_rx.bytes = 0;
        return result;
    }
    // Deliver a valid prefix even when a later descriptor overlaps its table.
    if (flush_rx_batch(&batch, &counts) != 0) result = -1;
    if (counts.packets) atomic_fetch_add_explicit(&g_rx_stats.packets, counts.packets, memory_order_relaxed);
    if (counts.errors) publish_rx_errors(&counts, length, gap_ticks, pending);
    else if (!result && counts.packets)
        atomic_fetch_add_explicit(&g_clean_rx[pending][rx_size_bin(length)], 1, memory_order_relaxed);
    g_previous_rx = (struct rx_sample){
        .bytes = (!result && counts.packets && !counts.errors) ? length : 0,
        .gap_ticks = gap_ticks,
    };
    if (counts.writes) atomic_fetch_add_explicit(&g_rx_stats.writes, counts.writes, memory_order_relaxed);
    return result;
}

static int next_bpf_frame(const uint8_t *data, size_t length, const uint8_t **frame,
                          size_t *frame_length, size_t *consumed) {
    size_t minimum_header = offsetof(struct bpf_hdr, bh_hdrlen) + sizeof(((struct bpf_hdr *)0)->bh_hdrlen);
    if (length < minimum_header) return -1;
    struct bpf_hdr header = {0};
    memcpy(&header, data, minimum_header);
    if (header.bh_hdrlen < minimum_header || header.bh_hdrlen > length ||
        header.bh_caplen > length - header.bh_hdrlen || header.bh_caplen != header.bh_datalen) return -1;
    size_t record_length = header.bh_hdrlen + header.bh_caplen;
    *consumed = BPF_WORDALIGN(record_length);
    if (*consumed > length) *consumed = record_length;
    *frame = data + header.bh_hdrlen;
    *frame_length = header.bh_caplen;
    return 0;
}

// Only the RX worker runs this interface's event source. A slot remains owned by
// IOKit until its callback, even after AbortPipe. Consume in submission order.
struct rx_slot {
    bool pending;
    IOReturn status;
    size_t length;
    uint64_t gap_ticks, completed_ticks;
    unsigned pending_after;
};

// Keep callback metadata outside the page-aligned USB buffers. The storage
// must survive an unreturned request even after the worker stops.
_Alignas(USB_BUFFER_ALIGNMENT) static uint8_t g_rx_data[USB_RX_DEPTH][USB_RX_BUF_SIZE];

// Only the RX run loop accesses this clock. Completions can arrive out of
// order, so carry the callback gap with the slot until its frames are parsed.
static uint64_t g_last_rx_ticks;
// Successful submissions without a dispatched callback. Like the slots,
// this counter belongs exclusively to the RX run loop, including drain.
static unsigned g_rx_outstanding;
// A later read may fail while the head is still owned by IOKit. Only this
// run loop writes or reads the pointer. Payloads always retire in order.
static struct rx_slot *g_failed_rx;

static void rx_complete(void *context, IOReturn status, void *count) {
    struct rx_slot *slot = context;
    slot->pending_after = --g_rx_outstanding;
    slot->length = (uintptr_t)count;
    slot->status = status;
    if (status != kIOReturnSuccess) {
        if (status != kIOReturnTimeout && status != kIOUSBTransactionTimeout) g_failed_rx = slot;
    } else if (slot->length) {
        uint64_t now = mach_absolute_time();
        slot->completed_ticks = now;
        slot->gap_ticks = g_last_rx_ticks ? now - g_last_rx_ticks : 0;
        g_last_rx_ticks = now;
    }
    slot->pending = false;
}

static void rx_usb_failure(const char *operation, IOReturn status) {
    char at[32];
    log_timestamp(at);
    fprintf(stderr, "[-] USB RX %s failed: 0x%08x at=%s\n", operation, status, at);
    g_rx_usb_error++;
    g_rx_stats.errors++;
    g_session_active = false;
}

// Owned by the RX worker for one USB session. Only sample time and progress
// on a fault. A successful submission alone is not evidence of forward progress.
struct rx_recovery {
    uint64_t started_ns, packets;
    IOReturn fault;
};

static bool rx_can_retry(const struct rx_recovery *retry, uint64_t now, uint64_t packets) {
    return !retry->started_ns ||
           (now - retry->started_ns >= 5000000000ULL && packets != retry->packets);
}

static bool rx_live(void) {
    return g_running && g_session_active && g_link_ready;
}

static void rx_transfer_error(struct rx_recovery *retry, const char *operation,
                              IOReturn status, size_t length) {
    if (!rx_live()) return;
    if (g_rx_probe == PROBE_OFF && !length &&
        (status == kIOReturnNotResponding || status == kIOUSBPipeStalled)) {
        uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        uint64_t packets = g_rx_stats.packets;
        if (rx_can_retry(retry, now, packets)) {
            *retry = (struct rx_recovery){now, packets, status};
            char at[32];
            log_timestamp(at);
            fprintf(stderr, "[RX-RECOVERY] begin=%s status=0x%08x at=%s\n", operation, status, at);
            return;
        }
    }
    rx_usb_failure(operation, status);
}

static bool submit_rx(struct rx_slot *slots, size_t index, struct rx_recovery *retry) {
    struct rx_slot *slot = &slots[index];
    if (!g_session_active || !g_link_ready) return false;
    // Allow idle reads to remain queued. Link loss and shutdown explicitly abort them.
    IOReturn kr = (*g_intf)->ReadPipeAsyncTO(g_intf, g_bulk_in, g_rx_data[index], USB_RX_BUF_SIZE,
                                             0, 0, rx_complete, slot);
    if (kr != kIOReturnSuccess) {
        // This slot was already consumed and no callback will replace it.
        *slot = (struct rx_slot){0};
        rx_transfer_error(retry, "submit", kr, 0);
        return false;
    }
    slot->pending = true;
    g_rx_outstanding++;
    return true;
}

// The RX run loop owns both references. Serialize notification with removal.
// A signalled source stays ready even if a link change precedes the next wait.
static pthread_mutex_t g_rx_notify_lock = PTHREAD_MUTEX_INITIALIZER;
static CFRunLoopRef g_rx_loop;
static CFRunLoopSourceRef g_rx_control;

static void rx_control_event(void *unused) { (void)unused; }

static void notify_rx_worker(void) {
    pthread_mutex_lock(&g_rx_notify_lock);
    if (g_rx_control) {
        CFRunLoopSourceSignal(g_rx_control);
        CFRunLoopWakeUp(g_rx_loop);
    }
    pthread_mutex_unlock(&g_rx_notify_lock);
}

static void receive_link(struct rx_slot *slots, struct rx_recovery *retry) {
    bool rearming = retry->fault != kIOReturnSuccess;
    retry->fault = kIOReturnSuccess;
    g_last_rx_ticks = 0;
    g_rx_outstanding = 0;
    g_previous_rx.bytes = 0;
    g_failed_rx = NULL;
    memset(slots, 0, sizeof(*slots) * USB_RX_DEPTH);
    for (size_t i = 0; i < USB_RX_DEPTH; i++) {
        if (!g_running || !submit_rx(slots, i, retry)) return;
    }
    if (g_rx_probe == PROBE_ARMING) g_rx_probe = PROBE_IDLE;
    if (rearming && rx_live()) {
        uint64_t elapsed = clock_gettime_nsec_np(CLOCK_MONOTONIC) - retry->started_ns;
        fprintf(stderr, "[RX-RECOVERY] rearmed=%u elapsed-us=%llu\n", USB_RX_DEPTH, elapsed / 1000);
    }
    // Use a period coprime to each supported depth to rotate across slots.
    unsigned until_sample = 0;
    size_t head = 0;
    while (g_session_active && g_link_ready) {
        struct rx_slot *slot = &slots[head];
        if (slot->pending) {
            if (g_failed_rx) {
                rx_transfer_error(retry, "completion", g_failed_rx->status, g_failed_rx->length);
                return;
            }
            // USB completions and the control source both wake this wait. Avoid
            // arming a fresh timeout timer on every bulk read. Drain stays bounded.
            if (CFRunLoopRunInMode(kCFRunLoopDefaultMode, DBL_MAX, true) == kCFRunLoopRunFinished) {
                rx_usb_failure("event source", kIOReturnNotReady);
                return;
            }
            continue;
        }
        bool sample = false;
        uint64_t start = 0, processed = 0;
        if (slot->status == kIOReturnSuccess) {
            if (slot->length) {
                sample = until_sample == 0;
                until_sample = sample ? RX_SAMPLE_PERIOD - 1 : until_sample - 1;
                if (sample) start = mach_absolute_time();
            }
            if (slot->length > USB_RX_BUF_SIZE ||
                forward_rx_packets(g_rx_data[head], slot->length, slot->gap_ticks, slot->pending_after) != 0) {
                fprintf(stderr, "[-] RX forwarding failed: length=%zu\n", slot->length);
                g_rx_forward_error++;
                g_rx_stats.errors++;
                g_session_active = false;
                return;
            }
            if (sample) processed = mach_absolute_time();
        } else if (slot->status == kIOReturnTimeout || slot->status == kIOUSBTransactionTimeout) {
            probe_sample(g_rx_probe, false);
            g_previous_rx.bytes = 0;
        } else {
            rx_transfer_error(retry, "completion", slot->status, slot->length);
            return;
        }
        if (!submit_rx(slots, head, retry)) return;
        if (sample) record_rx_timing(processed - start, mach_absolute_time() - slot->completed_ticks);
        head = (head + 1) % USB_RX_DEPTH;
    }
}

static bool rx_pending(const struct rx_slot *slots) {
    for (size_t i = 0; i < USB_RX_DEPTH; i++) {
        if (slots[i].pending) return true;
    }
    return false;
}

static bool drain_rx(struct rx_slot *slots, IOReturn *abort_status) {
    if (!rx_pending(slots)) return true;
    IOReturn kr = (*g_intf)->AbortPipe(g_intf, g_bulk_in);
    *abort_status = kr;
    if (kr != kIOReturnSuccess) fprintf(stderr, "[-] Abort USB RX: 0x%08x\n", kr);
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    while (rx_pending(slots)) {
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC) - start >= 2000000000ULL ||
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, true) == kCFRunLoopRunFinished) {
            rx_usb_failure("drain", kIOReturnTimeout);
            return false;
        }
    }
    return true;
}

// All old callbacks have returned. Never replay a later buffer across the
// failed head, and never clear a healthy endpoint just for a transaction error.
static bool recover_rx_pipe(const struct rx_slot *slots, IOReturn fault, IOReturn abort_status) {
    bool stalled = fault == kIOUSBPipeStalled;
    size_t discarded = 0;
    IOReturn error = abort_status;
    for (size_t i = 0; i < USB_RX_DEPTH; i++) {
        IOReturn status = slots[i].status;
        if (status == kIOReturnSuccess) {
            discarded += slots[i].length;
        } else if (status == kIOUSBPipeStalled || status == kIOReturnNotResponding) {
            if (slots[i].length) error = status;
            if (status == kIOUSBPipeStalled) stalled = true;
        } else if (status != kIOReturnAborted && status != kIOUSBTransactionReturned &&
                   status != kIOReturnTimeout && status != kIOUSBTransactionTimeout) {
            error = status;
        }
    }
    fprintf(stderr, "[RX-RECOVERY] discarded-usb-bytes=%zu\n", discarded);
    if (!rx_live()) return false;
    if (error != kIOReturnSuccess) {
        rx_usb_failure("recovery drain", error);
        return false;
    }
    IOReturn kr = (*g_intf)->GetPipeStatus(g_intf, g_bulk_in);
    if (!rx_live()) return false;
    if (kr == kIOUSBPipeStalled || (kr == kIOReturnSuccess && stalled)) {
        kr = (*g_intf)->ClearPipeStallBothEnds(g_intf, g_bulk_in);
        if (!rx_live()) return false;
        if (kr == kIOReturnSuccess) kr = (*g_intf)->GetPipeStatus(g_intf, g_bulk_in);
        if (!rx_live()) return false;
    }
    if (kr != kIOReturnSuccess) {
        rx_usb_failure("pipe recovery", kr);
        return false;
    }
    return rx_live();
}

static void *rx_worker_thread(void *arg) {
    (void)arg;
    // One worker at a time. Keep callback storage valid until process exit if
    // a detached device fails to return a request. Main must not open another session then.
    static struct rx_slot slots[USB_RX_DEPTH];
    CFRunLoopSourceRef source = NULL;
    IOReturn kr = (*g_intf)->CreateInterfaceAsyncEventSource(g_intf, &source);
    if (kr != kIOReturnSuccess || !source) {
        rx_usb_failure("setup", kr);
        return NULL;
    }
    CFRunLoopSourceContext context = {.perform = rx_control_event};
    CFRunLoopSourceRef control = CFRunLoopSourceCreate(NULL, 0, &context);
    if (!control) {
        CFRelease(source);
        rx_usb_failure("control source", kIOReturnNoResources);
        return NULL;
    }
    CFRunLoopRef loop = CFRunLoopGetCurrent();
    CFRunLoopAddSource(loop, source, kCFRunLoopDefaultMode);
    CFRunLoopAddSource(loop, control, kCFRunLoopDefaultMode);
    pthread_mutex_lock(&g_rx_notify_lock);
    g_rx_loop = loop;
    g_rx_control = control;
    pthread_mutex_unlock(&g_rx_notify_lock);
    struct rx_recovery retry = {0};
    bool drained = true;
    while (g_running && g_session_active) {
        if (!g_link_ready) {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 10.0, true);
            continue;
        }
        g_rx_busy = true;
        // Keep busy published across drain, pipe repair and resubmission.
        // A link transition must wait for the old queue to relinquish its slots.
        retry.fault = kIOReturnSuccess;
        IOReturn abort_status;
        do {
            receive_link(slots, &retry);
            abort_status = kIOReturnSuccess;
            drained = drain_rx(slots, &abort_status);
        } while (drained && retry.fault != kIOReturnSuccess &&
                 recover_rx_pipe(slots, retry.fault, abort_status));
        g_rx_busy = false;
        if (!drained) break;
    }
    pthread_mutex_lock(&g_rx_notify_lock);
    g_rx_control = NULL;
    g_rx_loop = NULL;
    pthread_mutex_unlock(&g_rx_notify_lock);
    CFRunLoopRemoveSource(loop, control, kCFRunLoopDefaultMode);
    CFRelease(control);
    CFRunLoopRemoveSource(loop, source, kCFRunLoopDefaultMode);
    CFRelease(source);
    return drained ? NULL : slots;
}

// Stop accepting frames before waiting for an in-flight USB write. On resume,
// no BPF read can straddle the queue flush and the new link becoming ready.
static int set_link_ready(bool ready) {
    if (!ready) g_link_ready = false;
    pthread_mutex_lock(&g_tx_lock);
    int rc = ready ? ioctl(g_bpf_fd, BIOCFLUSH, NULL) : 0;
    if (ready && rc == 0) g_link_ready = true;
    pthread_mutex_unlock(&g_tx_lock);
    if (rc == 0) notify_rx_worker();
    return rc;
}

struct tx_batch {
    uint8_t data[USB_TX_BATCH_SIZE];
    size_t length, frames;
    bool dhcp;
};

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

// Observe only untagged IPv4 acquisition broadcasts. Never use an ordinary
// unicast renewal, DHCPINFORM, or a fragment as grounds for dropping the link.
static bool dhcp_acquisition(const uint8_t *frame, size_t length) {
    enum { ETHER = 14, UDP = 8, COOKIE = offsetof(struct bootp, bp_vend) };
    if (length < ETHER + 20 + UDP + COOKIE + 4 || memcmp(frame, "\xff\xff\xff\xff\xff\xff", 6) ||
        read_be16(frame + 12) != 0x0800) return false;
    const uint8_t *ip = frame + ETHER;
    size_t ihl = (ip[0] & 15) * 4, total = read_be16(ip + 2);
    if (ip[0] >> 4 != 4 || ihl < 20 || total > length - ETHER || total < ihl + UDP + COOKIE + 4 ||
        ip[9] != IPPROTO_UDP || (read_be16(ip + 6) & (IP_MF | IP_OFFMASK)) ||
        memcmp(ip + 12, "\0\0\0\0\xff\xff\xff\xff", 8)) return false;
    const uint8_t *udp = ip + ihl;
    if (read_be16(udp) != IPPORT_BOOTPC || read_be16(udp + 2) != IPPORT_BOOTPS ||
        read_be16(udp + 4) != total - ihl) return false;
    const uint8_t *bootp = udp + UDP;
    if (bootp[0] != BOOTREQUEST || memcmp(bootp + COOKIE, "\x63\x82\x53\x63", 4)) return false;

    // DHCP option 53 identifies DISCOVER (1) or REQUEST (3). Bound each
    // option by the datagram, excluding any Ethernet padding.
    const uint8_t *end = ip + total;
    for (const uint8_t *p = bootp + COOKIE + 4; p < end;) {
        uint8_t code = *p++;
        if (!code) continue;
        if (code == 255 || p == end) break;
        uint8_t n = *p++;
        if (n > end - p) return false;
        if (code == 53) return n == 1 && (*p == 1 || *p == 3);
        p += n;
    }
    return false;
}

// A failed bulk write may already have sent part of the buffer. Never replay it.
static bool flush_tx_batch(struct tx_batch *batch) {
    if (!batch->frames) return true;
    if (!g_session_active || !g_link_ready) return false;
    atomic_fetch_add_explicit(&g_tx_stats.writes, 1, memory_order_relaxed);
    IOReturn kr = (*g_intf)->WritePipeTO(g_intf, g_bulk_out, batch->data, (UInt32)batch->length, 100, 500);
    if (kr != kIOReturnSuccess) {
        if (g_session_active && g_link_ready) {
            char at[32];
            log_timestamp(at);
            fprintf(stderr, "[-] USB TX failed: 0x%08x (%zu frames); restarting session at=%s\n",
                    kr, batch->frames, at);
            g_tx_stats.errors++;
            g_session_active = false;
        }
        return false;
    }
    atomic_fetch_add_explicit(&g_tx_stats.packets, batch->frames, memory_order_relaxed);
    if (batch->dhcp) atomic_fetch_add_explicit(&g_dhcp_batches, 1, memory_order_relaxed);
    batch->dhcp = false;
    batch->length = batch->frames = 0;
    return true;
}

// AX88179 uses 4-byte aligned records. Keep exact USB packet boundaries on the
// tested single-frame padding path. Never wait for another BPF read to fill a batch.
static void transmit_bpf_records(const uint8_t *data, size_t length, struct tx_batch *batch) {
    batch->length = batch->frames = 0;
    batch->dhcp = false;
    size_t offset = 0;
    while (offset < length && g_session_active && g_link_ready) {
        const uint8_t *frame;
        size_t frame_length, consumed;
        if (next_bpf_frame(data + offset, length - offset, &frame, &frame_length, &consumed) != 0) {
            fprintf(stderr, "[-] Invalid or truncated BPF record\n");
            g_tx_stats.errors++;
            break;
        }
        offset += consumed;
        if (frame_length < 14 || frame_length > MAX_FRAME_SIZE || !g_max_packet) {
            g_tx_stats.errors++;
            continue;
        }
        size_t payload = frame_length < 60 ? 60 : frame_length;
        size_t record = payload + 8;
        size_t aligned = (record + 3) & ~(size_t)3;
        bool standalone = record % g_max_packet == 0;
        size_t start = (batch->length + 3) & ~(size_t)3;
        if (batch->frames && (standalone || start + aligned > sizeof(batch->data) ||
                              (start + aligned) % g_max_packet == 0)) {
            if (!flush_tx_batch(batch)) return;
            start = 0;
        }
        if (frame[0] == 0xff && dhcp_acquisition(frame, frame_length)) batch->dhcp = true;
        uint8_t *dest = batch->data + start;
        uint32_t header[2] = {OSSwapHostToLittleInt32((uint32_t)payload),
                              OSSwapHostToLittleInt32(standalone ? 0x80008000 : 0)};
        memcpy(dest, header, sizeof(header));
        size_t span = standalone ? record + 1 : aligned;
        // Clear up to three alignment bytes or the USB short-packet byte.
        // The payload copy restores any overlapping bytes of the last word.
        if (frame_length < 60) memset(dest + 8 + frame_length, 0, span - 8 - frame_length);
        else if (span > record) memset(dest + span - 4, 0, 4);
        // Fixed-size copies inline for short frames. Both stay inside the
        // payload and write identical bytes where their destinations overlap.
        if (frame_length >= 60 && frame_length <= 80) {
            memcpy(dest + 8, frame, 48);
            memcpy(dest + 8 + frame_length - 32, frame + frame_length - 32, 32);
        } else {
            memcpy(dest + 8, frame, frame_length);
        }
        // Only a multi-frame transfer includes trailing alignment.
        batch->length = batch->frames ? start + aligned : record + standalone;
        batch->frames++;
        if (standalone && !flush_tx_batch(batch)) return;
    }
    flush_tx_batch(batch);
}

static void *tx_worker_thread(void *arg) {
    // The session owner closes the write end on shutdown, then joins before closing the reader.
    struct pollfd fds[] = {{.fd = g_bpf_fd, .events = POLLIN}, {.fd = *(int *)arg, .events = POLLIN}};
    _Alignas(USB_BUFFER_ALIGNMENT) struct tx_batch batch;
    uint64_t reads = 0, waits = 0;
    uint8_t *buffer = malloc(g_bpf_buf_size);
    if (!buffer) {
        perror("[-] Allocate TX buffer");
        g_session_active = false;
        return NULL;
    }
    while (g_session_active) {
        // BPF is nonblocking. Drain queued records without polling between successful reads.
        pthread_mutex_lock(&g_tx_lock);
        ssize_t length = read(g_bpf_fd, buffer, g_bpf_buf_size);
        reads++;
        if (length > 0 && g_rx_probe == PROBE_OFF) transmit_bpf_records(buffer, (size_t)length, &batch);
        pthread_mutex_unlock(&g_tx_lock);
        if (!g_session_active) break;
        if (length > 0 || (length < 0 && errno == EINTR)) continue;
        if (length < 0 && errno == EAGAIN) {
            waits++;
            int ready = poll(fds, 2, -1);
            if (ready < 0 && errno == EINTR) continue;
            if (ready < 0) {
                perror("[-] BPF poll");
                g_session_active = false;
                break;
            }
            if (fds[1].revents || !g_session_active) break;
            if (fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                fprintf(stderr, "[-] BPF unavailable: 0x%x\n", fds[0].revents);
                g_session_active = false;
                break;
            }
            continue;
        }
        if (length < 0) perror("[-] BPF read");
        else fprintf(stderr, "[-] BPF reached EOF\n");
        g_session_active = false;
        break;
    }
    free(buffer);
    printf("[SESSION] BPF-reads=%llu BPF-empty-polls=%llu\n",
           (unsigned long long)reads, (unsigned long long)waits);
    return NULL;
}

static void finish_notifications(void *context) { (void)context; }

static void drain_iterator(io_iterator_t iterator) {
    io_service_t service;
    while ((service = IOIteratorNext(iterator))) IOObjectRelease(service);
}

static void usb_device_added(void *refcon, io_iterator_t iterator) {
    (void)refcon;
    drain_iterator(iterator);
    if (g_wakeup_fd[1] >= 0) {
        ssize_t unused = write(g_wakeup_fd[1], "", 1);
        (void)unused;
    }
}

static void drain_wakeup(void) {
    if (g_wakeup_fd[0] < 0) return;
    char buf[32];
    while (read(g_wakeup_fd[0], buf, sizeof(buf)) > 0) {}
}

static void wait_wakeup(int timeout_ms) {
    if (!g_running) return;
    if (g_wakeup_fd[0] < 0) {
        if (timeout_ms > 0) usleep((useconds_t)timeout_ms * 1000);
        return;
    }
    struct pollfd pfd = { .fd = g_wakeup_fd[0], .events = POLLIN };
    if (poll(&pfd, 1, timeout_ms) > 0) drain_wakeup();
}

// Only the first attempt and the steady one-second retries may request
// exclusive access. Fast probes just check whether the other client let go.
struct open_retry {
    unsigned step;
    bool probe;
};

static int open_retry_delay(struct open_retry *retry, IOReturn error, bool hotplug) {
    static const int delays[] = {50, 100, 200, 500};
    if (error != kIOReturnExclusiveAccess) {
        *retry = (struct open_retry){0};
        return error == kIOReturnSuccess && hotplug ? -1 : 1000;
    }
    retry->probe = retry->step < sizeof(delays) / sizeof(delays[0]);
    return retry->probe ? delays[retry->step++] : 1000;
}

// Main thread only. Opening the same device again is not evidence of recovery.
struct session_retry {
    uint64_t registry_id, deadline;
    unsigned step;
    bool dhcp_retried;
};

// Hotplug notifications match by VID/PID. An unrelated notification must
// not authorize an early PHY reset on the same (or unidentified) adapter.
static int session_device(struct session_retry *retry, uint64_t id, uint64_t now) {
    if (id && retry->registry_id && retry->registry_id != id) *retry = (struct session_retry){0};
    if (id) retry->registry_id = id;
    if (now >= retry->deadline) return 0;
    return (int)((retry->deadline - now + 999999ULL) / 1000000ULL);
}

static int session_retry_delay(struct session_retry *retry, bool rx_failed, uint64_t now) {
    static const int delays[] = {1000, 5000, 15000, 60000};
    if (rx_failed && retry->step < sizeof(delays) / sizeof(delays[0])) retry->step++;
    int delay = retry->step ? delays[retry->step - 1] : 1000;
    retry->deadline = retry->step ? now + delay * 1000000ULL : 0;
    return delay;
}

static bool session_stable(struct session_retry *retry, uint64_t elapsed_ns, uint64_t baseline, uint64_t packets) {
    if (!retry->step || elapsed_ns < 60000000000ULL || packets == baseline) return false;
    retry->step = 0;
    retry->dhcp_retried = false;
    return true;
}

// The session owner samples successful USB writes and delivered frames on
// existing PHY polls. This also works when two wakes share kern.waketime.
struct dhcp_watch {
    uint64_t packets, batches, attempts[3];
    unsigned observations;
};

static bool retry_dhcp_stall(struct session_retry *retry, struct dhcp_watch *watch, uint64_t now) {
    if (retry->dhcp_retried || !rx_live()) return false;
    uint64_t batches = g_dhcp_batches, packets = g_rx_stats.packets;
    if (packets != watch->packets) {
        *watch = (struct dhcp_watch){.packets = packets, .batches = batches};
        return false;
    }
    uint64_t *times = watch->attempts;
    // Once three polls span 15s, allow 3s for a reply even if the oldest
    // sample expires during that grace period. More TX cannot extend it.
    if (watch->observations < 3 || times[2] - times[0] < 15000000000ULL) {
        while (watch->observations && now - times[0] > 60000000000ULL) {
            watch->observations--;
            memmove(times, times + 1, watch->observations * sizeof(*times));
        }
        if (batches != watch->batches) {
            watch->batches = batches;
            // Until the span is met, retain the earliest observation and
            // the two newest. If the first expires, only two more are needed.
            if (watch->observations == 3) {
                times[1] = times[2];
                watch->observations--;
            }
            times[watch->observations++] = now;
        }
        return false;
    }
    if (now - times[2] < 3000000000ULL) return false;
    // Recheck before committing to teardown. A silent DHCP server alone must
    // not keep a device bouncing across sessions.
    if (batches != g_dhcp_batches || packets != g_rx_stats.packets || !rx_live()) return false;
    retry->dhcp_retried = true;
    return true;
}

// No timer on the normal path. Count from the first PHY poll that observed
// all reads armed. An idle LAN may need our own DHCP request to elicit traffic.
enum probe_action { PROBE_WAIT, PROBE_PUBLISH, PROBE_RETRY };
static enum probe_action probe_decision(enum rx_probe probe, uint64_t now, uint64_t *since) {
    if (probe == PROBE_OFF) return PROBE_PUBLISH;
    if (probe == PROBE_ARMING) return PROBE_WAIT;
    if (!*since) *since = now;
    if (now - *since < (probe == PROBE_VALID ? 5000000000ULL : 10000000000ULL)) return PROBE_WAIT;
    return probe == PROBE_INVALID ? PROBE_RETRY : PROBE_PUBLISH;
}

// On failure after pairing, keep *peered set so end_session immediately
// unpairs and checks cleanup. Do not open the gate while ifconfig runs.
static bool publish_link(bool *peered, enum rx_probe *probe) {
    bool checking = *probe != PROBE_OFF;
    if (!checking) {
        *peered = rx_live() && run_ifconfig("feth0", "peer", "feth1") == 0;
        return *peered && rx_live();
    }
    pthread_mutex_lock(&g_tx_lock);
    bool published = false;
    if (ioctl(g_bpf_fd, BIOCFLUSH, NULL) == 0 && rx_live() && g_rx_probe != PROBE_INVALID &&
        run_ifconfig("feth0", "peer", "feth1") == 0) {
        *peered = true;
        if (rx_live()) {
            // A frame may arrive during ifconfig. Atomically release a
            // still-idle LAN. VALID is terminal for the RX worker.
            *probe = PROBE_IDLE;
            published = atomic_compare_exchange_strong(&g_rx_probe, probe, PROBE_OFF);
            if (!published && *probe == PROBE_VALID) {
                g_rx_probe = PROBE_OFF;
                published = true;
            }
        }
    }
    pthread_mutex_unlock(&g_tx_lock);
    return published && rx_live();
}

static IOUSBInterfaceInterface550 **claim_interface(void) {
    IOUSBFindInterfaceRequest request = { 0xff, 0xff, 0, 0 };
    io_iterator_t iterator;
    if ((*g_dev)->CreateInterfaceIterator(g_dev, &request, &iterator) != KERN_SUCCESS) return NULL;
    IOUSBInterfaceInterface550 **interface = NULL;
    io_service_t service;
    while ((service = IOIteratorNext(iterator))) {
        IOCFPlugInInterface **plugin = NULL;
        SInt32 score;
        IOReturn kr = IOCreatePlugInInterfaceForService(service, kIOUSBInterfaceUserClientTypeID,
                                                       kIOCFPlugInInterfaceID, &plugin, &score);
        IOObjectRelease(service);
        if (kr != KERN_SUCCESS || !plugin) continue;
        HRESULT result = (*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID550), (LPVOID *)&interface);
        (*plugin)->Release(plugin);
        if (result != S_OK || !interface) continue;
        if ((*interface)->USBInterfaceOpen(interface) == KERN_SUCCESS) {
            UInt8 endpoints = 0;
            g_bulk_in = g_bulk_out = 0;
            g_max_packet = 0;
            if ((*interface)->GetNumEndpoints(interface, &endpoints) == KERN_SUCCESS) {
                for (UInt8 pipe = 1; pipe <= endpoints; pipe++) {
                    UInt8 direction, number, type, interval;
                    UInt16 max_packet;
                    if ((*interface)->GetPipeProperties(interface, pipe, &direction, &number, &type,
                                                       &max_packet, &interval) != KERN_SUCCESS || type != kUSBBulk) continue;
                    if (direction == kUSBIn) g_bulk_in = pipe;
                    if (direction == kUSBOut) {
                        UInt8 alternate;
                        IOUSBEndpointProperties properties = { .bVersion = kUSBEndpointPropertiesVersion3,
                            .bDirection = direction, .bEndpointNumber = number };
                        if ((*interface)->GetAlternateSetting(interface, &alternate) != KERN_SUCCESS) continue;
                        properties.bAlternateSetting = alternate;
                        // Pipe properties include USB 3 bursts; AX framing needs the base packet size.
                        if ((*interface)->GetEndpointPropertiesV3(interface, &properties) != KERN_SUCCESS) continue;
                        g_bulk_out = pipe;
                        g_max_packet = properties.wMaxPacketSize;
                    }
                }
            }
            if (g_bulk_in && g_bulk_out && g_max_packet) {
                (*interface)->ClearPipeStallBothEnds(interface, g_bulk_in);
                (*interface)->ClearPipeStallBothEnds(interface, g_bulk_out);
                break;
            }
            (*interface)->USBInterfaceClose(interface);
        }
        (*interface)->Release(interface);
        interface = NULL;
    }
    IOObjectRelease(iterator);
    return interface;
}

static uint16_t medium_for_link(uint16_t physr) {
    uint16_t mode = AX_MEDIUM_RECEIVE_EN;
    if ((physr & GMII_PHY_PHYSR_SMASK) == GMII_PHY_PHYSR_GIGA) mode |= AX_MEDIUM_GIGAMODE | AX_MEDIUM_EN_125MHZ;
    else if ((physr & GMII_PHY_PHYSR_SMASK) == GMII_PHY_PHYSR_100) mode |= AX_MEDIUM_PS;
    if (physr & GMII_PHY_PHYSR_FULL) mode |= AX_MEDIUM_FULL_DUPLEX | AX_MEDIUM_TXFLOW_CTRLEN | AX_MEDIUM_RXFLOW_CTRLEN;
    return mode;
}

static bool link_is_up(uint16_t bmsr, uint16_t physr) {
    return (bmsr & BMSR_LSTATUS) && (physr & GMII_PHY_PHYSR_LINK);
}

static bool link_bounced(int previous_mode, uint16_t bmsr_latched) {
    return previous_mode > 0 && !(bmsr_latched & BMSR_LSTATUS);
}

// A wake can leave the PHY reporting the previous link even though the USB pipes are stale.
// A missing kernel timestamp leaves the existing PHY and USB error handling in charge.
static bool system_woke(struct timeval *previous) {
    struct timeval current;
    size_t size = sizeof(current);
    if (sysctlbyname("kern.waketime", &current, &size, NULL, 0) != 0 || size != sizeof(current))
        return false;
    bool changed = previous->tv_sec >= 0 && timercmp(previous, &current, !=);
    *previous = current;
    return changed;
}

static int program_link(uint16_t physr) {
    static const uint8_t queues[][5] = {
        {7, 0x4f, 0, 0x12, 0xff}, {7, 0x20, 3, 0x16, 0xff},
        {7, 0xae, 7, 0x18, 0xff}, {7, 0xcc, 0x4c, 0x18, 8}
    };
    uint8_t usb_status;
    if (ax_read_cmd(AX_ACCESS_MAC, PHYSICAL_LINK_STATUS, 1, 1, &usb_status) != 0) return -1;
    unsigned queue = 3;
    if ((physr & GMII_PHY_PHYSR_SMASK) == GMII_PHY_PHYSR_GIGA) {
        if (usb_status & AX_USB_SS) queue = 0;
        else if (usb_status & AX_USB_HS) queue = 1;
    } else if ((physr & GMII_PHY_PHYSR_SMASK) == GMII_PHY_PHYSR_100 && (usb_status & (AX_USB_SS | AX_USB_HS))) queue = 2;
    if (ax_write_cmd(AX_ACCESS_MAC, AX_RX_BULKIN_QCTRL, 5, 5, queues[queue]) != 0) return -1;
    printf("[USB] RX queue=%u status=0x%02x timer=%u size=%u ifg=%u bus=%s\n",
           queue, usb_status, queues[queue][1] | (queues[queue][2] << 8),
           queues[queue][3], queues[queue][4],
           usb_status & AX_USB_SS ? "SuperSpeed" : usb_status & AX_USB_HS ? "HighSpeed" : "other");
    return ax_write_word(AX_ACCESS_MAC, AX_MEDIUM_STATUS_MODE, 2, medium_for_link(physr));
}

static int initialize_device(uint8_t mac[6]) {
    UInt8 configuration;
    IOUSBConfigurationDescriptorPtr descriptor;
    if ((*g_dev)->GetConfigurationDescriptorPtr(g_dev, 0, &descriptor) != KERN_SUCCESS || !descriptor ||
        (*g_dev)->GetConfiguration(g_dev, &configuration) != KERN_SUCCESS) return -1;
    if (configuration != descriptor->bConfigurationValue &&
        (*g_dev)->SetConfiguration(g_dev, descriptor->bConfigurationValue) != KERN_SUCCESS) return -1;
    if (ax_write_word(AX_ACCESS_MAC, AX_RX_CTL, 2, 0) != 0 ||
        ax_write_word(AX_ACCESS_MAC, AX_PHYPWR_RSTCTL, 2, 0) != 0 ||
        ax_write_word(AX_ACCESS_MAC, AX_PHYPWR_RSTCTL, 2, AX_PHYPWR_RSTCTL_IPRL) != 0) return -1;
    usleep(500000);
    uint8_t clock = AX_CLK_SELECT_ACS | AX_CLK_SELECT_BCS;
    if (ax_write_cmd(AX_ACCESS_MAC, AX_CLK_SELECT, 1, 1, &clock) != 0) return -1;
    usleep(200000);
    if (ax_read_cmd(AX_ACCESS_MAC, AX_NODE_ID, 6, 6, mac) != 0) return -1;
    if ((mac[0] & 1) || !(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5])) {
        fprintf(stderr, "[-] Invalid factory MAC address\n");
        return -1;
    }
    uint8_t low = 0x34, high = 0x52, checksum = 0;
    if (ax_write_cmd(AX_ACCESS_MAC, AX_PAUSE_WATERLVL_LOW, 1, 1, &low) != 0 ||
        ax_write_cmd(AX_ACCESS_MAC, AX_PAUSE_WATERLVL_HIGH, 1, 1, &high) != 0 ||
        ax_write_cmd(AX_ACCESS_MAC, AX_RXCOE_CTL, 1, 1, &checksum) != 0 ||
        ax_write_cmd(AX_ACCESS_MAC, AX_TXCOE_CTL, 1, 1, &checksum) != 0 ||
        ax_write_word(AX_ACCESS_MAC, AX_MEDIUM_STATUS_MODE, 2, 0) != 0 ||
        ax_write_word(AX_ACCESS_MAC, AX_RX_CTL, 2, AX_RX_CTL_DROPCRCERR | AX_RX_CTL_IPE | AX_RX_CTL_START |
                       AX_RX_CTL_AP | AX_RX_CTL_AMALL | AX_RX_CTL_AB) != 0 ||
        ax_write_word(AX_ACCESS_PHY, AX88179_PHY_ID, MII_ADVERTISE, 0x05e1) != 0 ||
        ax_write_word(AX_ACCESS_PHY, AX88179_PHY_ID, MII_CTRL1000, 0x0200) != 0) return -1;
    uint16_t bmcr;
    if (ax_mdio_read(MII_BMCR, &bmcr) != 0) return -1;
    return ax_write_word(AX_ACCESS_PHY, AX88179_PHY_ID, MII_BMCR, bmcr | BMCR_ANENABLE | BMCR_ANRESTART);
}

#define AX_NETWORK_NAME CFSTR("AX88179 USB")
#define AX_LEGACY_NETWORK_NAME CFSTR("AX88179 USB (feth0)")

static SCNetworkServiceRef copy_feth_service(SCPreferencesRef prefs, SCNetworkSetRef set) {
    CFArrayRef services = set ? SCNetworkSetCopyServices(set) : SCNetworkServiceCopyAll(prefs);
    SCNetworkServiceRef found = NULL;
    if (services) {
        for (CFIndex i = 0; i < CFArrayGetCount(services); i++) {
            SCNetworkServiceRef service = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
            SCNetworkInterfaceRef interface = SCNetworkServiceGetInterface(service);
            CFStringRef name = interface ? SCNetworkInterfaceGetBSDName(interface) : NULL;
            if (name && CFEqual(name, CFSTR("feth0"))) { found = (SCNetworkServiceRef)CFRetain(service); break; }
        }
        CFRelease(services);
    }
    return found;
}

// The installer captures the ID before a change. Rollback may only toggle that same service.
static bool change_network_enabled(SCPreferencesRef prefs, SCNetworkServiceRef service, bool enabled,
                                   const char *rollback_id) {
    char id[128];
    CFStringRef service_id = SCNetworkServiceGetServiceID(service);
    if (!service_id || !CFStringGetCString(service_id, id, sizeof(id), kCFStringEncodingUTF8)) return false;
    if (rollback_id) {
        if (strcmp(id, rollback_id) != 0) {
            fprintf(stderr, "[-] Network service changed; refusing rollback.\n");
            return false;
        }
        if (SCNetworkServiceGetEnabled(service) == enabled) return true;
    } else if (printf("%s\n", id) < 0 || fflush(stdout) != 0) return false;
    return SCNetworkServiceSetEnabled(service, enabled) &&
           SCPreferencesCommitChanges(prefs) && SCPreferencesApplyChanges(prefs);
}

static int configure_network_service(int mode, const char *rollback_id) {
    bool install = mode > 0;
    SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR("AX88179 USB"), NULL);
    if (!prefs) return -1;
    if (!SCPreferencesLock(prefs, true)) {
        if (SCError() != kSCStatusStale) { CFRelease(prefs); return -1; }
        SCPreferencesSynchronize(prefs);
        if (!SCPreferencesLock(prefs, true)) { CFRelease(prefs); return -1; }
    }
    SCNetworkSetRef set = SCNetworkSetCopyCurrent(prefs);
    SCNetworkServiceRef service = set ? copy_feth_service(prefs, set) : NULL;
    if (!service) service = copy_feth_service(prefs, NULL);
    int result = -1;
    bool created = false;
    if (!set) goto done;
    if (service) {
        CFStringRef name = SCNetworkServiceGetName(service);
        if (!name || (!CFEqual(name, AX_NETWORK_NAME) && !CFEqual(name, CFSTR("AX88179")) &&
                      !CFEqual(name, AX_LEGACY_NETWORK_NAME))) {
            fprintf(stderr, "[-] Another network service uses feth0; leaving it unchanged.\n");
            goto done;
        }
    }
    if (rollback_id) {
        if (service && change_network_enabled(prefs, service, install, rollback_id)) result = 0;
        goto done;
    }
    if (mode < 0) {
        if (!service || !SCNetworkServiceGetEnabled(service) ||
            change_network_enabled(prefs, service, false, NULL)) result = 0;
        goto done;
    }
    if (!service && install) {
        // feth has no IOKit interface object. Create the service through the public preferences schema.
        CFUUIDRef uuid = CFUUIDCreate(NULL);
        CFStringRef service_id = CFUUIDCreateString(NULL, uuid);
        CFRelease(uuid);
        CFStringRef path = CFStringCreateWithFormat(NULL, NULL, CFSTR("/NetworkServices/%@/Interface"), service_id);
        const void *keys[] = { kSCPropNetInterfaceDeviceName, kSCPropNetInterfaceHardware, kSCPropNetInterfaceType };
        const void *values[] = { CFSTR("feth0"), CFSTR("Ethernet"), kSCNetworkInterfaceTypeEthernet };
        CFDictionaryRef interface = CFDictionaryCreate(NULL, keys, values, 3,
                                                       &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        Boolean saved = SCPreferencesPathSetValue(prefs, path, interface);
        CFRelease(interface);
        CFRelease(path);
        if (saved) service = SCNetworkServiceCopy(prefs, service_id);
        CFRelease(service_id);
        if (!service || !SCNetworkServiceSetName(service, AX_NETWORK_NAME) ||
            !SCNetworkServiceEstablishDefaultConfiguration(service)) goto done;
        created = true;
    }
    if (!service) {
        fprintf(stderr, "[-] No feth0 network service. Run sudo ./ax88179_driver --configure-network first.\n");
        goto done;
    }
    CFArrayRef current = SCNetworkSetCopyServices(set);
    bool present = current && CFArrayContainsValue(current, CFRangeMake(0, CFArrayGetCount(current)), service);
    if (current) CFRelease(current);
    if (!present) {
        if (!install) {
            fprintf(stderr, "[!] The feth0 network service is not in the active location; add or enable it in Network settings to use LAN.\n");
            result = 0;
            goto done;
        }
        if (!created) {
            fprintf(stderr, "[-] Existing service belongs to another network location. Select that location first.\n");
            goto done;
        }
        if (!SCNetworkSetAddService(set, service)) goto done;
    }
    if (!SCNetworkServiceGetEnabled(service) && !install) {
        fprintf(stderr, "[!] The feth0 network service is disabled. Enable it in Network settings to use LAN.\n");
        result = 0;
        goto done;
    }
    if (install && (created || !SCNetworkServiceGetEnabled(service))) {
        if (!change_network_enabled(prefs, service, true, NULL)) goto done;
    }
    result = 0;
done:
    if (result != 0) fprintf(stderr, "[-] AX88179 network service setup failed.\n");
    if (set) CFRelease(set);
    if (service) CFRelease(service);
    SCPreferencesUnlock(prefs);
    CFRelease(prefs);
    return result;
}

// Process counters survive reconnects. Start each session's first interval
// at worker startup, excluding time spent waiting for a missing adapter.
struct stats_cursor {
    uint64_t rx, tx, rx_errors, tx_errors, start_ns;
};

static int64_t rx_elapsed_ns(uint64_t ticks, uint64_t count, mach_timebase_info_data_t scale) {
    if (!scale.denom) return -1;
    return (int64_t)((__uint128_t)ticks * scale.numer / scale.denom / count);
}

static int64_t rx_gap_us(uint64_t ticks, uint64_t count, mach_timebase_info_data_t scale) {
    int64_t ns = rx_elapsed_ns(ticks, count, scale);
    return ns < 0 ? -1 : ns / 1000;
}

static void log_stats_if_changed(struct stats_cursor *prev, FILE *out) {
    struct stats_cursor now = {
        .rx = g_rx_stats.packets, .tx = g_tx_stats.packets,
        .tx_errors = g_tx_stats.errors, .start_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC)
    };
    pthread_mutex_lock(&g_drop_lock);
    now.rx_errors = g_rx_stats.errors;
    uint64_t total_dropped = g_rx_dropped;
    struct drop_window drops = g_drops;
    g_drops = (struct drop_window){0};
    struct rx_timing timing = g_rx_timing;
    g_rx_timing = (struct rx_timing){0};
    pthread_mutex_unlock(&g_drop_lock);

    uint64_t clean[RX_BINS] = {0}, empty = drops.empty;
    unsigned min_pending = drops.batches ? drops.min_pending : USB_RX_DEPTH;
    for (unsigned p = 0; p < USB_RX_DEPTH; p++) {
        for (unsigned i = 0; i < RX_BINS; i++) {
            uint64_t n = atomic_exchange_explicit(&g_clean_rx[p][i], 0, memory_order_relaxed);
            clean[i] += n;
            if (n && p < min_pending) min_pending = p;
            if (!p) empty += n;
        }
    }

    struct stats_cursor old = *prev;
    *prev = now;
    if (now.rx == old.rx && now.tx == old.tx && now.rx_errors == old.rx_errors &&
        now.tx_errors == old.tx_errors && min_pending == USB_RX_DEPTH && !timing.samples) return;

    char at[32];
    log_timestamp(at);
    fprintf(out, "[STATS] RX=%llu TX=%llu RX-errors=%llu TX-errors=%llu\n",
                 now.rx, now.tx, now.rx_errors, now.tx_errors);
    fprintf(out, "[STATS] TX-writes=%llu RX-crc=%llu RX-drop=%llu RX-size=%llu "
                 "BPF-busy=%llu BPF-error=%llu USB-RX-fail=%llu RX-forward-fail=%llu\n",
                 (unsigned long long)g_tx_stats.writes, (unsigned long long)g_rx_crc,
                 total_dropped, (unsigned long long)g_rx_bad_length,
                 (unsigned long long)g_rx_bpf_busy, (unsigned long long)g_rx_bpf_error,
                 (unsigned long long)g_rx_usb_error, (unsigned long long)g_rx_forward_error);
    fprintf(out, "[STATS] BPF-writes=%llu\n", (unsigned long long)g_rx_stats.writes);
    fprintf(out, "[DELTA] at=%s interval-ms=%llu RX=%llu TX=%llu RX-errors=%llu TX-errors=%llu RX-drop=%llu\n",
                 at, (now.start_ns - old.start_ns) / 1000000, now.rx - old.rx, now.tx - old.tx,
                 now.rx_errors - old.rx_errors, now.tx_errors - old.tx_errors,
                 drops.small + drops.medium + drops.large);
    // Keep timebase conversion off the USB completion path.
    mach_timebase_info_data_t scale = {0};
    if ((drops.batches || timing.samples) && mach_timebase_info(&scale) != KERN_SUCCESS)
        scale = (mach_timebase_info_data_t){0};
    if (drops.batches) {
        fprintf(out, "[RX-DROP] at=%s len-le64=%llu len-65-512=%llu len-gt512=%llu "
                     "batches=%llu max-usb-bytes=%zu max-callback-gap-us=%lld\n",
                     at, drops.small, drops.medium, drops.large, drops.batches,
                     drops.max_usb_bytes, rx_gap_us(drops.max_gap_ticks, 1, scale));
        if (drops.pairs) {
            fprintf(out, "[RX-PAIR] at=%s pairs=%llu avg-clean-bytes=%llu avg-drop-bytes=%llu "
                         "avg-clean-gap-us=%lld avg-drop-gap-us=%lld\n",
                         at, drops.pairs, drops.clean_sum.bytes / drops.pairs,
                         drops.drop_sum.bytes / drops.pairs,
                         rx_gap_us(drops.clean_sum.gap_ticks, drops.pairs, scale),
                         rx_gap_us(drops.drop_sum.gap_ticks, drops.pairs, scale));
        }
    }
    if (min_pending < USB_RX_DEPTH) {
        fprintf(out, "[RX-QUEUE] at=%s pending-min=%u empty=%llu drop-empty=%llu "
                     "clean=%llu,%llu,%llu,%llu,%llu marked=%llu,%llu,%llu,%llu,%llu\n",
                at, min_pending, empty, drops.empty, clean[0], clean[1], clean[2], clean[3], clean[4],
                drops.marked[0], drops.marked[1], drops.marked[2], drops.marked[3], drops.marked[4]);
    }
    if (timing.samples) {
        fprintf(out, "[RX-TIME] at=%s samples=%llu avg-process-ns=%lld max-process-ns=%lld "
                     "avg-resubmit-ns=%lld max-resubmit-ns=%lld\n", at, timing.samples,
                rx_elapsed_ns(timing.process, timing.samples, scale),
                rx_elapsed_ns(timing.max_process, 1, scale),
                rx_elapsed_ns(timing.resubmit, timing.samples, scale),
                rx_elapsed_ns(timing.max_resubmit, 1, scale));
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("ax88179_driver %s (experimental)\n", AX88179_VERSION);
        return 0;
    }
    bool cleanup_interfaces = argc == 2 && strcmp(argv[1], "--cleanup-interfaces") == 0;
    int configure = 0;
    if ((argc == 2 || argc == 3) && strcmp(argv[1], "--configure-network") == 0) configure = 1;
    if ((argc == 2 || argc == 3) && strcmp(argv[1], "--disable-network") == 0) configure = -1;
    if (argc > 1 && !configure && !cleanup_interfaces) {
        fprintf(stderr, "Usage: %s [--version | --configure-network [rollback-id] | --disable-network [rollback-id] | --cleanup-interfaces]\n", argv[0]);
        return 1;
    }
    if (geteuid() != 0) { fprintf(stderr, "Run with sudo.\n"); return 1; }
    if (configure) return configure_network_service(configure, argc == 3 ? argv[2] : NULL) == 0 ? 0 : 1;
    int lock = open("/var/run/ax88179_driver.pid", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) < 0) {
        fprintf(stderr, "[-] Cannot acquire driver lock; another instance may be running.\n");
        if (lock >= 0) close(lock);
        return 1;
    }
    struct stat lock_info;
    struct timeval boot;
    size_t boot_size = sizeof(boot);
    if (fstat(lock, &lock_info) < 0 || !S_ISREG(lock_info.st_mode) || lock_info.st_nlink != 1 || lock_info.st_uid != 0 ||
        (lock_info.st_mode & 022) || sysctlbyname("kern.boottime", &boot, &boot_size, NULL, 0) < 0) {
        fprintf(stderr, "[-] Cannot validate the driver lock or boot identity.\n");
        close(lock);
        return 1;
    }
    if (pipe(g_wakeup_fd) == 0) {
        for (int i = 0; i < 2; i++) {
            if (fcntl(g_wakeup_fd[i], F_SETFL, O_NONBLOCK) < 0 ||
                fcntl(g_wakeup_fd[i], F_SETFD, FD_CLOEXEC) < 0) {
                perror("[-] Configure wakeup pipe");
                close(g_wakeup_fd[0]);
                close(g_wakeup_fd[1]);
                close(lock);
                return 1;
            }
        }
    }
    if (install_stop_handlers() != 0) {
        perror("[-] Install signal handlers");
        if (g_wakeup_fd[0] >= 0) { close(g_wakeup_fd[0]); close(g_wakeup_fd[1]); }
        close(lock);
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    unsigned owned[2] = {0};
    int result = 1;
    IONotificationPortRef notify_port = NULL;
    dispatch_queue_t notify_queue = NULL;
    io_iterator_t notify_iter = IO_OBJECT_NULL;
    if (recover_stale_interfaces(lock, &boot) != 0) {
        if (g_wakeup_fd[0] >= 0) { close(g_wakeup_fd[0]); close(g_wakeup_fd[1]); }
        close(lock);
        return 1;
    }
    if (save_interface_state(lock, &boot, owned) != 0) goto cleanup;
    if (cleanup_interfaces) {
        if (g_wakeup_fd[0] >= 0) { close(g_wakeup_fd[0]); close(g_wakeup_fd[1]); }
        close(lock);
        return 0;
    }
    if (configure_network_service(0, NULL) != 0) goto cleanup;
    // shortcut: a kill between create and ownership recording requires manual inspection; never guess ownership.
    if (run_ifconfig("feth0", "create", NULL) != 0) goto cleanup;
    owned[0] = if_nametoindex("feth0");
    if (save_interface_state(lock, &boot, owned) != 0) goto cleanup;
    if (run_ifconfig("feth1", "create", NULL) != 0) goto cleanup;
    owned[1] = if_nametoindex("feth1");
    if (save_interface_state(lock, &boot, owned) != 0) goto cleanup;
    if (run_ifconfig("feth0", "up", NULL) != 0 || run_ifconfig("feth1", "up", NULL) != 0) goto cleanup;
    g_bpf_fd = open_bpf_on_interface("feth1", true);
    if (g_bpf_fd < 0) { perror("[-] Open BPF"); goto cleanup; }
    bool hotplug_armed = false;
    notify_port = IONotificationPortCreate(kIOMainPortDefault);
    notify_queue = dispatch_queue_create("local.ax88179.hotplug", DISPATCH_QUEUE_SERIAL);
    if (notify_port && notify_queue && g_wakeup_fd[0] >= 0) {
        IONotificationPortSetDispatchQueue(notify_port, notify_queue);
        CFMutableDictionaryRef matching = create_device_matching();
        if (matching && IOServiceAddMatchingNotification(notify_port, kIOFirstMatchNotification, matching,
                                                         usb_device_added, NULL, &notify_iter) == KERN_SUCCESS) {
            drain_iterator(notify_iter);
            hotplug_armed = true;
        }
    }
    printf("[*] Experimental AX88179 userspace driver; routing and DNS are managed by macOS.\n");
    bool waiting_logged = false, init_failed_logged = false;
    IOReturn last_open_error = KERN_SUCCESS;
    struct stats_cursor cursor = {0};
    struct session_retry recovery = {0};
    while (g_running) {
        IOReturn open_error = KERN_SUCCESS;
        uint64_t registry_id = 0;
        struct open_retry retry = {0};
        while (g_running) {
            drain_wakeup();
            if (!g_running) break;
            g_dev = find_and_open_device(!retry.probe, &open_error, &registry_id);
            if (g_dev) {
                int remaining = session_device(&recovery, registry_id, clock_gettime_nsec_np(CLOCK_MONOTONIC));
                if (!remaining) break;
                (*g_dev)->USBDeviceClose(g_dev);
                (*g_dev)->Release(g_dev);
                g_dev = NULL;
                wait_wakeup(remaining);
                continue;
            }
            int delay = open_retry_delay(&retry, open_error, hotplug_armed);
            if (open_error != KERN_SUCCESS && open_error != last_open_error) {
                char at[32];
                log_timestamp(at);
                fprintf(stderr, "[-] Cannot open AX88179 USB device: 0x%08x; retry-ms=%d at=%s\n",
                        open_error, delay, at);
            }
            last_open_error = open_error;
            if (!waiting_logged) {
                printf("[*] Waiting for AX88179 USB adapter...\n");
                waiting_logged = true;
            }
            wait_wakeup(delay);
        }
        if (!g_running) break;
        last_open_error = KERN_SUCCESS;
        uint64_t usb_before = g_rx_usb_error, forward_before = g_rx_forward_error, bpf_before = g_rx_bpf_error;
        uint64_t probe_since = 0, up_since = 0, up_packets = 0;
        bool reconnected = false, probe_failed = false, dhcp_failed = false;
        struct dhcp_watch watch = {0};
        uint8_t mac[6];
        pthread_t rx_thread, tx_thread;
        int tx_stop[2] = {-1, -1};
        bool rx_started = false, tx_started = false, peered = false;
        struct timeval wake_time = { .tv_sec = -1 };
        system_woke(&wake_time);
        if (initialize_device(mac) != 0 || !(g_intf = claim_interface())) {
            if (!init_failed_logged) {
                fprintf(stderr, "[-] USB initialization failed; retrying.\n");
                init_failed_logged = true;
            }
            goto end_session;
        }
        waiting_logged = false;
        init_failed_logged = false;
        char address[18];
        snprintf(address, sizeof(address), "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        if (run_ifconfig("feth0", "ether", address) != 0) goto end_session;
        char at[32];
        log_timestamp(at);
        printf("[+] USB bulk IN=%u OUT=%u max-packet=%u rx-depth=%u at=%s\n",
               g_bulk_in, g_bulk_out, g_max_packet, USB_RX_DEPTH, at);
        if (pipe(tx_stop) < 0 || fcntl(tx_stop[0], F_SETFD, FD_CLOEXEC) < 0 ||
            fcntl(tx_stop[1], F_SETFD, FD_CLOEXEC) < 0) {
            perror("[-] TX stop pipe");
            goto end_session;
        }
        cursor.start_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        g_session_active = true;
        int rc = pthread_create(&rx_thread, NULL, rx_worker_thread, NULL);
        if (rc) { fprintf(stderr, "[-] RX thread: %s\n", strerror(rc)); goto end_session; }
        rx_started = true;
        rc = pthread_create(&tx_thread, NULL, tx_worker_thread, &tx_stop[0]);
        if (rc) { fprintf(stderr, "[-] TX thread: %s\n", strerror(rc)); goto end_session; }
        tx_started = true;
        int previous_mode = -1;
        unsigned tick = 0;
        while (g_running && g_session_active) {
            if (system_woke(&wake_time)) {
                printf("[*] System woke; reopening the USB adapter.\n");
                break;
            }
            uint16_t bmsr_latched, bmsr, physr;
            if (ax_mdio_read(MII_BMSR, &bmsr_latched) != 0 || ax_mdio_read(MII_BMSR, &bmsr) != 0 ||
                ax_mdio_read(GMII_PHY_PHYSR, &physr) != 0) break;
            bool link = link_is_up(bmsr, physr);
            int mode = link ? medium_for_link(physr) : 0;
            bool bounced = link_bounced(previous_mode, bmsr_latched);
            if (mode != previous_mode || bounced) {
                set_link_ready(false);
                if (peered) {
                    if (run_ifconfig("feth0", "-peer", NULL) != 0) break;
                    peered = false;
                }
                if (previous_mode > 0) {
                    // A probe also owns RX slots, even without a virtual peer.
                    while (g_rx_busy && g_session_active && g_running) usleep(1000);
                    if (!g_session_active || !g_running) break;
                    if (bounced && link) usleep(100000);
                }
                probe_since = 0;
                reconnected = bounced;
                g_rx_probe = link && recovery.step ? PROBE_ARMING : PROBE_OFF;
                if (link) {
                    watch = (struct dhcp_watch){.packets = g_rx_stats.packets, .batches = g_dhcp_batches};
                    if (program_link(physr) != 0 || set_link_ready(true) != 0) break;
                    if (recovery.step) {
                        log_timestamp(at);
                        printf("[RX-PROBE] begin step=%u at=%s\n", recovery.step, at);
                    }
                } else {
                    if (ax_write_word(AX_ACCESS_MAC, AX_MEDIUM_STATUS_MODE, 2, 0) != 0) break;
                    log_timestamp(at);
                    printf("[LINK] No carrier; virtual Ethernet disconnected. at=%s\n", at);
                }
                previous_mode = mode;
            }
            if (link && !peered) {
                enum rx_probe probe = g_rx_probe;
                enum probe_action action = probe_decision(probe, clock_gettime_nsec_np(CLOCK_MONOTONIC), &probe_since);
                if (action == PROBE_RETRY) {
                    probe_failed = true;
                    break;
                }
                if (action == PROBE_PUBLISH) {
                    if (!publish_link(&peered, &probe)) {
                        probe_failed = g_rx_probe == PROBE_INVALID;
                        break;
                    }
                    up_since = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                    up_packets = g_rx_stats.packets;
                    log_timestamp(at);
                    if (probe != PROBE_OFF)
                        printf("[RX-PROBE] released=%s at=%s\n", probe == PROBE_VALID ? "frame" : "idle", at);
                    printf("[LINK] %s Mbps %s-duplex%s at=%s\n",
                           (mode & AX_MEDIUM_GIGAMODE) ? "1000" : (mode & AX_MEDIUM_PS) ? "100" : "10",
                           (mode & AX_MEDIUM_FULL_DUPLEX) ? "full" : "half",
                           reconnected ? " (reconnected)" : "", at);
                }
            }
            if (peered && recovery.step && rx_live() &&
                session_stable(&recovery, clock_gettime_nsec_np(CLOCK_MONOTONIC) - up_since, up_packets, g_rx_stats.packets)) {
                log_timestamp(at);
                printf("[RX-BACKOFF] stable at=%s\n", at);
            }
            if (peered && retry_dhcp_stall(&recovery, &watch, clock_gettime_nsec_np(CLOCK_UPTIME_RAW))) {
                dhcp_failed = true;
                break;
            }
            if (++tick % 60 == 0) log_stats_if_changed(&cursor, stdout);
            wait_wakeup(1000);
        }
end_session:
        g_link_ready = false;
        g_session_active = false;
        if (rx_started) notify_rx_worker();
        if (tx_stop[1] >= 0) close(tx_stop[1]);
        int disconnected = peered ? run_ifconfig("feth0", "-peer", NULL) : 0;
        if (g_intf) (*g_intf)->AbortPipe(g_intf, g_bulk_out);
        void *undrained_rx = NULL;
        if (rx_started) pthread_join(rx_thread, &undrained_rx);
        if (tx_started) pthread_join(tx_thread, NULL);
        if (tx_stop[0] >= 0) close(tx_stop[0]);
        if (rx_started) log_stats_if_changed(&cursor, stdout);
        if (tx_started) {
            struct bpf_stat stats;
            if (ioctl(g_bpf_fd, BIOCGSTATS, &stats) == 0)
                printf("[BPF] Captured=%u Dropped=%u\n", stats.bs_recv, stats.bs_drop);
        }
        if (!g_running && g_intf) {
            (void)ax_write_word(AX_ACCESS_MAC, AX_RX_CTL, 2, 0);
            (void)ax_write_word(AX_ACCESS_MAC, AX_MEDIUM_STATUS_MODE, 2, 0);
        }
        if (g_intf) {
            (*g_intf)->USBInterfaceClose(g_intf);
            (*g_intf)->Release(g_intf);
            g_intf = NULL;
        }
        (*g_dev)->USBDeviceClose(g_dev);
        (*g_dev)->Release(g_dev);
        g_dev = NULL;
        if (disconnected != 0 || undrained_rx) goto cleanup;
        if (g_running && g_bpf_batch_failed) {
            fprintf(stderr, "[-] Batch injection failed; reopening BPF in single-frame mode.\n");
            close(g_bpf_fd);
            g_bpf_fd = open_bpf_on_interface("feth1", false);
            if (g_bpf_fd < 0) { perror("[-] Reopen BPF"); goto cleanup; }
            g_bpf_batch_failed = false;
        }
        if (g_running) {
            // Inspect final counters after both joins. A BPF write failure
            // already has a separate fallback and is not a USB format fault.
            bool usb_failed = g_rx_usb_error != usb_before;
            bool format_failed = g_rx_forward_error != forward_before && g_rx_bpf_error == bpf_before;
            int delay = session_retry_delay(&recovery, usb_failed || format_failed || probe_failed || dhcp_failed,
                                            clock_gettime_nsec_np(CLOCK_MONOTONIC));
            if (recovery.step) {
                log_timestamp(at);
                const char *cause = usb_failed ? "usb" : format_failed ? "format" : probe_failed ? "probe" :
                                    dhcp_failed ? "dhcp-no-rx" : "other";
                fprintf(stderr, "[RX-BACKOFF] cause=%s step=%u retry-ms=%d at=%s\n",
                        cause, recovery.step, delay, at);
            }
            wait_wakeup(delay);
        }
    }
    result = 0;
cleanup:
    if (notify_port && notify_queue) {
        IONotificationPortSetDispatchQueue(notify_port, NULL);
        // Drain callbacks using the iterator and pipe before releasing either resource.
        dispatch_sync_f(notify_queue, NULL, finish_notifications);
    }
    if (notify_iter) IOObjectRelease(notify_iter);
    if (notify_port) {
        IONotificationPortDestroy(notify_port);
    }
    if (notify_queue) dispatch_release(notify_queue);
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    if (g_wakeup_fd[0] >= 0) {
        close(g_wakeup_fd[0]);
        close(g_wakeup_fd[1]);
        g_wakeup_fd[0] = g_wakeup_fd[1] = -1;
    }
    if (g_dev) {
        (*g_dev)->USBDeviceClose(g_dev);
        (*g_dev)->Release(g_dev);
    }
    if (g_bpf_fd >= 0) close(g_bpf_fd);
    if (remove_owned_interfaces(owned) != 0) result = 1;
    else {
        const unsigned empty[2] = {0};
        if (save_interface_state(lock, &boot, empty) != 0) result = 1;
    }
    close(lock);
    if (result == 0) printf("[*] Driver stopped; virtual interfaces removed.\n");
    return result;
}
