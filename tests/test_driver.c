#include <poll.h>
#include <stdatomic.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>

static int mock_open(const char *path, int flags, ...);
static int mock_ioctl(int fd, unsigned long request, void *arg);
static ssize_t mock_read(int fd, void *data, size_t length);
static ssize_t mock_write(int fd, const void *data, size_t length);

static atomic_uint tx_waits;
static int track_poll(struct pollfd *fds, nfds_t count, int timeout) {
    if (count == 2) tx_waits++;
    return poll(fds, count, timeout);
}
#define open mock_open
#define ioctl mock_ioctl
#define read mock_read
#define write mock_write
#define poll track_poll
#define main driver_main
#include "../ax88179_driver.c"
#undef main
#undef poll
#undef read
#undef write
#undef ioctl
#undef open
#include <assert.h>

static void put_le32(uint8_t *data, uint32_t value) {
    value = OSSwapHostToLittleInt32(value);
    memcpy(data, &value, 4);
}

static void test_link(void) {
    assert(!link_is_up(0, GMII_PHY_PHYSR_GIGA));
    assert(!link_is_up(BMSR_LSTATUS, GMII_PHY_PHYSR_100));
    assert(!link_is_up(0, GMII_PHY_PHYSR_LINK | GMII_PHY_PHYSR_GIGA));
    assert(link_is_up(BMSR_LSTATUS, GMII_PHY_PHYSR_LINK | GMII_PHY_PHYSR_100));
    uint16_t flow = AX_MEDIUM_FULL_DUPLEX | AX_MEDIUM_TXFLOW_CTRLEN | AX_MEDIUM_RXFLOW_CTRLEN;
    assert(medium_for_link(0) == AX_MEDIUM_RECEIVE_EN);
    assert(medium_for_link(GMII_PHY_PHYSR_100) == (AX_MEDIUM_RECEIVE_EN | AX_MEDIUM_PS));
    assert(medium_for_link(GMII_PHY_PHYSR_100 | GMII_PHY_PHYSR_FULL) ==
           (AX_MEDIUM_RECEIVE_EN | AX_MEDIUM_PS | flow));
    assert(medium_for_link(GMII_PHY_PHYSR_GIGA | GMII_PHY_PHYSR_FULL) ==
           (AX_MEDIUM_RECEIVE_EN | AX_MEDIUM_GIGAMODE | AX_MEDIUM_EN_125MHZ | flow));
    assert(!link_bounced(-1, 0) && !link_bounced(0, 0));
    assert(!link_bounced(AX_MEDIUM_RECEIVE_EN, BMSR_LSTATUS));
    assert(link_bounced(AX_MEDIUM_RECEIVE_EN, 0));
}

static uint8_t writes[4][USB_TX_BATCH_SIZE];
static UInt32 sizes[4];
static size_t calls;
static bool fail_write, fail_flush;
enum tx_pause { NONE, AFTER_BPF_READ, IN_USB_WRITE };
static enum tx_pause pause_at;
static atomic_bool paused, resumed;

static void pause_for_link_change(enum tx_pause where) {
    if (pause_at != where || paused) return;
    paused = true;
    while (g_link_ready) usleep(100);
    resumed = true;
}

static ssize_t mock_read(int fd, void *data, size_t length) {
    ssize_t n = read(fd, data, length);
    if (n > 0 && fd == g_bpf_fd) pause_for_link_change(AFTER_BPF_READ);
    return n;
}

static IOReturn capture_tx(void *self, UInt8 pipe, void *buf, UInt32 size, UInt32 idle, UInt32 timeout) {
    assert(self == g_intf && pipe == g_bulk_out && idle == 100 && timeout == 500);
    assert(calls < 4 && size > 0 && size <= sizeof(writes[0]));
    if (g_bpf_fd >= 0) assert((uintptr_t)buf % USB_BUFFER_ALIGNMENT == 0);
    pause_for_link_change(IN_USB_WRITE);
    sizes[calls] = size;
    memcpy(writes[calls++], buf, size);
    return fail_write ? kIOReturnError : kIOReturnSuccess;
}

static size_t append_bpf(uint8_t *data, size_t n, uint8_t tag) {
    struct bpf_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.bh_hdrlen = sizeof(hdr);
    hdr.bh_caplen = hdr.bh_datalen = (bpf_u_int32)n;
    memcpy(data, &hdr, sizeof(hdr));
    memset(data + sizeof(hdr), tag, n);
    return BPF_WORDALIGN(sizeof(hdr) + n);
}

static size_t encode_one(size_t length, uint16_t max_packet) {
    uint8_t input[sizeof(struct bpf_hdr) + MAX_FRAME_SIZE + 8] = {0};
    size_t n = append_bpf(input, length, 0x5a);
    struct tx_batch batch;
    calls = 0;
    g_max_packet = max_packet;
    transmit_bpf_records(input, n, &batch);
    assert(calls <= 1);
    return calls ? sizes[0] : 0;
}

static void test_tx(void) {
    IOUSBInterfaceInterface550 table = {.WritePipeTO = capture_tx}, *iface = &table;
    g_intf = &iface;
    g_session_active = g_link_ready = true;
    uint8_t *output = writes[0];
    assert(encode_one(42, 1024) == 68);
    assert(read_le32(output) == 60); // Length only: no undocumented bit 31.
    assert(read_le32(output + 4) == 0);
    for (size_t i = 8; i < 50; i++) assert(output[i] == 0x5a);
    for (size_t i = 50; i < 68; i++) assert(output[i] == 0);
    assert(encode_one(504, 512) == 513);
    assert(read_le32(output + 4) == 0x80008000);
    assert(read_le32(output) == 504 && output[512] == 0);
    assert(encode_one(504, 1024) == 512);
    assert(read_le32(output + 4) == 0);
    assert(encode_one(1016, 1024) == 1025);
    assert(read_le32(output + 4) == 0x80008000);
    assert(read_le32(output) == 1016 && output[1024] == 0);
    assert(encode_one(MAX_FRAME_SIZE, 1024) == MAX_FRAME_SIZE + 8);
    assert(!encode_one(MAX_FRAME_SIZE + 1, 1024));
    assert(!encode_one(13, 1024));
    assert(!encode_one(60, 0));
    g_session_active = g_link_ready = false;
    g_intf = NULL;
}

static void test_tx_batch(void) {
    IOUSBInterfaceInterface550 table = {.WritePipeTO = capture_tx}, *iface = &table;
    g_intf = &iface;
    g_max_packet = 512;
    g_session_active = g_link_ready = true;
    struct tx_batch batch;
    memset(&batch, 0xff, sizeof(batch));
    uint8_t input[20000] = {0};
    size_t n = append_bpf(input, 42, 1);
    n += append_bpf(input + n, 61, 2);
    n += append_bpf(input + n, 63, 3);
    transmit_bpf_records(input, n, &batch);
    assert(calls == 1 && sizes[0] == 212 && g_tx_stats.writes == 1);
    assert(g_tx_stats.packets == 3);
    uint8_t expected[212] = {0};
    put_le32(expected, 60);
    memset(expected + 8, 1, 42);
    put_le32(expected + 68, 61);
    memset(expected + 76, 2, 61);
    put_le32(expected + 140, 63);
    memset(expected + 148, 3, 63);
    assert(!memcmp(writes[0], expected, sizeof(expected)));

    // Flush an unaligned single frame before and after a USB packet boundary.
    calls = 0;
    n = append_bpf(input, 61, 1);
    n += append_bpf(input + n, 504, 2);
    n += append_bpf(input + n, 63, 3);
    transmit_bpf_records(input, n, &batch);
    assert(calls == 3 && sizes[0] == 69 && sizes[1] == 513 && sizes[2] == 71);
    assert(read_le32(writes[1] + 4) == 0x80008000 && writes[1][512] == 0);
    assert(writes[0][8] == 1 && writes[1][8] == 2 && writes[2][8] == 3);

    calls = 0;
    n = append_bpf(input, 60, 1);
    n += append_bpf(input + n, 436, 2);
    transmit_bpf_records(input, n, &batch);
    assert(calls == 2 && sizes[0] == 68 && sizes[1] == 444);

    calls = 0;
    g_max_packet = 1024;
    n = 0;
    for (int i = 0; i < 11; i++) n += append_bpf(input + n, 1500, i);
    transmit_bpf_records(input, n, &batch);
    assert(calls == 2 && sizes[0] == 15080 && sizes[1] == 1508);
    for (int i = 0; i < 11; i++) assert(writes[i / 10][(i % 10) * 1508 + 8] == i);
    assert(g_tx_stats.packets == 19 && g_tx_stats.writes == 8 && g_tx_stats.errors == 0);

    calls = 0;
    fail_write = true;
    transmit_bpf_records(input, n, &batch);
    assert(!g_session_active && calls == 1 && g_tx_stats.errors == 1 && g_tx_stats.writes == 9);
    assert(g_tx_stats.packets == 19); // Neither replay nor transmit the remaining frame.
    fail_write = false;
    calls = 0;
    transmit_bpf_records(input, n, &batch);
    g_link_ready = false;
    g_session_active = true;
    transmit_bpf_records(input, n, &batch);
    assert(!calls);
    g_link_ready = true;
    n = append_bpf(input, 13, 1);
    n += append_bpf(input + n, 61, 2);
    transmit_bpf_records(input, n + 1, &batch); // Truncated tail after a valid frame.
    assert(calls == 1 && sizes[0] == 69 && writes[0][8] == 2 && g_tx_stats.errors == 3);
    g_intf = NULL;
    g_session_active = g_link_ready = false;
}

static void test_dhcp_tx(void) {
    // Ethernet, IPv4, UDP and a 300-byte DHCP payload with padding and a
    // client option before the message type. The BPF record has no FCS.
    uint8_t input[2048] = {0};
    size_t n = append_bpf(input, 342, 0);
    uint8_t *frame = input + sizeof(struct bpf_hdr), *ip = frame + 14;
    memset(frame, 0xff, 6);
    frame[12] = 8;
    ip[0] = 0x45;
    ip[2] = 1;
    ip[3] = 72;
    ip[9] = 17;
    memset(ip + 16, 0xff, 4);
    uint8_t *udp = ip + 20, *bootp = udp + 8;
    udp[1] = 68;
    udp[3] = 67;
    udp[4] = 1;
    udp[5] = 52;
    bootp[0] = 1;
    const uint8_t options[] = {99,130,83,99,0,55,2,1,3,53,1,1,255};
    memcpy(bootp + 236, options, sizeof(options));
    assert(dhcp_acquisition(frame, 342));
    for (size_t i = 0; i < 342; i++) assert(!dhcp_acquisition(frame, i));
    bootp[247] = 3;
    assert(dhcp_acquisition(frame, 342));
    struct { uint8_t *field; uint8_t value; } rejected[] = {
        {frame, 0}, {frame + 12, 0x86}, {ip, 0x44}, {ip, 0x65}, {ip + 6, 0x20}, {ip + 7, 1},
        {ip + 9, 6}, {ip + 12, 192}, {ip + 16, 192}, {udp + 1, 67}, {udp + 3, 68},
        {udp + 5, 53}, {bootp, 2}, {bootp + 236, 0}, {bootp + 242, 255},
        {bootp + 245, 255}, {bootp + 246, 0}, {bootp + 247, 8},
    };
    for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); i++) {
        uint8_t saved = *rejected[i].field;
        *rejected[i].field = rejected[i].value;
        assert(!dhcp_acquisition(frame, 342));
        *rejected[i].field = saved;
    }
    // Even when more bytes are available in the frame, a truncated option
    // may not borrow its value from outside the IPv4/UDP payload.
    ip[3] -= 53;
    udp[5] -= 53;
    assert(!dhcp_acquisition(frame, 342));
    ip[3] += 53;
    udp[5] += 53;

    IOUSBInterfaceInterface550 table = {.WritePipeTO = capture_tx}, *iface = &table;
    g_intf = &iface;
    g_max_packet = 512;
    g_session_active = g_link_ready = true;
    struct tx_batch batch;
    uint64_t before = g_dhcp_batches;
    memcpy(input + n, input, n);
    size_t size = 2 * n;
    size += append_bpf(input + size, 504, 2); // Separate USB write.
    calls = 0;
    transmit_bpf_records(input, size, &batch);
    assert(calls == 2 && g_dhcp_batches == before + 1);
    assert(!memcmp(writes[0] + 8, frame, 342));
    fail_write = true;
    transmit_bpf_records(input, n, &batch);
    assert(!g_session_active && g_dhcp_batches == before + 1);
    fail_write = false;
    g_session_active = true;
    size = append_bpf(input, 64, 2);
    transmit_bpf_records(input, size, &batch);
    assert(calls == 4 && g_dhcp_batches == before + 1);
    g_session_active = g_link_ready = false;
    g_intf = NULL;
}

static void test_tx_short_frames(void) {
    IOUSBInterfaceInterface550 table = {.WritePipeTO = capture_tx}, *iface = &table;
    g_intf = &iface;
    g_max_packet = 1024;
    g_session_active = g_link_ready = true;
    struct tx_batch batch;
    // An unpadded last BPF record ends exactly at the allocation boundary.
    const size_t hdrlen = offsetof(struct bpf_hdr, bh_hdrlen) + sizeof(((struct bpf_hdr *)0)->bh_hdrlen);
    for (size_t len = 14; len <= 96; len++) {
        size_t first = BPF_WORDALIGN(sizeof(struct bpf_hdr) + 61);
        size_t size = first + hdrlen + len;
        uint8_t *input = malloc(size);
        assert(input);
        append_bpf(input, 61, 0xa5);
        struct bpf_hdr hdr = {.bh_hdrlen = hdrlen, .bh_caplen = len, .bh_datalen = len};
        memcpy(input + first, &hdr, hdrlen);
        uint8_t *frame = input + first + hdrlen;
        for (size_t i = 0; i < len; i++) frame[i] = (uint8_t)(i + 1);

        calls = 0;
        memset(&batch, 0xff, sizeof(batch));
        transmit_bpf_records(input, size, &batch);
        size_t payload = len < 60 ? 60 : len;
        size_t span = (8 + payload + 3) & ~(size_t)3;
        assert(calls == 1 && sizes[0] == 72 + span);
        assert(writes[0][68] == 0xa5 && !writes[0][69] && !writes[0][70] && !writes[0][71]);
        const uint8_t *out = writes[0] + 72;
        assert(read_le32(out) == payload && read_le32(out + 4) == 0);
        assert(!memcmp(out + 8, frame, len));
        for (size_t i = 8 + len; i < span; i++) assert(out[i] == 0);
        free(input);
    }
    g_session_active = g_link_ready = false;
    g_intf = NULL;
}

static void test_tx_worker(void) {
    int data[2], stop[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, data) == 0 && pipe(stop) == 0);
    assert(fcntl(data[0], F_SETFL, O_NONBLOCK) == 0);
    IOUSBInterfaceInterface550 table = {.WritePipeTO = capture_tx}, *iface = &table;
    g_intf = &iface;
    g_max_packet = 1024;
    g_bpf_fd = data[0];
    g_bpf_buf_size = 512;
    g_session_active = g_link_ready = true;
    uint8_t record[128] = {0};
    calls = tx_waits = 0;
    for (int i = 0; i < 3; i++) {
        size_t n = append_bpf(record, 63, 10 + i);
        assert(write(data[1], record, n) == (ssize_t)n);
    }
    pthread_t sender;
    assert(pthread_create(&sender, NULL, tx_worker_thread, &stop[0]) == 0);
    for (int i = 0; i < 2000 && tx_waits == 0; i++) usleep(1000);
    assert(tx_waits == 1 && calls == 3); // One write per read, no poll between queued reads.
    usleep(150000);
    assert(tx_waits == 1);
    size_t n = append_bpf(record, 63, 13);
    assert(write(data[1], record, n) == (ssize_t)n);
    for (int i = 0; i < 2000 && tx_waits == 1; i++) usleep(1000);
    assert(tx_waits == 2 && calls == 4);
    g_session_active = g_link_ready = false;
    close(stop[1]);
    alarm(5); // Bound the test if shutdown no longer wakes an idle sender.
    assert(pthread_join(sender, NULL) == 0);
    alarm(0);
    for (int i = 0; i < 4; i++) assert(sizes[i] == 71 && writes[i][8] == 10 + i);

    // Failure must end the session before the worker reads the next record.
    calls = 0;
    g_session_active = g_link_ready = true;
    assert(write(data[1], record, n) == (ssize_t)n);
    n = append_bpf(record, 63, 14);
    assert(write(data[1], record, n) == (ssize_t)n);
    fail_write = true;
    tx_worker_thread(&stop[0]);
    fail_write = false;
    assert(calls == 1 && !g_session_active && writes[0][8] == 13);
    assert(read(data[0], record, sizeof(record)) == (ssize_t)n && record[sizeof(struct bpf_hdr)] == 14);
    assert(read(data[0], record, sizeof(record)) < 0 && errno == EAGAIN);
    g_link_ready = false;
    close(stop[0]);
    close(data[0]);
    close(data[1]);
    g_intf = NULL;
    g_bpf_fd = -1;
}

static void test_tx_relink(enum tx_pause stage) {
    alarm(5);
    int data[2], stop[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, data) == 0 && pipe(stop) == 0);
    assert(fcntl(data[0], F_SETFL, O_NONBLOCK) == 0);
    IOUSBInterfaceInterface550 table = {.WritePipeTO = capture_tx}, *iface = &table;
    g_intf = &iface;
    g_bpf_fd = data[0];
    g_bpf_buf_size = 512;
    g_max_packet = 1024;
    g_session_active = g_link_ready = true;
    calls = tx_waits = 0;
    pause_at = stage;
    paused = resumed = false;
    uint8_t record[128] = {0};
    size_t n = append_bpf(record, 63, 1);
    assert(write(data[1], record, n) == (ssize_t)n);
    pthread_t sender;
    assert(pthread_create(&sender, NULL, tx_worker_thread, &stop[0]) == 0);
    while (!paused) usleep(100);
    assert(pthread_mutex_trylock(&g_tx_lock) == EBUSY);
    assert(set_link_ready(false) == 0 && resumed);
    while (tx_waits == 0) usleep(100);
    size_t old_writes = stage == IN_USB_WRITE ? 1 : 0;
    assert(calls == old_writes);
    // Offline data must be discarded even when the first flush fails.
    fail_flush = true;
    assert(set_link_ready(true) < 0 && !g_link_ready);
    fail_flush = false;
    assert(write(data[1], record, n) == (ssize_t)n);
    while (tx_waits < 2) usleep(100);
    g_rx_probe = PROBE_ARMING;
    assert(calls == old_writes && set_link_ready(true) == 0 && g_link_ready);
    assert(write(data[1], record, n) == (ssize_t)n);
    while (tx_waits < 3) usleep(100);
    assert(calls == old_writes);
    g_rx_probe = PROBE_OFF;
    n = append_bpf(record, 63, 2);
    assert(write(data[1], record, n) == (ssize_t)n);
    while (tx_waits < 4) usleep(100);
    assert(calls == old_writes + 1 && sizes[old_writes] == 71 && writes[old_writes][8] == 2);
    g_session_active = g_link_ready = false;
    close(stop[1]);
    assert(pthread_join(sender, NULL) == 0);
    close(stop[0]);
    close(data[0]);
    close(data[1]);
    g_intf = NULL;
    g_bpf_fd = -1;
    pause_at = NONE;
    alarm(0);
}

enum rx_case {
    RX_BPF_FAILURE, RX_USB_FAILURE, RX_SETUP_FAILURE, RX_SUBMIT_FAILURE, RX_OVERSIZE,
    RX_REORDER, RX_WRAP, RX_DISCONNECT, RX_RELINK, RX_QUIET_EXIT, RX_NO_CALLBACK,
    RX_RECOVER, RX_SUBMIT_STALL, RX_INITIAL_STALL, RX_PARTIAL, RX_ABORT_FAIL, RX_DRAIN_GONE,
    RX_STATUS_GONE, RX_CLEAR_FAIL, RX_STILL_STALLED, RX_STOP_CLEAR, RX_STOP_DRAIN,
    RX_REARM_FAIL, RX_REPEAT, RX_COOLDOWN, RX_LATE_PARTIAL, RX_OUT_OF_ORDER_FAULT, RX_FIRST_STALL
};

struct mock_request {
    IOAsyncCallback1 callback;
    void *context;
    void *buffer;
};

static atomic_uint relink_submits;
static struct {
    enum rx_case scenario;
    bool cancelling;
    CFRunLoopSourceRef source;
    struct mock_request requests[4 * USB_RX_DEPTH];
    unsigned submits, events, aborts, cancelled, checks, clears, first_new;
} mock_rx;

static void finish_rx(unsigned index, IOReturn status, size_t length) {
    struct mock_request *req = &mock_rx.requests[index];
    assert(req->callback);
    req->callback(req->context, status, (void *)(uintptr_t)length);
    req->callback = NULL;
}

// Use a real run loop source so completions only execute on the receiving thread.
static void deliver_rx(void *info) {
    (void)info;
    if (mock_rx.cancelling) {
        mock_rx.cancelling = false;
        for (unsigned i = 0; i < mock_rx.submits; i++) {
            if (mock_rx.requests[i].callback) {
                finish_rx(i, kIOReturnAborted, 0);
                mock_rx.cancelled++;
            }
        }
        if (mock_rx.scenario == RX_DISCONNECT) g_session_active = false;
        if (mock_rx.scenario == RX_STOP_DRAIN) g_link_ready = g_session_active = false;
        return;
    }
    assert(mock_rx.submits >= USB_RX_DEPTH && g_rx_busy);
    unsigned n = mock_rx.events++;
    if (mock_rx.checks) {
        unsigned first = mock_rx.first_new;
        if (mock_rx.submits == first + USB_RX_DEPTH) {
            if (mock_rx.scenario == RX_REPEAT) {
                finish_rx(first, kIOReturnNotResponding, 0);
                return;
            }
            finish_rx(first, kIOReturnSuccess, 24);
            CFRunLoopSourceSignal(mock_rx.source);
        } else {
            assert(mock_rx.submits == first + USB_RX_DEPTH + 1);
            if (mock_rx.scenario == RX_COOLDOWN) finish_rx(first + 1, kIOUSBPipeStalled, 0);
            else g_session_active = false;
        }
    } else if (mock_rx.scenario >= RX_RECOVER || mock_rx.scenario == RX_NO_CALLBACK) {
        assert(n == 0);
        if (mock_rx.scenario == RX_SUBMIT_STALL) {
            finish_rx(0, kIOReturnSuccess, 24);
            return;
        }
        // A later request may have completed first. Do not replay its payload.
        if (mock_rx.scenario == RX_OUT_OF_ORDER_FAULT) {
            finish_rx(2, kIOReturnNotResponding, 0); // Head never completes until AbortPipe.
            return;
        }
        if (mock_rx.scenario == RX_LATE_PARTIAL) finish_rx(2, kIOUSBPipeStalled, 16);
        if (mock_rx.scenario == RX_RECOVER) finish_rx(1, kIOReturnSuccess, 24);
        if (mock_rx.scenario == RX_DRAIN_GONE) finish_rx(2, kIOReturnNoDevice, 0);
        finish_rx(0, kIOReturnNotResponding, mock_rx.scenario == RX_PARTIAL ? 24 : 0);
    } else if (mock_rx.scenario == RX_WRAP) {
        // Complete each entire queue backwards, including after two wraps.
        assert(n <= 3 && mock_rx.submits == (n + 1) * USB_RX_DEPTH);
        if (n == 3) { g_session_active = false; return; }
        for (unsigned i = USB_RX_DEPTH; i; i--)
            finish_rx(n * USB_RX_DEPTH + i - 1, kIOReturnSuccess, 24);
        CFRunLoopSourceSignal(mock_rx.source);
    } else if (mock_rx.scenario == RX_REORDER) {
        // Second request completes first. Retire the next two as timeout and ZLP.
        switch (n) {
        case 0: finish_rx(1, kIOReturnSuccess, 24); break;
        case 1: assert(mock_rx.submits == USB_RX_DEPTH); finish_rx(0, kIOReturnSuccess, 24); break;
        case 2: assert(mock_rx.submits == USB_RX_DEPTH + 2); finish_rx(2, kIOReturnTimeout, 0); break;
        case 3: finish_rx(3, kIOReturnSuccess, 0); break;
        case 4: finish_rx(4, kIOReturnSuccess, 24); break;
        case 5: g_session_active = false; return;
        default: assert(false);
        }
        CFRunLoopSourceSignal(mock_rx.source);
    } else if (mock_rx.scenario == RX_RELINK) {
        assert(n == 0 && mock_rx.cancelled == USB_RX_DEPTH);
        finish_rx(USB_RX_DEPTH, kIOReturnSuccess, 24);
    } else {
        assert(n == 0);
        if (mock_rx.scenario == RX_DISCONNECT) g_link_ready = false;
        IOReturn status = mock_rx.scenario == RX_USB_FAILURE ? kIOReturnNoDevice : kIOReturnSuccess;
        finish_rx(0, status, mock_rx.scenario == RX_OVERSIZE ? USB_RX_BUF_SIZE + 1 : 24);
    }
}

static IOReturn mock_source(void *self, CFRunLoopSourceRef *source) {
    assert(self == g_intf);
    if (mock_rx.scenario == RX_SETUP_FAILURE) return kIOReturnNoResources;
    CFRunLoopSourceContext context = {.perform = deliver_rx};
    *source = mock_rx.source = CFRunLoopSourceCreate(NULL, 0, &context);
    assert(*source);
    return kIOReturnSuccess;
}

static IOReturn mock_submit(void *self, UInt8 pipe, void *buf, UInt32 size, UInt32 idle,
                            UInt32 timeout, IOAsyncCallback1 callback, void *context) {
    assert(self == g_intf && pipe == g_bulk_in && buf && size == USB_RX_BUF_SIZE);
    assert((uintptr_t)buf % USB_BUFFER_ALIGNMENT == 0);
    assert(idle == 0 && timeout == 0 && g_link_ready && g_session_active);
    unsigned n = mock_rx.submits;
    if (mock_rx.scenario == RX_SUBMIT_FAILURE && n == 2) return kIOReturnError;
    if (!mock_rx.checks && ((mock_rx.scenario == RX_SUBMIT_STALL && n == USB_RX_DEPTH) ||
                            (mock_rx.scenario == RX_INITIAL_STALL && n == 2) ||
                            (mock_rx.scenario == RX_FIRST_STALL && n == 0))) return kIOUSBPipeStalled;
    if (mock_rx.scenario == RX_REARM_FAIL && n == USB_RX_DEPTH + 2) return kIOUSBPipeStalled;
    assert(n < sizeof(mock_rx.requests) / sizeof(mock_rx.requests[0]) && !mock_rx.cancelling && g_running && g_rx_busy);
    for (unsigned i = 0; i < n; i++)
        assert(!mock_rx.requests[i].callback ||
               (mock_rx.requests[i].context != context && mock_rx.requests[i].buffer != buf));
    mock_rx.requests[n] = (struct mock_request){callback, context, buf};
    mock_rx.submits++;
    uint8_t *data = buf;
    memset(data, 0, 24);
    data[2] = (uint8_t)n;
    put_le32(data + 16, 16 << 16);
    put_le32(data + 20, (16 << 16) | 1);
    if (mock_rx.checks) {
        if (n == mock_rx.first_new + USB_RX_DEPTH - 1) CFRunLoopSourceSignal(mock_rx.source);
    } else if (mock_rx.scenario == RX_RELINK) {
        if (n == 2 * USB_RX_DEPTH - 1) CFRunLoopSourceSignal(mock_rx.source);
        relink_submits = n + 1;
    } else if (n == USB_RX_DEPTH - 1 && mock_rx.scenario != RX_QUIET_EXIT) {
        CFRunLoopSourceSignal(mock_rx.source);
    }
    return kIOReturnSuccess;
}

static IOReturn mock_abort(void *self, UInt8 pipe) {
    assert(self == g_intf && pipe == g_bulk_in && !mock_rx.cancelling);
    mock_rx.cancelling = true;
    mock_rx.aborts++;
    if (mock_rx.scenario == RX_NO_CALLBACK) return kIOReturnNoDevice;
    CFRunLoopSourceSignal(mock_rx.source);
    return mock_rx.scenario == RX_ABORT_FAIL ? kIOReturnError : kIOReturnSuccess;
}

static void assert_pipe_idle(void *self, UInt8 pipe) {
    assert(self == g_intf && pipe == g_bulk_in && g_rx_busy && rx_live());
    for (unsigned i = 0; i < mock_rx.submits; i++) assert(!mock_rx.requests[i].callback);
}

static IOReturn mock_status(void *self, UInt8 pipe) {
    assert_pipe_idle(self, pipe);
    mock_rx.first_new = mock_rx.submits;
    mock_rx.checks++;
    if (mock_rx.scenario == RX_STATUS_GONE) return kIOReturnNoDevice;
    if (mock_rx.scenario == RX_CLEAR_FAIL || mock_rx.scenario == RX_STOP_CLEAR ||
        mock_rx.scenario == RX_STILL_STALLED) return kIOUSBPipeStalled;
    return kIOReturnSuccess;
}

static IOReturn mock_clear(void *self, UInt8 pipe) {
    assert_pipe_idle(self, pipe);
    assert(mock_rx.checks == 1 && !mock_rx.clears);
    mock_rx.clears++;
    if (mock_rx.scenario == RX_STOP_CLEAR) g_running = false;
    return mock_rx.scenario == RX_CLEAR_FAIL ? kIOReturnError : kIOReturnSuccess;
}

static void run_mock_rx(enum rx_case scenario, unsigned submitted, unsigned cancelled) {
    IOUSBInterfaceInterface550 table = {.ReadPipeAsyncTO = mock_submit, .AbortPipe = mock_abort,
                                       .GetPipeStatus = mock_status, .ClearPipeStallBothEnds = mock_clear,
                                       .CreateInterfaceAsyncEventSource = mock_source}, *iface = &table;
    memset(&mock_rx, 0, sizeof(mock_rx));
    mock_rx.scenario = scenario;
    g_intf = &iface;
    g_session_active = g_link_ready = true;
    void *pending = NULL;
    if (scenario == RX_QUIET_EXIT) {
        // No USB completions. Shutdown must wake a sleeping run loop by itself.
        pthread_t receiver;
        assert(pthread_create(&receiver, NULL, rx_worker_thread, NULL) == 0);
        bool waiting = false;
        for (int i = 0; i < 2000 && !waiting; i++) {
            pthread_mutex_lock(&g_rx_notify_lock);
            waiting = g_rx_loop && CFRunLoopIsWaiting(g_rx_loop);
            pthread_mutex_unlock(&g_rx_notify_lock);
            if (!waiting) usleep(1000);
        }
        assert(waiting && g_rx_busy);
        g_link_ready = g_session_active = false;
        notify_rx_worker();
        alarm(5);
        assert(pthread_join(receiver, &pending) == 0);
        alarm(0);
        assert(mock_rx.events == 0 && !g_rx_loop && !g_rx_control);
    } else if (scenario == RX_RELINK) {
        pthread_t receiver;
        relink_submits = 0;
        assert(pthread_create(&receiver, NULL, rx_worker_thread, NULL) == 0);
        for (int i = 0; i < 2000 && relink_submits < USB_RX_DEPTH; i++) usleep(1000);
        assert(relink_submits == USB_RX_DEPTH && g_rx_busy);
        g_link_ready = false;
        notify_rx_worker();
        for (int i = 0; i < 2000 && g_rx_busy; i++) usleep(1000);
        assert(!g_rx_busy && g_session_active && mock_rx.cancelled == USB_RX_DEPTH);
        g_link_ready = true;
        notify_rx_worker();
        for (int i = 0; i < 2000 && relink_submits < 2 * USB_RX_DEPTH + 1; i++) usleep(1000);
        assert(relink_submits == 2 * USB_RX_DEPTH + 1);
        g_link_ready = g_session_active = false;
        notify_rx_worker();
        alarm(5);
        assert(pthread_join(receiver, &pending) == 0);
        alarm(0);
    } else {
        pending = rx_worker_thread(NULL);
    }
    assert((pending != NULL) == (scenario == RX_NO_CALLBACK));
    assert(!g_rx_busy);
    unsigned outstanding = 0;
    for (unsigned i = 0; i < mock_rx.submits; i++)
        if (mock_rx.requests[i].callback) outstanding++;
    assert(g_rx_outstanding == outstanding);
    // One completion triggered recovery before the remaining callbacks were lost.
    assert(outstanding == (scenario == RX_NO_CALLBACK ? USB_RX_DEPTH - 1 : 0));
    if (scenario == RX_STOP_CLEAR) {
        assert(!g_running);
        g_running = true;
        g_session_active = false;
    }
    assert(!g_session_active);
    assert(mock_rx.submits == submitted && mock_rx.cancelled == cancelled);
    bool drained_twice = scenario == RX_RELINK || (mock_rx.first_new && submitted > mock_rx.first_new);
    assert(mock_rx.aborts == (drained_twice ? 2 : (submitted != 0)));
    g_intf = NULL;
    g_link_ready = false;
}

static void test_rx_recovery(int reader) {
    const unsigned depth = USB_RX_DEPTH;
    struct rx_recovery retry = {.started_ns = 100, .packets = 7};
    assert(!rx_can_retry(&retry, 5000000099ULL, 8));
    assert(!rx_can_retry(&retry, 5000000100ULL, 7));
    assert(rx_can_retry(&retry, 5000000100ULL, 8));

    uint8_t frame[64];
    uint64_t errors = g_rx_usb_error;
    run_mock_rx(RX_RECOVER, 2 * depth + 1, 2 * depth - 2);
    assert(mock_rx.checks == 1 && !mock_rx.clears);
    assert(read(reader, frame, sizeof(frame)) == 14 && frame[0] == depth);
    uint64_t samples = g_rx_timing.samples;
    run_mock_rx(RX_SUBMIT_STALL, 2 * depth + 1, 2 * depth - 1);
    // Failed refill does not count. The first successful refill after recovery does.
    assert(g_rx_timing.samples == samples + 1);
    assert(mock_rx.checks == 2 && mock_rx.clears == 1);
    assert(read(reader, frame, sizeof(frame)) == 14 && frame[0] == 0);
    assert(read(reader, frame, sizeof(frame)) == 14 && frame[0] == depth);
    run_mock_rx(RX_INITIAL_STALL, depth + 3, depth + 2);
    assert(mock_rx.checks == 2 && mock_rx.clears == 1);
    assert(read(reader, frame, sizeof(frame)) == 14 && frame[0] == 2);
    run_mock_rx(RX_FIRST_STALL, depth + 1, depth);
    assert(mock_rx.checks == 2 && mock_rx.clears == 1);
    assert(read(reader, frame, sizeof(frame)) == 14 && frame[0] == 0);
    run_mock_rx(RX_STOP_DRAIN, depth, depth - 1);
    assert(!mock_rx.checks);
    run_mock_rx(RX_STOP_CLEAR, depth, depth - 1);
    assert(mock_rx.checks == 1 && mock_rx.clears == 1);
    assert(g_rx_usb_error == errors);

    run_mock_rx(RX_LATE_PARTIAL, depth, depth - 2);
    assert(!mock_rx.checks);
    alarm(5);
    run_mock_rx(RX_OUT_OF_ORDER_FAULT, 2 * depth + 1, 2 * depth - 1);
    alarm(0);
    assert(mock_rx.checks == 1 && !mock_rx.clears);
    assert(read(reader, frame, sizeof(frame)) == 14 && frame[0] == depth);
    run_mock_rx(RX_PARTIAL, depth, depth - 1);
    assert(!mock_rx.checks);
    run_mock_rx(RX_ABORT_FAIL, depth, depth - 1);
    assert(!mock_rx.checks);
    run_mock_rx(RX_DRAIN_GONE, depth, depth - 2);
    assert(!mock_rx.checks);
    run_mock_rx(RX_STATUS_GONE, depth, depth - 1);
    assert(mock_rx.checks == 1 && !mock_rx.clears);
    run_mock_rx(RX_CLEAR_FAIL, depth, depth - 1);
    assert(mock_rx.checks == 1 && mock_rx.clears == 1);
    run_mock_rx(RX_STILL_STALLED, depth, depth - 1);
    assert(mock_rx.checks == 2 && mock_rx.clears == 1);
    run_mock_rx(RX_REARM_FAIL, depth + 2, depth + 1);
    assert(mock_rx.checks == 1);
    run_mock_rx(RX_REPEAT, 2 * depth, 2 * depth - 2);
    assert(mock_rx.checks == 1);
    run_mock_rx(RX_COOLDOWN, 2 * depth + 1, 2 * depth - 2);
    assert(mock_rx.checks == 1 && !mock_rx.clears);
    assert(read(reader, frame, sizeof(frame)) == 14 && frame[0] == depth);
    assert(read(reader, frame, sizeof(frame)) < 0 && errno == EAGAIN);
    assert(g_rx_usb_error == errors + 10);
}

static void test_rx_probe(int reader) {
    unsigned depth = USB_RX_DEPTH;
    uint64_t packets = g_rx_stats.packets, writes_before = g_rx_stats.writes, faults = g_rx_usb_error;
    uint8_t data[24] = {0};
    put_le32(data + 20, (16 << 16) | 1);
    g_rx_probe = PROBE_IDLE;
    assert(forward_rx_packets(data, 0, 0, 1) == 0);
    assert(g_rx_probe == PROBE_IDLE);
    uint64_t since = 1;
    const uint32_t bad[] = {0, 0x80100000, 0x20100000, 15 << 16};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        put_le32(data + 16, bad[i]);
        g_rx_probe = PROBE_IDLE;
        for (unsigned j = 0; j <= 10; j++) {
            assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0 && g_rx_probe == PROBE_INVALID);
            assert(probe_decision(g_rx_probe, 1 + j * 1000000000ULL, &since) ==
                   (j == 10 ? PROBE_RETRY : PROBE_WAIT));
        }
    }
    put_le32(data + 16, 16 << 16);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0 && g_rx_probe == PROBE_VALID);
    g_rx_probe = PROBE_IDLE;
    put_le32(data + 16, 17 << 16);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) < 0 && g_rx_probe == PROBE_IDLE);
    // Exercise the real RX worker, including quiet cancellation and a
    // fault that would normally qualify for an in-session pipe recovery.
    g_rx_probe = PROBE_ARMING;
    run_mock_rx(RX_QUIET_EXIT, depth, depth);
    assert(g_rx_probe == PROBE_IDLE);
    g_rx_probe = PROBE_ARMING;
    run_mock_rx(RX_OUT_OF_ORDER_FAULT, depth, depth - 1);
    assert(!mock_rx.checks && g_rx_usb_error == faults + 1 && g_rx_probe == PROBE_IDLE);
    g_rx_probe = PROBE_ARMING;
    run_mock_rx(RX_REORDER, depth + 5, depth);
    assert(g_rx_probe == PROBE_VALID && g_rx_stats.packets == packets && g_rx_stats.writes == writes_before);
    assert(read(reader, data, sizeof(data)) < 0 && errno == EAGAIN);
    g_rx_probe = PROBE_OFF;
}

static void test_rx(void) {
    const unsigned depth = USB_RX_DEPTH;
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
    assert(fcntl(sockets[1], F_SETFL, O_NONBLOCK) == 0);
    g_bpf_fd = sockets[0];
    uint8_t data[68] = {0}, frame[64];
    memset(data + 2, 0x11, 16);
    memset(data + 26, 0x22, 20);
    put_le32(data + 48, 18 << 16);
    put_le32(data + 52, 0x80000000); // Firmware alignment-only descriptor.
    put_le32(data + 56, 22 << 16);
    put_le32(data + 60, 0x80000000);
    put_le32(data + 64, (48 << 16) | 4);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0);
    assert(read(sockets[1], frame, sizeof(frame)) == 16 && frame[0] == 0x11);
    assert(read(sockets[1], frame, sizeof(frame)) == 20 && frame[0] == 0x22);
    assert(g_rx_stats.packets == 2 && g_rx_stats.writes == 2);
    put_le32(data + 48, (18 << 16) | 0x20000000);
    put_le32(data + 56, (22 << 16) | 0x80000000);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0);
    assert(read(sockets[1], frame, sizeof(frame)) < 0 && errno == EAGAIN);
    assert(g_rx_stats.packets == 2 && g_rx_stats.errors == 2);
    assert(g_rx_crc == 1 && g_rx_dropped == 1 && g_rx_bad_length == 0);
    put_le32(data + 48, 60 << 16); // Packet overlaps its metadata table.
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == -1);
    assert(forward_rx_packets(data, 0, 0, 1) == 0 && g_rx_stats.packets == 2 && g_rx_stats.errors == 2); // USB ZLP.
    assert(forward_rx_packets(data, 3, 0, 1) == -1);
    put_le32(data + 64, (64 << 16) | 4); // Metadata exceeds input.
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == -1);
    put_le32(data + 48, 18 << 16);
    put_le32(data + 64, (48 << 16) | 4);
    put_le32(data + 56, 32 << 16); // Valid first frame, then overlap.
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == -1 && g_rx_stats.packets == 3);
    assert(read(sockets[1], frame, sizeof(frame)) == 16 && frame[0] == 0x11);
    put_le32(data + 48, 15 << 16);
    put_le32(data + 56, 0);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0 && g_rx_bad_length == 1 && g_rx_stats.errors == 3);
    put_le32(data + 48, 18 << 16);
    assert(fcntl(sockets[0], F_SETFL, O_NONBLOCK) == 0);
    while (write(sockets[0], data, 16) == 16) {}
    assert(errno == EAGAIN || errno == ENOBUFS);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0 && g_rx_bpf_busy == 1 && g_rx_stats.errors == 4);
    int saved_stderr = dup(STDERR_FILENO);
    int null = open("/dev/null", O_WRONLY);
    assert(saved_stderr >= 0 && null >= 0);
    assert(dup2(null, STDERR_FILENO) >= 0);
    close(sockets[0]);
    g_bpf_fd = -1;
    run_mock_rx(RX_BPF_FAILURE, depth, depth - 1);
    // Preserve the pre-0.1.5 total: one failed frame and one session failure.
    assert(g_rx_stats.packets == 3 && g_rx_stats.errors == 6);
    assert(g_rx_bpf_error == 1 && g_rx_forward_error == 1 && g_rx_usb_error == 0);
    run_mock_rx(RX_USB_FAILURE, depth, depth - 1);
    assert(g_rx_usb_error == 1 && g_rx_stats.errors == 7);
    run_mock_rx(RX_SETUP_FAILURE, 0, 0);
    run_mock_rx(RX_SUBMIT_FAILURE, 2, 2);
    assert(g_rx_usb_error == 3 && g_rx_stats.errors == 9);
    run_mock_rx(RX_OVERSIZE, depth, depth - 1);
    assert(g_rx_forward_error == 2 && g_rx_stats.errors == 10);
    close(sockets[1]);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
    assert(fcntl(sockets[1], F_SETFL, O_NONBLOCK) == 0);
    g_bpf_fd = sockets[0];
    run_mock_rx(RX_DISCONNECT, depth, depth - 1);
    assert(read(sockets[1], frame, sizeof(frame)) < 0 && errno == EAGAIN);
    uint64_t full = g_clean_rx[depth - 1][0], delayed = g_clean_rx[depth - 2][0];
    run_mock_rx(RX_REORDER, depth + 5, depth);
    // Two callbacks arrive before any refill. Timeout and ZLP are not data.
    assert(g_clean_rx[depth - 1][0] == full + 2 && g_clean_rx[depth - 2][0] == delayed + 1);
    assert(read(sockets[1], frame, sizeof(frame)) == 14 && frame[0] == 0);
    assert(read(sockets[1], frame, sizeof(frame)) == 14 && frame[0] == 1);
    assert(read(sockets[1], frame, sizeof(frame)) == 14 && frame[0] == 4);
    assert(g_rx_stats.packets == 6 && g_rx_stats.errors == 10);
    uint64_t samples = g_rx_timing.samples;
    run_mock_rx(RX_QUIET_EXIT, depth, depth);
    assert(g_rx_timing.samples == samples);
    run_mock_rx(RX_RELINK, 2 * depth + 1, 2 * depth);
    assert(read(sockets[1], frame, sizeof(frame)) == 14 && frame[0] == depth);
    assert(read(sockets[1], frame, sizeof(frame)) < 0 && errno == EAGAIN);
    assert(g_rx_stats.packets == 7 && g_rx_stats.errors == 10);
    alarm(5);
    uint64_t before[USB_RX_DEPTH];
    for (unsigned i = 0; i < depth; i++) before[i] = g_clean_rx[i][0];
    run_mock_rx(RX_WRAP, 4 * depth, depth);
    // Three reverse bursts visit every callback depth once per burst.
    for (unsigned i = 0; i < depth; i++) assert(g_clean_rx[i][0] == before[i] + 3);
    alarm(0);
    for (unsigned i = 0; i < 3 * depth; i++)
        assert(read(sockets[1], frame, sizeof(frame)) == 14 && frame[0] == i);
    assert(read(sockets[1], frame, sizeof(frame)) < 0 && errno == EAGAIN);
    test_rx_recovery(sockets[1]);
    test_rx_probe(sockets[1]);
    // An attempted recovery that cannot drain must terminate without slot reuse.
    uint64_t failures = g_rx_usb_error, errors = g_rx_stats.errors;
    run_mock_rx(RX_NO_CALLBACK, depth, 0);
    assert(!mock_rx.checks && g_rx_usb_error == failures + 1 && g_rx_stats.errors == errors + 1);
    close(sockets[0]);
    g_bpf_fd = -1;
    assert(dup2(saved_stderr, STDERR_FILENO) >= 0);
    close(saved_stderr);
    close(null);
    close(sockets[1]);
}

enum probe_result { PROBE_OK, UNSUPPORTED, SET_ERROR, BAD_READBACK, GET_ERROR, REOPEN_ERROR };
static enum probe_result probe;
static int opens, gets_mode, sets_mode;
static int mock_open(const char *path, int flags, ...) {
    assert(!strcmp(path, "/dev/bpf0") && (flags & O_NONBLOCK));
    opens++;
    if (probe == REOPEN_ERROR && opens == 2) { errno = EACCES; return -1; }
    return open("/dev/null", O_RDWR);
}

static int mock_ioctl(int fd, unsigned long request, void *arg) {
    assert(fd >= 0);
    if (request == BIOCFLUSH) return fail_flush ? -1 : 0;
    if (request == AX_BIOCGBATCHWRITE) {
        gets_mode++;
        if (probe == UNSUPPORTED || (probe == GET_ERROR && sets_mode)) return -1;
        *(int *)arg = (probe == BAD_READBACK || probe == REOPEN_ERROR) ? 0 : sets_mode;
    } else if (request == AX_BIOCSBATCHWRITE) {
        assert(gets_mode == 1 && *(int *)arg == 1);
        sets_mode++;
        if (probe == SET_ERROR) return -1;
    }
    return 0;
}

static void test_bpf_mode(void) {
    for (probe = PROBE_OK; probe <= REOPEN_ERROR; probe++) {
        opens = gets_mode = sets_mode = 0;
        int fd = open_bpf_on_interface("feth1", true);
        assert(opens == ((probe == PROBE_OK || probe == UNSUPPORTED) ? 1 : 2));
        assert(sets_mode == (probe == UNSUPPORTED ? 0 : 1));
        assert(gets_mode == ((probe == UNSUPPORTED || probe == SET_ERROR) ? 1 : 2));
        if (probe == REOPEN_ERROR) {
            assert(fd == -1 && errno == EACCES);
        } else {
            assert(fd >= 0 && g_bpf_batch == (probe == PROBE_OK));
            close(fd);
        }
    }
    probe = PROBE_OK;
    opens = gets_mode = sets_mode = 0;
    int fd = open_bpf_on_interface("feth1", false);
    assert(fd >= 0 && !g_bpf_batch && opens == 1 && !gets_mode && !sets_mode);
    close(fd);
}

static uint8_t injected[2][BPF_RX_BATCH_SIZE];
static size_t injected_size[2], injections;
static int write_fault;
enum { CAPTURE_FD = 12345, SHORT_WRITE = -1 };
static ssize_t mock_write(int fd, const void *data, size_t length) {
    if (fd != CAPTURE_FD) return write(fd, data, length);
    assert(injections < 2 && length <= sizeof(injected[0]));
    memcpy(injected[injections], data, length);
    injected_size[injections++] = length;
    if (write_fault && injections == 1) {
        if (write_fault == SHORT_WRITE) return (ssize_t)length - 1;
        errno = write_fault;
        return -1;
    }
    return (ssize_t)length;
}

static void test_rx_batch(void) {
    g_bpf_fd = CAPTURE_FD;
    g_bpf_batch = true;
    uint8_t data[68] = {0};
    memset(data + 2, 0x11, 17);
    memset(data + 26, 0x22, 19);
    put_le32(data + 48, 19 << 16);
    put_le32(data + 52, 0x80000000);
    put_le32(data + 56, 21 << 16);
    put_le32(data + 64, (48 << 16) | 4);
    uint8_t expected[128] = {0};
    size_t first = append_bpf(expected, 17, 0x11);
    size_t total = first + append_bpf(expected + first, 19, 0x22);
    size_t packets = g_rx_stats.packets, writes_before = g_rx_stats.writes;
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0);
    assert(injections == 1 && injected_size[0] == total && !memcmp(expected, injected[0], total));
    assert(g_rx_stats.packets == packets + 2 && g_rx_stats.writes == writes_before + 1);

    injections = 0;
    put_le32(data + 56, 32 << 16);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == -1);
    assert(injections == 1 && injected_size[0] == first && !memcmp(expected, injected[0], first));
    put_le32(data + 56, 21 << 16);

    const int faults[] = {ENOBUFS, EAGAIN, SHORT_WRITE, EINTR, EINVAL};
    for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
        size_t busy = g_rx_bpf_busy, errors = g_rx_bpf_error;
        packets = g_rx_stats.packets;
        writes_before = g_rx_stats.writes;
        injections = 0;
        write_fault = faults[i];
        bool fatal = write_fault != EAGAIN && write_fault != ENOBUFS;
        assert(forward_rx_packets(data, sizeof(data), 0, 1) == (fatal ? -1 : 0));
        assert(g_bpf_batch_failed == fatal && injections == 1 && g_rx_stats.packets == packets);
        assert(g_rx_stats.writes == writes_before + 1 && g_rx_bpf_busy == busy + (fatal ? 0 : 2));
        assert(g_rx_bpf_error == errors + (fatal ? 2 : 0));
        g_bpf_batch_failed = false;
    }

    // A USB transfer spanning two batches must preserve both order and padding.
    enum { COUNT = 12, STRIDE = 1504, TABLE = COUNT * STRIDE };
    uint8_t large[TABLE + COUNT * 4 + 4] = {0};
    for (int i = 0; i < COUNT; i++) {
        memset(large + i * STRIDE + 2, i + 1, 1500);
        put_le32(large + TABLE + i * 4, 1502 << 16);
    }
    put_le32(large + TABLE + COUNT * 4, ((uint32_t)TABLE << 16) | COUNT);
    injections = 0;
    write_fault = 0;
    assert(forward_rx_packets(large, sizeof(large), 0, 1) == 0 && injections == 2);
    assert(injected_size[0] == 15200 && injected_size[1] == 3040);
    for (int i = 0; i < COUNT; i++) {
        const uint8_t *frame;
        size_t len, consumed;
        assert(next_bpf_frame(injected[i / 10] + (i % 10) * 1520, 1520, &frame, &len, &consumed) == 0);
        assert(len == 1500 && consumed == 1520 && !memcmp(frame, large + i * STRIDE + 2, len));
    }
    injections = 0;
    write_fault = SHORT_WRITE;
    assert(forward_rx_packets(large, sizeof(large), 0, 1) == -1 && injections == 1 && g_bpf_batch_failed);
    g_bpf_batch = g_bpf_batch_failed = false;
    injections = 0;
    write_fault = EINTR;
    put_le32(data + 56, 0);
    assert(forward_rx_packets(data, sizeof(data), 0, 1) == 0 && injections == 2);
    assert(injected_size[1] == 17 && !memcmp(injected[1], data + 2, 17));
    write_fault = 0;
    g_bpf_fd = -1;
}

static void test_rx_padding(void) {
    // Compare the entire BPF record against a separately zeroed reference.
    // Poison the reusable storage so a missed padding byte is observable.
    struct rx_batch batch;
    struct rx_counts counts = {0};
    uint8_t payload[MAX_FRAME_SIZE], expected[sizeof(struct bpf_hdr) + MAX_FRAME_SIZE + BPF_ALIGNMENT];
    g_bpf_batch = true;
    for (size_t length = 14; length <= MAX_FRAME_SIZE; length++) {
        uint8_t tag = (uint8_t)(length % 251 + 1);
        memset(payload, tag, length);
        memset(expected, 0, sizeof(expected));
        size_t bytes = append_bpf(expected, length, tag);
        memset(batch.data, 0xa5, sizeof(expected));
        batch.length = batch.frames = 0;
        assert(deliver_rx_frame(&batch, &counts, payload, length) == 0);
        assert(batch.frames == 1 && batch.length == bytes && !memcmp(batch.data, expected, bytes));
        assert(batch.data[bytes] == 0xa5);
    }
    g_bpf_batch = false;
}

static void test_rx_diagnostics(void) {
    // Use the same callback clock for out-of-order completions. Aborts and
    // empty USB transfers do not become the previous data callback.
    struct rx_slot slots[4] = {0};
    g_rx_outstanding = 4;
    g_last_rx_ticks = 0;
    rx_complete(&slots[1], kIOReturnSuccess, (void *)(uintptr_t)24);
    assert(!slots[1].gap_ticks && g_last_rx_ticks);
    uint64_t last = g_last_rx_ticks;
    rx_complete(&slots[2], kIOReturnAborted, NULL);
    rx_complete(&slots[3], kIOReturnSuccess, NULL);
    assert(g_last_rx_ticks == last);
    rx_complete(&slots[0], kIOReturnSuccess, (void *)(uintptr_t)24);
    assert(slots[0].gap_ticks == g_last_rx_ticks - last && !slots[1].gap_ticks);
    assert(slots[0].completed_ticks == g_last_rx_ticks && slots[1].completed_ticks == last);
    assert(slots[1].pending_after == 3 && slots[0].pending_after == 0 && !g_rx_outstanding);

    struct stats_cursor stats = {.start_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC)};
    FILE *log = tmpfile();
    assert(log);
    log_stats_if_changed(&stats, log); // Drain previous tests' counters.
    long start = ftell(log);
    assert(start >= 0);
    log_stats_if_changed(&stats, log);
    assert(ftell(log) == start); // Idle poll.

    // Include two prefix bytes in each nonempty USB packet length.
    const unsigned lengths[] = {0, 66, 67, 514, 515};
    enum { TABLE = 72 + 72 + 520 + 520 };
    uint8_t data[TABLE + 24] = {0};
    for (size_t i = 0; i < 5; i++)
        put_le32(data + TABLE + 4 * i, 0x80000000u | (lengths[i] << 16));
    put_le32(data + TABLE + 20, (TABLE << 16) | 5);
    mach_timebase_info_data_t scale;
    assert(mach_timebase_info(&scale) == KERN_SUCCESS);
    uint64_t ticks = (200000ULL * scale.denom + scale.numer - 1) / scale.numer;
    assert(forward_rx_packets(data, sizeof(data), ticks / 2, 1) == 0);
    uint8_t one[32] = {0};
    put_le32(one + 24, 0x80000000u | (18 << 16));
    put_le32(one + 28, (24 << 16) | 1);
    assert(forward_rx_packets(one, sizeof(one), ticks, 1) == 0);
    log_stats_if_changed(&stats, log);
    // A new session retains the cumulative totals but starts a fresh window.
    stats.start_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    assert(forward_rx_packets(one, sizeof(one), 0, 1) == 0);
    log_stats_if_changed(&stats, log);
    assert(fseek(log, start, SEEK_SET) == 0);
    char text[2048] = {0};
    size_t n = fread(text, 1, sizeof(text) - 1, log);
    assert(n > 0 && feof(log));
    fclose(log);
    assert(strstr(text, "[DELTA] at=") && strstr(text, " interval-ms="));
    assert(strstr(text, " RX=0 TX=0 RX-errors=5 TX-errors=0 RX-drop=5\n"));
    assert(strstr(text, "len-le64=2 len-65-512=2 len-gt512=1 batches=2 "
                        "max-usb-bytes=1208 max-callback-gap-us=200\n"));
    assert(strstr(text, " RX=0 TX=0 RX-errors=1 TX-errors=0 RX-drop=1\n"));
    assert(strstr(text, "len-le64=1 len-65-512=0 len-gt512=0 batches=1 "
                        "max-usb-bytes=32 max-callback-gap-us=0\n"));
}

static void test_rx_pairs(void) {
    struct stats_cursor cursor = {.start_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC)};
    FILE *log = tmpfile();
    assert(log);
    log_stats_if_changed(&cursor, log);
    long start = ftell(log);
    assert(start >= 0);
    mach_timebase_info_data_t scale;
    assert(mach_timebase_info(&scale) == KERN_SUCCESS);
    uint64_t unit = (100000ULL * scale.denom + scale.numer - 1) / scale.numer;
    uint8_t good[24] = {0}, drop[32] = {0};
    put_le32(good + 16, 16 << 16);
    put_le32(good + 20, (16 << 16) | 1);
    put_le32(drop + 24, 0x80000000u | (18 << 16));
    put_le32(drop + 28, (24 << 16) | 1);
    g_bpf_fd = CAPTURE_FD;
    injections = 0;
    assert(forward_rx_packets(good, sizeof(good), unit, 1) == 0);
    assert(forward_rx_packets(drop, sizeof(drop), 2 * unit, 1) == 0);
    assert(forward_rx_packets(drop, sizeof(drop), 7 * unit, 1) == 0); // No duplicate reference.
    assert(forward_rx_packets(good, sizeof(good), 3 * unit, 1) == 0);
    assert(forward_rx_packets(drop, sizeof(drop), 4 * unit, 1) == 0);
    log_stats_if_changed(&cursor, log);
    injections = 0;
    assert(forward_rx_packets(good, sizeof(good), unit, 1) == 0);
    assert(forward_rx_packets(good, 0, 0, 1) == 0); // ZLP breaks adjacency.
    assert(forward_rx_packets(drop, sizeof(drop), unit, 1) == 0);
    assert(forward_rx_packets(good, sizeof(good), 0, 1) == 0); // First callback has no gap.
    assert(forward_rx_packets(drop, sizeof(drop), unit, 1) == 0);
    log_stats_if_changed(&cursor, log);
    g_bpf_fd = -1;
    assert(fseek(log, start, SEEK_SET) == 0);
    char text[2048] = {0};
    assert(fread(text, 1, sizeof(text) - 1, log) && feof(log));
    fclose(log);
    const char *pair = strstr(text, "[RX-PAIR] at=");
    assert(pair && !strstr(pair + 1, "[RX-PAIR]"));
    assert(strstr(pair, " pairs=2 avg-clean-bytes=24 avg-drop-bytes=32 "
                        "avg-clean-gap-us=200 avg-drop-gap-us=300\n"));
}

static void test_rx_profile(void) {
    // Use actual USB transfer sizes, not the lengths of the embedded frames.
    struct stats_cursor cursor = {.start_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC)};
    FILE *log = tmpfile();
    assert(log);
    log_stats_if_changed(&cursor, log);
    long start = ftell(log);
    assert(start >= 0);
    g_bpf_fd = CAPTURE_FD;
    uint8_t data[USB_RX_BUF_SIZE] = {0};
    const unsigned sizes[] = {24, 2048, 2056, 4096, 4104, 8192, 8200, 16384, 16392, USB_RX_BUF_SIZE};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t len = sizes[i];
        assert(rx_size_bin(len) == i / 2);
        put_le32(data + len - 4, ((len - 8) << 16) | 1);
        put_le32(data + len - 8, 16 << 16);
        injections = 0;
        assert(forward_rx_packets(data, len, 0, i ? 2 : 0) == 0);
        put_le32(data + len - 8, 0x80000000u | (16 << 16));
        assert(forward_rx_packets(data, len, 0, i ? 1 : 0) == 0);
    }
    g_bpf_fd = -1;
    assert(forward_rx_packets(data, 0, 0, 0) == 0);
    log_stats_if_changed(&cursor, log);
    // Timing can fall in a later reporting window than the transfer.
    mach_timebase_info_data_t scale;
    assert(mach_timebase_info(&scale) == KERN_SUCCESS);
    uint64_t ticks = 1000ULL * scale.denom;
    record_rx_timing(ticks, 2 * ticks);
    record_rx_timing(3 * ticks, 6 * ticks);
    log_stats_if_changed(&cursor, log);
    long end = ftell(log);
    log_stats_if_changed(&cursor, log);
    assert(ftell(log) == end && fseek(log, start, SEEK_SET) == 0);
    char text[2048] = {0}, expected[192];
    assert(fread(text, 1, sizeof(text) - 1, log) && feof(log));
    fclose(log);
    const char *queue = strstr(text, "[RX-QUEUE] at=");
    assert(queue && !strstr(queue + 1, "[RX-QUEUE]"));
    assert(strstr(queue, " pending-min=0 empty=2 drop-empty=1 clean=2,2,2,2,2 marked=2,2,2,2,2\n"));
    const char *timing = strstr(queue, "[RX-TIME] at=");
    assert(timing && !strstr(timing + 1, "[RX-TIME]"));
    unsigned ns = 1000 * scale.numer;
    snprintf(expected, sizeof(expected), " samples=2 avg-process-ns=%u max-process-ns=%u "
             "avg-resubmit-ns=%u max-resubmit-ns=%u\n", 2 * ns, 3 * ns, 4 * ns, 6 * ns);
    assert(strstr(timing, expected));
    assert(rx_elapsed_ns(1, 1, (mach_timebase_info_data_t){0}) == -1);
}

static void *publish_test_drops(void *arg) {
    (void)arg;
    const struct rx_counts counts = {.errors = 4, .small = 1, .medium = 2, .large = 1};
    for (int i = 0; i < 120000; i++) {
        g_previous_rx = (struct rx_sample){.bytes = 72, .gap_ticks = 1};
        publish_rx_errors(&counts, 1208, 2, 0);
        atomic_fetch_add_explicit(&g_clean_rx[1][0], 1, memory_order_relaxed);
        if (i % RX_SAMPLE_PERIOD == 0) record_rx_timing(1, 2);
    }
    g_previous_rx.bytes = 0;
    return NULL;
}

static void test_concurrent_reports(void) {
    struct stats_cursor cursor = {.start_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC)};
    FILE *log = tmpfile();
    assert(log);
    log_stats_if_changed(&cursor, log);
    long start = ftell(log);
    assert(start >= 0);
    pthread_t writer;
    assert(pthread_create(&writer, NULL, publish_test_drops, NULL) == 0);
    for (int i = 0; i < 32; i++) {
        usleep(50);
        log_stats_if_changed(&cursor, log);
    }
    assert(pthread_join(writer, NULL) == 0);
    log_stats_if_changed(&cursor, log);
    assert(fseek(log, start, SEEK_SET) == 0);
    char line[512];
    unsigned total = 0, pending = 0, pending_pairs = 0;
    unsigned clean = 0, marked = 0, samples = 0, pending_marked = 0;
    while (fgets(line, sizeof(line), log)) {
        if (!strncmp(line, "[DELTA]", 7)) {
            const char *field = strstr(line, " RX-drop=");
            assert(!pending && !pending_pairs && !pending_marked && field && sscanf(field, " RX-drop=%u", &pending) == 1);
        } else if (!strncmp(line, "[RX-DROP]", 9)) {
            const char *field = strstr(line, " len-le64=");
            unsigned s, m, l, batches;
            assert(field && sscanf(field, " len-le64=%u len-65-512=%u len-gt512=%u batches=%u",
                                   &s, &m, &l, &batches) == 4);
            assert(batches && s == batches && m == 2 * batches && l == batches);
            assert(pending == s + m + l);
            total += pending;
            pending = 0;
            pending_pairs = pending_marked = batches;
        } else if (!strncmp(line, "[RX-PAIR]", 9)) {
            const char *field = strstr(line, " pairs=");
            unsigned pairs;
            assert(field && sscanf(field, " pairs=%u", &pairs) == 1 && pairs && pairs == pending_pairs);
            assert(strstr(field, " avg-clean-bytes=72 avg-drop-bytes=1208 "));
            pending_pairs = 0;
        } else if (!strncmp(line, "[RX-QUEUE]", 10)) {
            const char *field = strstr(line, " pending-min=");
            unsigned min, empty, drop_empty, c, m;
            assert(field && sscanf(field, " pending-min=%u empty=%u drop-empty=%u clean=%u,0,0,0,0 marked=%u",
                                   &min, &empty, &drop_empty, &c, &m) == 5);
            assert(m == pending_marked && m == empty && m == drop_empty && min == (m ? 0 : 1));
            pending_marked = 0;
            clean += c;
            marked += m;
        } else if (!strncmp(line, "[RX-TIME]", 9)) {
            const char *field = strstr(line, " samples=");
            unsigned n;
            assert(field && sscanf(field, " samples=%u", &n) == 1);
            samples += n;
        }
    }
    assert(!pending && !pending_pairs && !pending_marked && total == 480000 && !ferror(log));
    assert(marked == 120000 && clean == 120000 && samples == 119999 / RX_SAMPLE_PERIOD + 1);
    fclose(log);
}

static void test_bpf(void) {
    uint8_t data[128] = {0};
    struct bpf_hdr header = {0};
    size_t minimum = offsetof(struct bpf_hdr, bh_hdrlen) + sizeof(header.bh_hdrlen);
    header.bh_hdrlen = (u_short)minimum;
    header.bh_caplen = header.bh_datalen = 42;
    memcpy(data, &header, minimum);
    memset(data + minimum, 0xab, 42);
    const uint8_t *frame;
    size_t length, consumed;
    assert(next_bpf_frame(data, minimum + 42, &frame, &length, &consumed) == 0);
    assert(frame == data + minimum && length == 42 && frame[0] == 0xab);
    assert(consumed == minimum + 42); // Final record need not have tail padding.
    assert(next_bpf_frame(data, minimum - 1, &frame, &length, &consumed) == -1);
    assert(next_bpf_frame(data, minimum + 41, &frame, &length, &consumed) == -1);
    header.bh_caplen = 41;
    memcpy(data, &header, minimum);
    assert(next_bpf_frame(data, sizeof(data), &frame, &length, &consumed) == -1);
    header.bh_caplen = header.bh_datalen = UINT32_MAX;
    memcpy(data, &header, minimum);
    assert(next_bpf_frame(data, sizeof(data), &frame, &length, &consumed) == -1);
    header.bh_hdrlen = 0;
    memcpy(data, &header, minimum);
    assert(next_bpf_frame(data, sizeof(data), &frame, &length, &consumed) == -1);
}

int main(void) {
    sigset_t alarms;
    sigemptyset(&alarms);
    sigaddset(&alarms, SIGALRM);
    assert(pthread_sigmask(SIG_UNBLOCK, &alarms, NULL) == 0);
    assert((uintptr_t)&g_rx_stats / 128 != (uintptr_t)&g_tx_stats / 128);
    test_link();
    test_tx_batch();
    test_dhcp_tx();
    test_tx();
    test_tx_short_frames();
    test_tx_worker();
    test_tx_relink(AFTER_BPF_READ);
    test_tx_relink(IN_USB_WRITE);
    test_rx();
    test_bpf();
    test_bpf_mode();
    test_rx_batch();
    test_rx_padding();
    test_rx_diagnostics();
    test_rx_pairs();
    test_rx_profile();
    test_concurrent_reports();
    puts("Link modes, USB framing and batching, async RX order, pipe recovery, teardown, error classification, and BPF bounds passed.");
    return 0;
}
