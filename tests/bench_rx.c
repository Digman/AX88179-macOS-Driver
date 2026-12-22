// Exercise the production RX loop without opening a USB device or a BPF interface.
// Four completions per wake keep the input identical at every tested queue depth.
#include <assert.h>
#include <CoreFoundation/CoreFoundation.h>

#ifdef NDEBUG
#error "The RX benchmark requires assertions"
#endif

static SInt32 simulate_wake(CFRunLoopMode mode, CFTimeInterval seconds, Boolean once);
#define CFRunLoopRunInMode simulate_wake
#define main driver_main
#include "../ax88179_driver.c"
#undef main
#undef CFRunLoopRunInMode

enum { TRANSFERS = 120000, BURST = 4 };
static struct {
    IOAsyncCallback1 callback;
    void *context;
} queue[USB_RX_DEPTH];
static unsigned submitted, completed, producer, consumer;
static size_t transfer_size, drop_offset;
static uint32_t frame_header;

static unsigned next_slot(unsigned *cursor) {
    unsigned slot = *cursor;
    *cursor = slot + 1 == USB_RX_DEPTH ? 0 : slot + 1;
    return slot;
}

static IOReturn queue_read(void *self, UInt8 pipe, void *data, UInt32 size, UInt32 idle,
                           UInt32 timeout, IOAsyncCallback1 callback, void *context) {
    (void)self;
    (void)pipe;
    (void)size;
    (void)idle;
    (void)timeout;
    unsigned slot = next_slot(&producer);
    submitted++;
    assert(data == g_rx_data[slot] && !queue[slot].callback);
    queue[slot].callback = callback;
    queue[slot].context = context;
    return kIOReturnSuccess;
}

static SInt32 simulate_wake(CFRunLoopMode mode, CFTimeInterval seconds, Boolean once) {
    (void)mode;
    (void)seconds;
    (void)once;
    assert(submitted - completed == USB_RX_DEPTH);
    if (completed == TRANSFERS) {
        g_session_active = false;
        return kCFRunLoopRunHandledSource;
    }
    for (unsigned i = 0; i < BURST; i++) {
        unsigned slot = next_slot(&consumer);
        completed++;
        if (drop_offset) {
            uint32_t flags = completed % 100 == 0 ? 0x80000000u : 0;
            uint32_t header = OSSwapHostToLittleInt32(frame_header | flags);
            memcpy(g_rx_data[slot] + drop_offset, &header, sizeof(header));
        }
        assert(queue[slot].callback);
        queue[slot].callback(queue[slot].context, kIOReturnSuccess, (void *)(uintptr_t)transfer_size);
        queue[slot].callback = NULL;
    }
    return kCFRunLoopRunHandledSource;
}

static void measure(unsigned frames, unsigned length, bool drops) {
    size_t stride = (length + 2 + 7) & ~(size_t)7;
    size_t table = frames * stride;
    transfer_size = table + 4 * frames + 4;
    drop_offset = drops ? table : 0;
    frame_header = (length + 2) << 16;
    assert(transfer_size <= USB_RX_BUF_SIZE && table <= UINT16_MAX);
    for (unsigned i = 0; i < USB_RX_DEPTH; i++) {
        memset(g_rx_data[i], 0xa5, table);
        uint32_t header = OSSwapHostToLittleInt32(frame_header);
        for (unsigned j = 0; j < frames; j++)
            memcpy(g_rx_data[i] + table + 4 * j, &header, 4);
        uint32_t footer = OSSwapHostToLittleInt32((uint32_t)(table << 16) | frames);
        memcpy(g_rx_data[i] + transfer_size - 4, &footer, 4);
    }
    struct rx_slot slots[USB_RX_DEPTH];
    struct rx_recovery retry = {0};
    submitted = completed = producer = consumer = 0;
    g_session_active = true;
    uint64_t before = g_rx_stats.packets, errors = g_rx_stats.errors, marked = g_rx_dropped;
    struct rx_timing timing = g_rx_timing;
    uint64_t empty = g_drops.empty;
    uint64_t start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID);
    receive_link(slots, &retry);
    uint64_t ns = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start;
    assert(completed == TRANSFERS && submitted == TRANSFERS + USB_RX_DEPTH);
    unsigned expected = drops ? TRANSFERS / 100 : 0;
    assert(g_rx_stats.packets - before == TRANSFERS * frames - expected);
    assert(g_rx_stats.errors - errors == expected && g_rx_dropped - marked == expected);
    assert(g_rx_timing.samples - timing.samples == 1 + (TRANSFERS - 1) / RX_SAMPLE_PERIOD);
    assert(g_rx_timing.resubmit - timing.resubmit >= g_rx_timing.process - timing.process);
    // Every hundredth callback ends a burst. Only depth four reaches zero.
    assert(g_drops.empty - empty == (USB_RX_DEPTH == BURST ? expected : 0));
    // Retire the last pending mock reads before the stack slots expire.
    for (unsigned i = 0; i < USB_RX_DEPTH; i++) {
        assert(queue[i].callback && slots[i].pending);
        queue[i].callback(queue[i].context, kIOReturnAborted, NULL);
        queue[i].callback = NULL;
    }
    assert(!rx_pending(slots) && g_rx_outstanding == 0);
    printf("depth=%u frames=%u bytes=%u transfers=%u marked=%u cpu-ns/transfer=%.2f\n",
           USB_RX_DEPTH, frames, length, TRANSFERS, expected, ns / (double)TRANSFERS);
}

int main(void) {
    IOUSBInterfaceInterface550 table = {.ReadPipeAsyncTO = queue_read}, *iface = &table;
    g_intf = &iface;
    g_bpf_fd = open("/dev/null", O_WRONLY);
    assert(g_bpf_fd >= 0);
    g_link_ready = g_bpf_batch = true;
    measure(1, 60, false);
    measure(8, 66, false);
    measure(1, 1514, false);
    measure(4, 1514, false);
    measure(8, 1514, false);
    measure(4, 1514, true);
    assert(close(g_bpf_fd) == 0);
    return 0;
}
