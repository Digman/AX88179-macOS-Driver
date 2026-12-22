#include <assert.h>
#include <stdio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/usb/IOUSBLib.h>

// Exercise the real descriptor parser, replacing only IOKit discovery and device calls.
static uint8_t config[] = {
    9, 2, 39, 0, 1, 1, 0, 0x80, 50,
    9, 4, 0, 0, 3, 0xff, 0xff, 0, 0,
    7, 5, 0x81, 2, 0, 2, 0,
    7, 5, 0x02, 2, 0, 2, 0,
    7, 5, 0x83, 3, 8, 0, 4
};
static uint8_t superspeed[] = {
    9, 2, 57, 0, 1, 1, 0, 0x80, 50,
    9, 4, 0, 0, 3, 0xff, 0xff, 0, 0,
    7, 5, 0x81, 2, 0, 4, 0, 6, 48, 3, 0, 0, 0,
    7, 5, 0x02, 2, 0, 4, 0, 6, 48, 3, 0, 0, 0,
    7, 5, 0x83, 3, 8, 0, 4, 6, 48, 0, 0, 8, 0
};
static uint8_t *active_config = config;
static unsigned opens, seizes, releases, plugins;
static UInt8 configurations = 1;
static IOReturn descriptor_error, open_error;
static IOReturn device_count(void *self, UInt8 *count) {
    (void)self;
    *count = configurations;
    return KERN_SUCCESS;
}
static IOReturn descriptor(void *self, UInt8 index, IOUSBConfigurationDescriptorPtr *out) {
    (void)self;
    assert(index == 0);
    *out = (IOUSBConfigurationDescriptorPtr)active_config;
    return descriptor_error;
}
static IOReturn open_device(void *self) { (void)self; opens++; return open_error; }
static IOReturn seize(void *self) { (void)self; seizes++; return KERN_SUCCESS; }
static ULONG release(void *self) { (void)self; releases++; return 0; }
static IOUSBDeviceInterface182 device_table = {
    .GetNumberOfConfigurations = device_count, .GetConfigurationDescriptorPtr = descriptor,
    .USBDeviceOpen = open_device, .USBDeviceOpenSeize = seize, .Release = release
};
static IOUSBDeviceInterface182 *device = &device_table;
static HRESULT query(void *self, REFIID uuid, LPVOID *out) {
    (void)self; (void)uuid;
    *out = &device;
    return S_OK;
}
static IOCFPlugInInterface plugin_table = { .QueryInterface = query, .Release = release };
static IOCFPlugInInterface *plugin = &plugin_table;
static unsigned index_in_list, total;
static CFStringRef names[4];
static kern_return_t fake_services(CFDictionaryRef dict, io_iterator_t *it) {
    int vid, pid;
    assert(CFNumberGetValue(CFDictionaryGetValue(dict, CFSTR("idVendor")), kCFNumberIntType, &vid));
    assert(CFNumberGetValue(CFDictionaryGetValue(dict, CFSTR("idProduct")), kCFNumberIntType, &pid));
    assert(vid == 0x0b95 && pid == 0x1790);
    CFRelease(dict);
    index_in_list = 0;
    *it = 42;
    return KERN_SUCCESS;
}
static io_service_t next_device(io_iterator_t it) {
    assert(it == 42);
    return index_in_list < total ? ++index_in_list : 0;
}
static kern_return_t fake_properties(io_service_t service, CFMutableDictionaryRef *dict) {
    *dict = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (names[service - 1]) CFDictionarySetValue(*dict, CFSTR("USB Product Name"), names[service - 1]);
    return KERN_SUCCESS;
}
static IOReturn make_plugin(io_service_t service, IOCFPlugInInterface ***out, SInt32 *score) {
    assert(CFEqual(names[service - 1], CFSTR("AX88179")));
    plugins++;
    *score = 1;
    *out = &plugin;
    return KERN_SUCCESS;
}
static bool missing_id;
static kern_return_t fake_id(io_service_t service, uint64_t *id) {
    *id = 0x100000000ULL + service;
    return missing_id ? kIOReturnNoDevice : KERN_SUCCESS;
}
#define IORegistryEntryGetRegistryEntryID fake_id
#define IOServiceGetMatchingServices(port, dict, it) fake_services(dict, it)
#define IOIteratorNext next_device
#define IOObjectRelease(obj) ((void)(obj))
#define IORegistryEntryCreateCFProperties(s, p, a, o) fake_properties(s, p)
#define IOCreatePlugInInterfaceForService(s, type, uuid, out, score) make_plugin(s, out, score)
#include "../ax88179_usb.h"

int main(void) {
    IOReturn error;
    uint64_t id = 99;
    names[0] = CFSTR("AX88179B");
    names[1] = CFSTR("AX88179A");
    names[2] = NULL;
    names[3] = CFSTR("AX88179");
    total = 3;
    assert(!find_and_open_device(true, &error, &id) && !id && !plugins && !opens && !seizes);
    total = 4;
    assert(find_and_open_device(true, &error, &id) == &device && plugins == 1 && opens == 1 && !seizes);
    assert(error == KERN_SUCCESS && id == 0x100000004ULL);
    (*device).Release(&device);

    active_config = superspeed;
    missing_id = true;
    assert(find_and_open_device(true, &error, &id) == &device && !id && opens == 2 && !seizes);
    missing_id = false;
    (*device).Release(&device);
    active_config = config;
    CFMutableDictionaryRef info;
    fake_properties(4, &info);
    CFDictionarySetValue(info, CFSTR("kUSBProductString"), CFSTR("AX88179B"));
    assert(!legacy_product(info));
    CFDictionaryRemoveValue(info, CFSTR("USB Product Name"));
    CFDictionarySetValue(info, CFSTR("kUSBProductString"), CFSTR("AX88179"));
    assert(legacy_product(info));
    CFRelease(info);

    opens = releases = 0;
    configurations = 2;
    assert(!find_and_open_device(true, &error, &id) && !opens && !seizes && releases == 2);
    configurations = 1;
    // Same product string, wrong class, subclass, protocol, topology, or truncated endpoints.
    const uint8_t mutations[][2] = {{14,2}, {15,13}, {16,1}, {4,2}, {13,2}, {2,32}, {27,0x82}, {21,3}};
    for (size_t i = 0; i < sizeof(mutations) / sizeof(mutations[0]); i++) {
        uint8_t offset = mutations[i][0], saved = config[offset];
        config[offset] = mutations[i][1];
        assert(!find_and_open_device(true, &error, &id) && !opens && !seizes);
        config[offset] = saved;
    }
    descriptor_error = kIOReturnNoDevice;
    assert(!find_and_open_device(true, &error, &id) && error == descriptor_error && !opens && !seizes);
    descriptor_error = KERN_SUCCESS;
    open_error = kIOReturnExclusiveAccess;
    assert(!find_and_open_device(false, &error, NULL) && error == open_error && opens == 1 && !seizes);
    assert(find_and_open_device(true, &error, &id) == &device && opens == 2 && seizes == 1);
    assert(id == 0x100000004ULL);
    (*device).Release(&device);
    open_error = kIOReturnNotReady;
    assert(!find_and_open_device(true, &error, &id) && !id && error == open_error && seizes == 1);
    puts("Mixed AX88179/B/A, NCM rejection, descriptor errors and exclusive access passed.");
    return 0;
}
