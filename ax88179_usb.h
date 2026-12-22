#pragma once

#include <stdbool.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/usb/IOUSBLib.h>
#include <IOUSBHost/AppleUSBDescriptorParsing.h>

static CFMutableDictionaryRef create_device_matching(void) {
    CFMutableDictionaryRef matching = IOServiceMatching(kIOUSBDeviceClassName);
    if (!matching) return NULL;
    SInt32 vendor = 0x0b95, product = 0x1790;
    CFNumberRef v = CFNumberCreate(NULL, kCFNumberSInt32Type, &vendor);
    CFNumberRef p = CFNumberCreate(NULL, kCFNumberSInt32Type, &product);
    if (!v || !p) {
        if (v) CFRelease(v);
        if (p) CFRelease(p);
        CFRelease(matching);
        return NULL;
    }
    CFDictionarySetValue(matching, CFSTR(kUSBVendorID), v);
    CFDictionarySetValue(matching, CFSTR(kUSBProductID), p);
    CFRelease(v);
    CFRelease(p);
    return matching;
}

// AX88179B shares 0b95:1790. Reject conflicting names before creating a USB user client.
static bool legacy_product(CFDictionaryRef properties) {
    CFTypeRef name = CFDictionaryGetValue(properties, CFSTR("USB Product Name"));
    CFTypeRef product = CFDictionaryGetValue(properties, CFSTR("kUSBProductString"));
    return (name || product) && (!name || CFEqual(name, CFSTR("AX88179"))) &&
           (!product || CFEqual(product, CFSTR("AX88179")));
}

// Read cached descriptors before opening the device or issuing any ASIX commands.
// Only the legacy adapter's single vendor interface with bulk IN and OUT is supported.
static bool legacy_interface(IOUSBDeviceInterface182 **dev, IOReturn *error) {
    UInt8 count;
    IOUSBConfigurationDescriptorPtr config = NULL;
    IOReturn kr = (*dev)->GetNumberOfConfigurations(dev, &count);
    if (kr != KERN_SUCCESS) { *error = kr; return false; }
    if (count != 1) return false;
    kr = (*dev)->GetConfigurationDescriptorPtr(dev, 0, &config);
    if (kr != KERN_SUCCESS) { *error = kr; return false; }
    if (!config ||
        config->bLength != sizeof(*config) || config->bDescriptorType != kUSBConfDesc ||
        config->bNumInterfaces != 1 || config->bConfigurationValue != 1) return false;

    const IOUSBInterfaceDescriptor *intf = IOUSBGetNextInterfaceDescriptor(config, NULL);
    if (!intf || intf->bLength != sizeof(*intf) || intf->bInterfaceNumber != 0 ||
        intf->bAlternateSetting != 0 || intf->bInterfaceClass != 0xff ||
        intf->bInterfaceSubClass != 0xff || intf->bInterfaceProtocol != 0 ||
        intf->bNumEndpoints != 3 || IOUSBGetNextInterfaceDescriptor(config, (const IOUSBDescriptorHeader *)intf))
        return false;

    unsigned endpoints = 0;
    bool bulk_in = false, bulk_out = false;
    const IOUSBEndpointDescriptor *ep = NULL;
    while ((ep = IOUSBGetNextEndpointDescriptor(config, intf, (const IOUSBDescriptorHeader *)ep))) {
        if (ep->bLength < sizeof(*ep) || ++endpoints > intf->bNumEndpoints) return false;
        if ((ep->bmAttributes & 3) != kUSBBulk) continue;
        if (ep->bEndpointAddress & 0x80) bulk_in = true;
        else bulk_out = true;
    }
    return endpoints == intf->bNumEndpoints && bulk_in && bulk_out;
}

// Only the driver may ask the system's composite USB client to yield a verified legacy adapter.
// Diagnostics must never displace a running driver. The caller closes and releases the returned device.
// An optional registry ID identifies this enumeration, not the port. Zero means unknown.
static IOUSBDeviceInterface182 **find_and_open_device(bool allow_seize, IOReturn *open_error,
                                                     uint64_t *registry_id) {
    *open_error = KERN_SUCCESS;
    if (registry_id) *registry_id = 0;
    CFMutableDictionaryRef matching = create_device_matching();
    io_iterator_t iterator;
    IOReturn status = matching ? IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator)
                               : kIOReturnNoMemory;
    if (status != KERN_SUCCESS) {
        *open_error = status;
        return NULL;
    }
    IOUSBDeviceInterface182 **dev = NULL;
    io_service_t service;
    while ((service = IOIteratorNext(iterator))) {
        CFMutableDictionaryRef properties = NULL;
        status = IORegistryEntryCreateCFProperties(service, &properties, NULL, 0);
        if (status != KERN_SUCCESS || !properties) {
            *open_error = status == KERN_SUCCESS ? kIOReturnError : status;
            IOObjectRelease(service);
            continue;
        }
        bool legacy = legacy_product(properties);
        CFRelease(properties);
        if (!legacy) {
            IOObjectRelease(service);
            continue;
        }
        uint64_t id = 0;
        if (registry_id && IORegistryEntryGetRegistryEntryID(service, &id) != KERN_SUCCESS) id = 0;
        IOCFPlugInInterface **plugin = NULL;
        SInt32 score;
        IOReturn kr = IOCreatePlugInInterfaceForService(service, kIOUSBDeviceUserClientTypeID,
                                                       kIOCFPlugInInterfaceID, &plugin, &score);
        IOObjectRelease(service);
        if (kr != KERN_SUCCESS || !plugin) {
            *open_error = kr == KERN_SUCCESS ? kIOReturnError : kr;
            continue;
        }
        HRESULT result = (*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID182), (LPVOID *)&dev);
        (*plugin)->Release(plugin);
        if (result != S_OK || !dev) {
            dev = NULL;
            *open_error = kIOReturnError;
            continue;
        }
        if (legacy_interface(dev, open_error)) {
            kr = (*dev)->USBDeviceOpen(dev);
            if (kr == kIOReturnExclusiveAccess && allow_seize) kr = (*dev)->USBDeviceOpenSeize(dev);
            if (kr == KERN_SUCCESS) {
                *open_error = KERN_SUCCESS;
                if (registry_id) *registry_id = id;
                break;
            }
            *open_error = kr;
        }
        (*dev)->Release(dev);
        dev = NULL;
    }
    IOObjectRelease(iterator);
    return dev;
}
