#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libkern/OSByteOrder.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include "../ax88179_usb.h"

#define AX_ACCESS_MAC           0x01
#define AX_ACCESS_PHY           0x02
#define AX88179_PHY_ID          0x03

#define AX_PHYPWR_RSTCTL_IPRL 0x0020

#define GENERAL_STATUS          0x03

static int ax_read_cmd(IOUSBDeviceInterface182 **dev, uint8_t cmd, uint16_t value, uint16_t index, uint16_t len, void *data) {
    IOUSBDevRequestTO req = {0};
    req.bmRequestType = 0xC0;
    req.bRequest = cmd;
    req.wValue = value;
    req.wIndex = index;
    req.wLength = len;
    req.pData = data;
    req.noDataTimeout = 500;
    req.completionTimeout = 1000;
    IOReturn kr = (*dev)->DeviceRequestTO(dev, &req);
    if (kr != kIOReturnSuccess || req.wLenDone != len) {
        fprintf(stderr, "USB request reg=0x%04x failed: 0x%08x (%u/%u bytes)\n", value, kr, req.wLenDone, len);
        return -1;
    }
    return 0;
}

static int ax_write_cmd(IOUSBDeviceInterface182 **dev, uint8_t cmd, uint16_t value, uint16_t index, uint16_t len, const void *data) {
    IOUSBDevRequestTO req = {0};
    req.bmRequestType = 0x40;
    req.bRequest = cmd;
    req.wValue = value;
    req.wIndex = index;
    req.wLength = len;
    req.pData = (void *)data;
    req.noDataTimeout = 500;
    req.completionTimeout = 1000;
    IOReturn kr = (*dev)->DeviceRequestTO(dev, &req);
    if (kr != kIOReturnSuccess || req.wLenDone != len) {
        fprintf(stderr, "USB request reg=0x%04x failed: 0x%08x (%u/%u bytes)\n", value, kr, req.wLenDone, len);
        return -1;
    }
    return 0;
}

static int ax_mdio_read(IOUSBDeviceInterface182 **dev, uint16_t reg, uint16_t *value) {
    uint16_t raw;
    if (ax_read_cmd(dev, AX_ACCESS_PHY, AX88179_PHY_ID, reg, 2, &raw) != 0) return -1;
    *value = OSSwapLittleToHostInt16(raw);
    return 0;
}

int main(void) {
    if (geteuid() != 0) { fprintf(stderr, "Run with sudo.\n"); return 1; }
    IOReturn error;
    IOUSBDeviceInterface182 **dev = find_and_open_device(false, &error, NULL);
    if (!dev) {
        if (error != KERN_SUCCESS)
            fprintf(stderr, "Cannot open legacy AX88179 (0x%08x); stop the driver before diagnostics.\n", error);
        else
            fprintf(stderr, "No supported legacy AX88179 USB adapter found.\n");
        return 1;
    }
    int result = 1;

    // Power up PHY and MAC clock only if not already active.
    uint16_t pwr = 0;
    if (ax_read_cmd(dev, AX_ACCESS_MAC, 0x26, 2, 2, &pwr) != 0) goto done;
    if (!(OSSwapLittleToHostInt16(pwr) & AX_PHYPWR_RSTCTL_IPRL)) {
        pwr = OSSwapHostToLittleInt16(AX_PHYPWR_RSTCTL_IPRL);
        if (ax_write_cmd(dev, AX_ACCESS_MAC, 0x26, 2, 2, &pwr) != 0) goto done;
        usleep(100000);
    }
    uint8_t clk = 0;
    if (ax_read_cmd(dev, AX_ACCESS_MAC, 0x33, 1, 1, &clk) != 0) goto done;
    if ((clk & 0x03) != 0x03) {
        clk = 0x03;
        if (ax_write_cmd(dev, AX_ACCESS_MAC, 0x33, 1, 1, &clk) != 0) goto done;
        usleep(50000);
    }

    uint8_t gen_status = 0;
    if (ax_read_cmd(dev, AX_ACCESS_MAC, GENERAL_STATUS, 1, 1, &gen_status) != 0) goto done;
    printf("GENERAL_STATUS = 0x%02X\n", gen_status);

    // Read MII registers
    printf("\n=== MII PHY Registers (PHY ID %d) ===\n", AX88179_PHY_ID);
    for (int r = 0; r <= 18; r++) {
        uint16_t v;
        if (ax_mdio_read(dev, r, &v) != 0) goto done;
        printf("Reg 0x%02X (%2d): 0x%04X\n", r, r, v);
    }

    result = 0;
done:
    (*dev)->USBDeviceClose(dev);
    (*dev)->Release(dev);
    return result;
}
