#include <SystemConfiguration/SystemConfiguration.h>
#include <assert.h>
#include <copyfile.h>
#include <stdio.h>
#include <unistd.h>
static SCPreferencesRef store;
static unsigned commits, applies, syncs;
static Boolean fail_commit, fail_apply, stale_lock_once, fail_lock;
static SCPreferencesRef test_preferences(CFAllocatorRef a, CFStringRef n, CFStringRef p) {
    (void)a; (void)n; (void)p; return (SCPreferencesRef)CFRetain(store);
}
static Boolean test_lock(SCPreferencesRef p) {
    (void)p;
    if (fail_lock) return false;
    if (stale_lock_once) { stale_lock_once = false; return false; }
    return true;
}
static Boolean test_unlock(SCPreferencesRef p) { (void)p; return true; }
static int test_sc_error(void) { return !fail_lock ? kSCStatusStale : kSCStatusFailed; }
static void test_sync(SCPreferencesRef p) { (void)p; syncs++; }
static Boolean test_commit(SCPreferencesRef p) { (void)p; commits++; return !fail_commit; }
static Boolean test_apply(SCPreferencesRef p) { (void)p; applies++; return !fail_apply; }
#define SCPreferencesCreate test_preferences
#define SCPreferencesLock(p,w) test_lock(p)
#define SCPreferencesUnlock test_unlock
#define SCPreferencesSynchronize test_sync
#define SCError test_sc_error
#define SCPreferencesCommitChanges test_commit
#define SCPreferencesApplyChanges test_apply
#define main driver_main
#include "../ax88179_driver.c"
#undef main
#undef SCPreferencesCreate

int main(void) {
    char path[] = "/private/tmp/ax88179-network.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0); close(fd);
    assert(copyfile("tests/fixtures/network.plist", path, NULL, COPYFILE_DATA) == 0);
    CFStringRef prefs_id = CFStringCreateWithCString(NULL, path, kCFStringEncodingUTF8);
    store = SCPreferencesCreate(NULL, CFSTR("isolated network test"), prefs_id);
    assert(store);
    SCNetworkServiceRef first = copy_feth_service(store, NULL);
    assert(first);
    CFStringRef location = CFEqual(SCNetworkServiceGetName(first), CFSTR("Home")) ? CFSTR("/Sets/Office") : CFSTR("/Sets/Home");
    assert(SCPreferencesSetValue(store, CFSTR("CurrentSet"), location));
    SCNetworkSetRef set = SCNetworkSetCopyCurrent(store);
    SCNetworkServiceRef active = copy_feth_service(store, set);
    assert(active && !CFEqual(active, first));
    // Never enable or disable an unrelated service just because it also uses feth0.
    assert(configure_network_service(-1, NULL) == -1 && configure_network_service(1, NULL) == -1);
    assert(commits == 0 && applies == 0 && SCNetworkServiceGetEnabled(active));
    assert(SCNetworkServiceSetName(active, CFSTR("AX88179 USB (feth0)")));
    assert(configure_network_service(1, NULL) == 0 && commits == 0);
    assert(CFEqual(SCNetworkServiceGetName(active), CFSTR("AX88179 USB (feth0)")));
    assert(SCNetworkServiceSetName(active, CFSTR("AX88179")));
    assert(configure_network_service(1, NULL) == 0 && commits == 0);
    assert(CFEqual(SCNetworkServiceGetName(active), CFSTR("AX88179")));
    assert(SCNetworkServiceSetName(active, AX_NETWORK_NAME));
    CFPropertyListRef before = CFPropertyListCreateDeepCopy(NULL, SCPreferencesGetValue(store, CFSTR("NetworkServices")), kCFPropertyListImmutable);
    assert(configure_network_service(0, NULL) == 0 && configure_network_service(1, NULL) == 0);
    assert(commits == 0 && applies == 0 && CFEqual(before, SCPreferencesGetValue(store, CFSTR("NetworkServices"))));
    assert(configure_network_service(-1, NULL) == 0);
    assert(!SCNetworkServiceGetEnabled(active) && SCNetworkServiceGetEnabled(first));
    unsigned old_commits = commits;
    assert(configure_network_service(1, "unexpected-service-id") == -1);
    assert(commits == old_commits && !SCNetworkServiceGetEnabled(active));
    char id[128];
    assert(CFStringGetCString(SCNetworkServiceGetServiceID(active), id, sizeof(id), kCFStringEncodingUTF8));
    assert(configure_network_service(1, id) == 0 && SCNetworkServiceGetEnabled(active));
    assert(configure_network_service(-1, id) == 0 && !SCNetworkServiceGetEnabled(active));
    old_commits = commits;
    // Disabled existing services warn without triggering a launchd crash loop or mutating settings.
    assert(configure_network_service(0, NULL) == 0 && !SCNetworkServiceGetEnabled(active) && commits == old_commits);
    stale_lock_once = true;
    assert(configure_network_service(0, NULL) == 0 && syncs == 1);
    fail_lock = true;
    assert(configure_network_service(0, NULL) == -1);
    fail_lock = false;
    assert(configure_network_service(1, NULL) == 0 && SCNetworkServiceGetEnabled(active));
    fail_commit = true;
    unsigned old_applies = applies;
    assert(configure_network_service(-1, NULL) == -1 && applies == old_applies);
    fail_commit = false;
    assert(configure_network_service(1, NULL) == 0);
    fail_apply = true;
    assert(configure_network_service(-1, NULL) == -1);
    fail_apply = false;
    CFRelease(before); CFRelease(active); CFRelease(set); CFRelease(first); CFRelease(store);

    // First-time service creation uses a separate empty preferences fixture.
    assert(copyfile("tests/fixtures/network.plist", path, NULL, COPYFILE_DATA) == 0);
    store = SCPreferencesCreate(NULL, CFSTR("isolated fresh setup"), prefs_id);
    assert(SCPreferencesRemoveValue(store, CFSTR("NetworkServices")));
    assert(SCPreferencesPathRemoveValue(store, CFSTR("/Sets/Office/Network/Service")));
    assert(SCPreferencesPathRemoveValue(store, CFSTR("/Sets/Home/Network/Service")));
    assert(configure_network_service(0, NULL) == -1);
    assert(configure_network_service(1, NULL) == 0);
    active = copy_feth_service(store, NULL);
    assert(active && CFEqual(SCNetworkServiceGetName(active), CFSTR("AX88179 USB")));
    SCNetworkProtocolRef ipv4 = SCNetworkServiceCopyProtocol(active, kSCNetworkProtocolTypeIPv4);
    SCNetworkProtocolRef ipv6 = SCNetworkServiceCopyProtocol(active, kSCNetworkProtocolTypeIPv6);
    assert(ipv4 && ipv6);
    assert(CFEqual(CFDictionaryGetValue(SCNetworkProtocolGetConfiguration(ipv4), kSCPropNetIPv4ConfigMethod), kSCValNetIPv4ConfigMethodDHCP));
    assert(CFEqual(CFDictionaryGetValue(SCNetworkProtocolGetConfiguration(ipv6), kSCPropNetIPv6ConfigMethod), kSCValNetIPv6ConfigMethodAutomatic));
    CFRelease(ipv4); CFRelease(ipv6); CFRelease(active); CFRelease(store); CFRelease(prefs_id);
    unlink(path);
    puts("Active locations, manual configuration preservation, setup failures, and DHCP/IPv6 defaults passed.");
}
