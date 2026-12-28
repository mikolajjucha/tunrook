// Use real Dynamic Store sessions, intercept the single write before it
// touches system DNS. Verify the service and resolver payload.
#import <SystemConfiguration/SystemConfiguration.h>
#import <Foundation/Foundation.h>
#include <assert.h>

static int writes;
static Boolean checkWrite(SCDynamicStoreRef store, CFStringRef key, CFPropertyListRef value) {
    assert(store);
    NSString *name = (__bridge NSString *)key;
    assert([name hasPrefix:@"State:/Network/Service/"] && [name hasSuffix:@"/DNS"]);
    NSDictionary *dns = (__bridge NSDictionary *)value;
    assert(([dns[@"ServerAddresses"] isEqual:@[@"10.0.0.53", @"fd00::53"]]));
    assert([dns[@"SearchDomains"] isEqual:@[@"corp.test"]]);
    assert([dns[@"SupplementalMatchDomains"] isEqual:@[@""]]);
    assert([dns[@"SupplementalMatchOrders"] isEqual:@[@1]]);
    return ++writes == 1;
}
#define SCDynamicStoreAddTemporaryValue checkWrite
#import "../src/dns.m"

int main(void) {
    @autoreleasepool {
        const uint8_t bytes[] = "{\"servers\":[\"10.0.0.53\",\"fd00::53\"],\"domains\":[\"corp.test\"]}";
        SCDynamicStoreRef store = tunrook_dns_start(bytes, sizeof(bytes)-1);
        assert(store);
        tunrook_dns_stop(store);
        assert(!tunrook_dns_start(bytes, sizeof(bytes)-1));
        assert(writes == 2);
        puts("OpenVPN DNS dictionary and rejected write passed.");
    }
}
