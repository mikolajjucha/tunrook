// Use real Dynamic Store sessions, intercept each write before it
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
    if (writes==1) {
        assert(([dns[@"SupplementalMatchDomains"] isEqual:@[@"lab.test",@"apps.test"]]));
        assert(([dns[@"SupplementalMatchOrders"] isEqual:@[@2,@2]]));
        assert([dns[@"SearchOrder"] isEqual:@2]);
        writes++;
        return true;
    }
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
        const uint8_t split[] = "{\"servers\":[\"10.0.0.53\",\"fd00::53\"],\"domains\":[\"corp.test\"],\"routes\":[\"lab.test\",\"apps.test\"],\"order\":2}";
        store=tunrook_dns_start(split,sizeof(split)-1);
        assert(store);
        tunrook_dns_stop(store);
        assert(!tunrook_dns_start(bytes, sizeof(bytes)-1));
        assert(writes == 3);
        puts("OpenVPN global and split DNS dictionaries and rejected write passed.");
    }
}
