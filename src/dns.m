#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>

// The temporary service belongs to this store session. Closing the session
// (including on helper exit) removes it without rewriting existing services.
SCDynamicStoreRef tunrook_dns_start(const uint8_t *bytes, size_t length) {
    @autoreleasepool {
        NSData *data = [NSData dataWithBytes:bytes length:length];
        NSDictionary *settings = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (!settings || ![settings[@"servers"] count]) return NULL;
        NSArray *matches = settings[@"routes"];
        if (!matches.count) matches = @[@""];
        NSNumber *order = settings[@"order"] ?: @1;
        NSMutableArray *orders = [NSMutableArray arrayWithCapacity:matches.count];
        for (NSUInteger i = 0; i < matches.count; i++) [orders addObject:order];
        NSMutableDictionary *dns = [@{
            (__bridge id)kSCPropNetDNSServerAddresses: settings[@"servers"],
            (__bridge id)kSCPropNetDNSSupplementalMatchDomains: matches,
            (__bridge id)kSCPropNetDNSSupplementalMatchOrders: orders,
            (__bridge id)kSCPropNetDNSSearchOrder: order
        } mutableCopy];
        if ([settings[@"domains"] count])
            dns[(__bridge id)kSCPropNetDNSSearchDomains] = settings[@"domains"];
        SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("Tunrook OpenVPN"), NULL, NULL);
        if (!store) return NULL;
        NSString *key = [NSString stringWithFormat:@"State:/Network/Service/%@/DNS", NSUUID.UUID.UUIDString];
        if (!SCDynamicStoreAddTemporaryValue(store, (__bridge CFStringRef)key, (__bridge CFDictionaryRef)dns)) {
            CFRelease(store);
            return NULL;
        }
        return store;
    }
}
void tunrook_dns_stop(SCDynamicStoreRef store) {
    CFRelease(store);
}
