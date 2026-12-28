#import <Foundation/Foundation.h>
#import <Security/Security.h>

// One generic password per profile. Listing accounts never asks for secret bytes.
static NSMutableDictionary *query(const char *account) {
    NSMutableDictionary *q = [@{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : @"io.github.mikolajjucha.tunrook.wireguard"
    } mutableCopy];
    if (account)
        q[(__bridge id)kSecAttrAccount] = @(account);
    return q;
}
int wg_accounts(void (*receive)(void *, const void *, size_t), void *ctx) {
    @autoreleasepool {
        NSMutableDictionary *q = query(NULL);
        q[(__bridge id)kSecReturnAttributes] = @YES;
        q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
        CFTypeRef found = NULL;
        OSStatus rc = SecItemCopyMatching((__bridge CFDictionaryRef)q, &found);
        if (rc == errSecItemNotFound)
            return 0;
        if (rc)
            return rc;
        NSArray *items = CFBridgingRelease(found);
        for (NSDictionary *item in items) {
            NSData *name =
                [item[(__bridge id)kSecAttrAccount] dataUsingEncoding:NSUTF8StringEncoding];
            if (name.length)
                receive(ctx, name.bytes, name.length);
        }
        return 0;
    }
}
int wg_add(const char *account, const void *bytes, size_t size) {
    @autoreleasepool {
        NSMutableDictionary *q = query(account);
        q[(__bridge id)kSecValueData] = [NSData dataWithBytes:bytes length:size];
        return SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    }
}
int wg_read(const char *account, void (*receive)(void *, const void *, size_t), void *ctx) {
    @autoreleasepool {
        NSMutableDictionary *q = query(account);
        q[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef found = NULL;
        OSStatus rc = SecItemCopyMatching((__bridge CFDictionaryRef)q, &found);
        if (rc)
            return rc;
        NSData *data = CFBridgingRelease(found);
        if (data.length)
            receive(ctx, data.bytes, data.length);
        return 0;
    }
}
int wg_remove(const char *account) {
    @autoreleasepool {
        return SecItemDelete((__bridge CFDictionaryRef)query(account));
    }
}
