#import <Foundation/Foundation.h>
#import <Security/Security.h>

// One generic password per profile. Listing accounts never asks for secret bytes.
static NSMutableDictionary *query(int kind, const char *account) {
    NSMutableDictionary *q = [@{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : kind == 2 ? @"io.github.mikolajjucha.tunrook.ipsec"
        : kind                                   ? @"io.github.mikolajjucha.tunrook.openvpn"
                                                 : @"io.github.mikolajjucha.tunrook.wireguard"
    } mutableCopy];
    if (account)
        q[(__bridge id)kSecAttrAccount] = @(account);
    return q;
}
int profile_accounts(int kind, void (*receive)(void *, const void *, size_t), void *ctx) {
    @autoreleasepool {
        NSMutableDictionary *q = query(kind, NULL);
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
int profile_add(int kind, const char *account, const void *bytes, size_t size) {
    @autoreleasepool {
        NSMutableDictionary *q = query(kind, account);
        q[(__bridge id)kSecValueData] = [NSData dataWithBytes:bytes length:size];
        return SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    }
}
int profile_read(int kind, const char *account, void (*receive)(void *, const void *, size_t),
                 void *ctx) {
    @autoreleasepool {
        NSMutableDictionary *q = query(kind, account);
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
int profile_remove(int kind, const char *account) {
    @autoreleasepool {
        return SecItemDelete((__bridge CFDictionaryRef)query(kind, account));
    }
}

#import "credential.h"
#import <CommonCrypto/CommonDigest.h>

// Credentials are independent of configuration items. Neither account names
// nor labels contain usernames or passwords. Bind each secret to the exact
// configuration in case another import reuses the same display name.
static NSMutableDictionary *login_query(NSString *account) {
    return [@{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : @"io.github.mikolajjucha.tunrook.signin.v1",
        (__bridge id)kSecAttrAccount : account,
        (__bridge id)kSecAttrSynchronizable : @NO
    } mutableCopy];
}
static BOOL forget(NSString *account) {
    OSStatus rc = SecItemDelete((__bridge CFDictionaryRef)login_query(account));
    return rc == errSecSuccess || rc == errSecItemNotFound;
}
@implementation TRCredential {
    NSString *_account;
    unsigned char _binding[CC_SHA256_DIGEST_LENGTH];
    NSMutableData *_pending;
}
- (instancetype)initWithAccount:(NSString *)account profile:(const void *)bytes size:(size_t)size {
    if ((self = [super init])) {
        _account = [account copy];
        CC_SHA256(bytes, (CC_LONG)size, _binding);
    }
    return self;
}
- (void)clear {
    [_pending resetBytesInRange:NSMakeRange(0, _pending.length)];
    _pending = nil;
}
- (void)dealloc {
    [self clear];
}
- (BOOL)restoreUser:(char *)user password:(char *)password capacity:(size_t)capacity {
    if (_attempted)
        return NO;
    _attempted = YES;
    NSMutableDictionary *q = login_query(_account);
    q[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef found = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &found) != errSecSuccess)
        return NO;
    NSData *data = CFBridgingRelease(found);
    if (data.length <= sizeof(_binding) + 1 || memcmp(data.bytes, _binding, sizeof(_binding)))
        return NO;
    const unsigned char *start = (const unsigned char *)data.bytes + sizeof(_binding);
    size_t length = data.length - sizeof(_binding);
    const unsigned char *sep = memchr(start, 0, length);
    if (!sep)
        return NO;
    size_t u = sep - start, p = length - u - 1;
    if ((user != NULL) != (u != 0) || u >= capacity || !p || p >= capacity || memchr(sep + 1, 0, p))
        return NO;
    if (user) {
        memcpy(user, start, u);
        user[u] = 0;
    }
    memcpy(password, sep + 1, p);
    password[p] = 0;
    _reused = YES;
    return YES;
}
- (void)stageUser:(const char *)user password:(const char *)password {
    [self clear];
    _attempted = YES;
    if (!password || !*password)
        return;
    size_t u = user ? strlen(user) : 0, p = strlen(password);
    if (u > 512 || p > 512)
        return;
    _pending = [NSMutableData dataWithCapacity:sizeof(_binding) + u + 1 + p];
    [_pending appendBytes:_binding length:sizeof(_binding)];
    [_pending appendBytes:user ?: "" length:u + 1];
    [_pending appendBytes:password length:p];
}
- (BOOL)reject {
    [self clear];
    if (!_reused)
        return YES;
    _reused = NO;
    return forget(_account);
}
- (BOOL)commit {
    _attempted = NO;
    _reused = NO;
    if (!_pending)
        return YES;
    NSMutableDictionary *q = login_query(_account);
    NSDictionary *value = @{(__bridge id)kSecValueData : _pending};
    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)q, (__bridge CFDictionaryRef)value);
    if (status == errSecItemNotFound) {
        [q addEntriesFromDictionary:value];
        status = SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    }
    [self clear];
    return status == errSecSuccess;
}
@end

void *credential_create(const char *account, const void *bytes, size_t size) {
    @autoreleasepool {
        return (__bridge_retained void *)[[TRCredential alloc] initWithAccount:@(account)
                                                                       profile:bytes
                                                                          size:size];
    }
}
int credential_finish(void *opaque, int connected) {
    @autoreleasepool {
        TRCredential *entry = (__bridge TRCredential *)opaque;
        return connected ? [entry commit] : [entry reject];
    }
}
void credential_release(void *opaque) { CFRelease(opaque); }
int credential_forget(const char *account) {
    @autoreleasepool {
        return forget(@(account));
    }
}
int credential_exists(const char *account) {
    @autoreleasepool {
        NSMutableDictionary *q = login_query(@(account));
        q[(__bridge id)kSecReturnAttributes] = @YES;
        CFTypeRef result = NULL;
        OSStatus rc = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
        if (result)
            CFRelease(result);
        return rc == errSecSuccess;
    }
}

int profile_replace(int kind, const char *previous, const char *account, const void *bytes,
                    size_t size) {
    @autoreleasepool {
        NSDictionary *changes = @{
            (__bridge id)kSecAttrAccount : @(account),
            (__bridge id)kSecValueData : [NSData dataWithBytes:bytes length:size]
        };
        return SecItemUpdate((__bridge CFDictionaryRef)query(kind, previous),
                             (__bridge CFDictionaryRef)changes);
    }
}
