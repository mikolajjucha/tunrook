#pragma once
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <sys/acl.h>
#include <sys/stat.h>
#import <xpc/xpc.h>

#define TR_SERVICE "io.github.mikolajjucha.tunrook.broker"
#define TR_APP "/Applications/Tunrook.app"
#define TR_BIN TR_APP "/Contents/MacOS/"

// Without a Team ID, pin the exact installed code rather than trusting an identifier.
// Only the administrator-installed package may provide the trusted hashes.
static NSString *requirement(NSString *path) {
    SecStaticCodeRef code = NULL;
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:path],
                                    kSecCSDefaultFlags, &code))
        return nil;
    CFDictionaryRef raw = NULL;
    OSStatus rc = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &raw);
    CFRelease(code);
    if (rc)
        return nil;
    NSDictionary *info = CFBridgingRelease(raw);
    NSData *digest = info[(__bridge id)kSecCodeInfoUnique];
    if (digest.length != 20)
        return nil;
    NSMutableString *s = [NSMutableString stringWithString:@"cdhash H\""];
    for (NSUInteger i = 0; i < digest.length; i++)
        [s appendFormat:@"%02x", ((const uint8_t *)digest.bytes)[i]];
    [s appendString:@"\""];
    return s;
}

static BOOL protected_file(NSString *path) {
    struct stat s;
    if (lstat(path.fileSystemRepresentation, &s) || s.st_uid || (s.st_mode & 0022) ||
        (!S_ISREG(s.st_mode) && !S_ISDIR(s.st_mode)))
        return NO;
    acl_t acl = acl_get_file(path.fileSystemRepresentation, ACL_TYPE_EXTENDED);
    if (!acl)
        return errno == ENOENT;
    acl_entry_t entry;
    BOOL empty = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) != 0;
    acl_free(acl);
    return empty;
}
static BOOL protected_install(void) {
    if (!protected_file(@TR_APP))
        return NO;
    __block BOOL ok = YES;
    NSDirectoryEnumerator *files =
        [NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:@TR_APP]
                           includingPropertiesForKeys:nil
                                              options:0
                                         errorHandler:^BOOL(NSURL *url, NSError *error) {
                                           (void)url;
                                           (void)error;
                                           ok = NO;
                                           return NO;
                                         }];
    if (!files)
        return NO;
    for (NSURL *file in files)
        if (!protected_file(file.path))
            return NO;
    return ok;
}
