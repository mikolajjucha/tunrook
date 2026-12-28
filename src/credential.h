#pragma once
#import <Foundation/Foundation.h>

// Owned by a single connection worker. The UI can stage a new sign-in, but
// the worker commits it only after the tunnel has actually come up.
@interface TRCredential : NSObject
@property(nonatomic, readonly) BOOL reused;
@property(nonatomic, readonly) BOOL attempted;
- (BOOL)restoreUser:(char *)user password:(char *)password capacity:(size_t)capacity;
- (void)stageUser:(const char *)user password:(const char *)password;
- (BOOL)reject;
- (BOOL)commit;
@end

int signin_prompt(const char *title, const char *profile, const char *label, char *user,
                  char *password, size_t capacity, void *credential, int connect);
