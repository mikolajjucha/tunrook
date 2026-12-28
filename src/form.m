#import "login.h"
#import <AppKit/AppKit.h>

// Main-thread only. One dashboard page can be pending at a time.
static NSString *result;
const char *poll_form(void) { return result.UTF8String; }
void show_remove(const char *name, int imported) {
    result = nil;
    NSString *detail = imported ? @"This removes the profile and saved sign-in from Keychain. Your "
                                  @"original file is unchanged."
                                : @"This removes the gateway and any saved sign-in.";
    present_page([NSString stringWithFormat:@"Remove %@?", @(name)], detail, [NSView new], nil,
                 @"Remove", ^(BOOL accepted) {
                   result = accepted ? @"yes" : @"";
                 });
}

#import "credential.h"

static NSTextField *signin_field(NSView *box, NSString *label, CGFloat y, BOOL secure) {
    NSTextField *caption = [NSTextField labelWithString:label];
    caption.font = [NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
    caption.frame = NSMakeRect(0, y + 32, 336, 17);
    [box addSubview:caption];
    NSTextField *field = secure ? [NSSecureTextField new] : [NSTextField new];
    field.frame = NSMakeRect(0, y, 336, 28);
    field.bezelStyle = NSTextFieldRoundedBezel;
    field.font = [NSFont systemFontOfSize:14];
    field.accessibilityLabel = label;
    [box addSubview:field];
    return field;
}

// Worker owns the output buffers and entry until the main thread signals completion.
int signin_prompt(const char *title, const char *profile, const char *label, char *user,
                  char *password, size_t capacity, void *credential, int connect) {
    @autoreleasepool {
        TRCredential *entry = (__bridge TRCredential *)credential;
        if (entry.attempted && ![entry reject])
            return -2;
        if ([entry restoreUser:user password:password capacity:capacity])
            return 1;
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block int answer = 0;
        dispatch_async(dispatch_get_main_queue(), ^{
          NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 336, user ? 166 : 108)];
          NSTextField *name = user ? signin_field(box, @"Username", 116, NO) : nil;
          NSTextField *secret = signin_field(box, @(label), 58, YES);
          NSButton *remember = [NSButton checkboxWithTitle:@"Remember in Keychain"
                                                    target:nil
                                                    action:nil];
          remember.frame = NSMakeRect(-1, 26, 336, 22);
          remember.contentTintColor = [NSColor colorWithSRGBRed:0.48 green:0.83 blue:0.75 alpha:1];
          [box addSubview:remember];
          NSTextField *note = [NSTextField
              labelWithString:user || connect
                                  ? @"Leave off if your password includes a one-time code."
                                  : @"Saves this passphrase separately from your VPN login."];
          note.font = [NSFont systemFontOfSize:11];
          note.textColor = NSColor.secondaryLabelColor;
          note.frame = NSMakeRect(19, 8, 317, 16);
          [box addSubview:note];
          name.nextKeyView = secret;
          secret.nextKeyView = remember;
          present_page(
              @(title), @(profile), box, name ?: secret, connect ? @"Connect" : @"Continue",
              ^(BOOL ok) {
                if (ok) {
                    BOOL valid =
                        (!user ||
                         (name.stringValue.length &&
                          [name.stringValue getCString:user
                                             maxLength:capacity
                                              encoding:NSUTF8StringEncoding] &&
                          strlen(user) == [name.stringValue
                                              lengthOfBytesUsingEncoding:NSUTF8StringEncoding])) &&
                        secret.stringValue.length &&
                        [secret.stringValue getCString:password
                                             maxLength:capacity
                                              encoding:NSUTF8StringEncoding] &&
                        strlen(password) ==
                            [secret.stringValue lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
                    answer = valid ? 1 : -1;
                    if (valid && remember.state == NSControlStateValueOn)
                        [entry stageUser:user password:password];
                }
                secret.stringValue = @"";
                name.stringValue = @"";
                dispatch_semaphore_signal(done);
              });
        });
        dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
        return answer;
    }
}

int ovpn_prompt(const char *profile, int login, char *user, char *password, size_t capacity,
                void *entry) {
    return signin_prompt(login ? "OpenVPN · Sign in" : "OpenVPN · Unlock private key", profile,
                         login ? "Password" : "Private key passphrase", login ? user : NULL,
                         password, capacity, entry, 0);
}
int ipsec_prompt(const char *profile, char *password, size_t capacity, void *entry) {
    return signin_prompt("IPsec · IKEv2", profile, "EAP password", NULL, password, capacity, entry,
                         1);
}

// A one-time response is deliberately separate from the reusable credential.
int ovpn_code(const char *profile, char *out, size_t capacity) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int answer = 0;
    dispatch_async(dispatch_get_main_queue(), ^{
      NSView *body = [[NSView alloc] initWithFrame:NSMakeRect(0,0,336,64)];
      NSTextField *field = signin_field(body, @"One-time code", 6, YES);
      present_page(@"OpenVPN · Verification", @(profile), body, field, @"Continue", ^(BOOL ok) {
        if (ok) {
            NSString *value = field.stringValue;
            answer = value.length && [value getCString:out maxLength:capacity encoding:NSUTF8StringEncoding]
                && strlen(out)==[value lengthOfBytesUsingEncoding:NSUTF8StringEncoding] ? 1 : -1;
        }
        field.stringValue = @"";
        dispatch_semaphore_signal(done);
      });
    });
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    return answer;
}
