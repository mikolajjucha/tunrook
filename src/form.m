#import "login.h"
#import <AppKit/AppKit.h>

// Main-thread only. One dashboard page can be pending at a time.
static NSString *result;
const char *poll_form(void) { return result.UTF8String; }
// Called on the VPN worker. Its output buffers live until the page closes.
int ovpn_prompt(const char *profile, int login, char *user, char *password, size_t capacity) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int result = 0;
    dispatch_async(dispatch_get_main_queue(), ^{
      NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 260, login ? 108 : 52)];
      NSTextField *name = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 56, 260, 24)];
      name.placeholderString = @"Username";
      NSSecureTextField *secret =
          [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 260, 24)];
      secret.placeholderString = login ? @"Password" : @"Private key passphrase";
      name.accessibilityLabel = name.placeholderString;
      secret.accessibilityLabel = secret.placeholderString;
      if (login) {
          NSTextField *userLabel = [NSTextField labelWithString:@"Username"];
          userLabel.frame = NSMakeRect(0, 84, 260, 20);
          [box addSubview:userLabel];
          [box addSubview:name];
          name.nextKeyView = secret;
      }
      NSTextField *passwordLabel = [NSTextField labelWithString:secret.placeholderString];
      passwordLabel.frame = NSMakeRect(0, 28, 260, 20);
      name.placeholderString = nil;
      secret.placeholderString = nil;
      [box addSubview:passwordLabel];
      [box addSubview:secret];
      present_page(login ? @"OpenVPN sign in" : @"Unlock OpenVPN private key", @(profile), box,
                   login ? name : secret, @"Continue", ^(BOOL accepted) {
                     if (accepted) {
                         result =
                             (!login || (name.stringValue.length &&
                                         [name.stringValue getCString:user
                                                            maxLength:capacity
                                                             encoding:NSUTF8StringEncoding])) &&
                                     secret.stringValue.length &&
                                     [secret.stringValue getCString:password
                                                          maxLength:capacity
                                                           encoding:NSUTF8StringEncoding]
                                 ? 1
                                 : -1;
                     }
                     secret.stringValue = @"";
                     dispatch_semaphore_signal(done);
                   });
    });
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    return result;
}

void show_remove(const char *name, int imported) {
    result = nil;
    NSString *detail = imported ? @"This removes the saved configuration from Keychain. Your "
                                  @"original file is unchanged."
                                : @"This removes the saved gateway from Tunrook.";
    present_page([NSString stringWithFormat:@"Remove %@?", @(name)], detail, [NSView new], nil,
                 @"Remove", ^(BOOL accepted) {
                   result = accepted ? @"yes" : @"";
                 });
}

int ipsec_prompt(const char *title, char *password, size_t capacity) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int result = 0;
    dispatch_async(dispatch_get_main_queue(), ^{
      NSView *body = [[NSView alloc] initWithFrame:NSMakeRect(0,0,320,58)];
      NSTextField *label = [NSTextField labelWithString:@"EAP password"];
      label.frame = NSMakeRect(0,36,320,18);
      NSSecureTextField *secret = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,2,320,28)];
      secret.accessibilityLabel = label.stringValue;
      secret.placeholderString = @"Enter your account password";
      [body addSubview:label];
      [body addSubview:secret];
      present_page(@"IPsec · IKEv2", @(title), body, secret, @"Connect", ^(BOOL accepted) {
        if (accepted)
            result = secret.stringValue.length && [secret.stringValue getCString:password maxLength:capacity encoding:NSUTF8StringEncoding] ? 1 : -1;
        secret.stringValue = @"";
        dispatch_semaphore_signal(done);
      });
    });
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    return result;
}
