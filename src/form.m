#import <AppKit/AppKit.h>

// Main-thread only. The sheet runs on the existing AppKit event loop.
static NSString *result;
const char *poll_form(void) { return result.UTF8String; }
void show_form(void) {
        result = nil;
        NSWindow *parent = NSApp.keyWindow;
        if (!parent) { result = @""; return; }
        NSAlert *alert = [NSAlert new];
        alert.messageText = @"OpenConnect";
        alert.informativeText = @"Enter your gateway. Browser sign-in opens automatically when required.";
        [alert addButtonWithTitle:@"Save profile"];
        [alert addButtonWithTitle:@"Cancel"];
        NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0,0,320,112)];
        NSTextField *gateway = [[NSTextField alloc] initWithFrame:NSMakeRect(0,61,320,24)];
        gateway.placeholderString = @"vpn.example.com:443/group";
        NSPopUpButton *protocol = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(-3,0,326,26) pullsDown:NO];
        [protocol addItemsWithTitles:@[@"Cisco AnyConnect", @"GlobalProtect", @"Fortinet FortiGate", @"Pulse Secure", @"Juniper Network Connect", @"F5 BIG-IP", @"Array Networks"]];
        NSTextField *addressLabel = [NSTextField labelWithString:@"Gateway"];
        NSTextField *protocolLabel = [NSTextField labelWithString:@"Protocol"];
        addressLabel.frame = NSMakeRect(0,88,320,20);
        protocolLabel.frame = NSMakeRect(0,28,320,20);
        for (NSView *view in @[addressLabel,gateway,protocolLabel,protocol]) [box addSubview:view];
        alert.accessoryView = box;
        alert.window.initialFirstResponder = gateway;
        [alert beginSheetModalForWindow:parent completionHandler:^(NSModalResponse response) {
            result = response == NSAlertFirstButtonReturn ?
                [NSString stringWithFormat:@"%ld\n%@", (long)protocol.indexOfSelectedItem, gateway.stringValue] : @"";
        }];
}

// Called on the VPN worker. Its output buffers live until the sheet closes.
int ovpn_prompt(const char *profile, int login, char *user, char *password, size_t capacity) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int result = 0;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSWindow *parent = NSApp.mainWindow;
        if (!parent || parent.attachedSheet) {
            dispatch_semaphore_signal(done);
            return;
        }
        NSAlert *alert = [NSAlert new];
        alert.messageText = login ? @"OpenVPN sign in" : @"Unlock OpenVPN private key";
        alert.informativeText = @(profile);
        [alert addButtonWithTitle:@"Continue"];
        [alert addButtonWithTitle:@"Cancel"];
        NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0,0,260,login ? 58 : 26)];
        NSTextField *name = [[NSTextField alloc] initWithFrame:NSMakeRect(0,32,260,24)];
        name.placeholderString = @"Username";
        NSSecureTextField *secret = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,0,260,24)];
        secret.placeholderString = login ? @"Password" : @"Private key passphrase";
        if (login) {
            [box addSubview:name];
            name.nextKeyView = secret;
        }
        [box addSubview:secret];
        alert.accessoryView = box;
        alert.window.initialFirstResponder = login ? name : secret;
        [alert beginSheetModalForWindow:parent completionHandler:^(NSModalResponse response) {
            if (response == NSAlertFirstButtonReturn) {
                result = (!login || (name.stringValue.length && [name.stringValue getCString:user maxLength:capacity encoding:NSUTF8StringEncoding]))
                    && secret.stringValue.length && [secret.stringValue getCString:password maxLength:capacity encoding:NSUTF8StringEncoding] ? 1 : -1;
            }
            secret.stringValue = @"";
            dispatch_semaphore_signal(done);
        }];
    });
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    return result;
}
