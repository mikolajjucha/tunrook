#import "login.h"

// Retain the alert while the dashboard is ordered out. A modal event loop
// would block menu actions and the GPUI session timer.
@interface TunrookLogin : NSObject
@property(nonatomic, strong) NSAlert *alert;
@property(nonatomic, copy) void (^finish)(NSModalResponse);
@end
static TunrookLogin *pendingLogin;
@implementation TunrookLogin
- (void)respond:(NSButton *)button {
    NSAlert *alert = self.alert;
    void (^finish)(NSModalResponse) = self.finish;
    [alert.window orderOut:nil];
    pendingLogin = nil;
    finish(button == alert.buttons.firstObject ? NSAlertFirstButtonReturn
                                               : NSAlertSecondButtonReturn);
}
@end

void cancel_login(void) { [pendingLogin respond:nil]; }

void present_login(NSAlert *alert, void (^finish)(NSModalResponse)) {
    if (pendingLogin) {
        finish(NSAlertSecondButtonReturn);
        return;
    }
    NSWindow *parent = NSApp.mainWindow;
    if (!parent) {
        for (NSWindow *window in NSApp.orderedWindows) {
            if (window.canBecomeMainWindow && window != alert.window) {
                parent = window;
                break;
            }
        }
    }
    BOOL useSheet =
        parent.visible && !parent.miniaturized && !NSApp.hidden && !parent.attachedSheet;
    [NSApp activateIgnoringOtherApps:YES];
    if (useSheet) {
        [alert beginSheetModalForWindow:parent completionHandler:finish];
        return;
    }
    pendingLogin = [TunrookLogin new];
    pendingLogin.alert = alert;
    pendingLogin.finish = finish;
    [alert layout];
    for (NSButton *button in alert.buttons) {
        button.target = pendingLogin;
        button.action = @selector(respond:);
    }
    alert.buttons.firstObject.keyEquivalent = @"\r";
    alert.buttons.lastObject.keyEquivalent = @"\033";
    [alert.window center];
    [alert.window makeKeyAndOrderFront:nil];
}
