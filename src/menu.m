#import "login.h"
#import <AppKit/AppKit.h>

// GPUI owns the application delegate. All menu access is main-thread only.
static NSStatusItem *statusItem;
static __weak NSWindow *dashboard;
static NSInteger pending = -1;
static BOOL tracking;

void tunrook_show(void) {
    [NSApp unhide:nil];
    if (dashboard.miniaturized)
        [dashboard deminiaturize:nil];
    [dashboard makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

void tunrook_hide(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
      cancel_login();
      if (!dashboard.attachedSheet)
          [dashboard orderOut:nil];
    });
}

@interface TunrookMenu : NSObject <NSMenuDelegate>
@end
@implementation TunrookMenu
- (void)menuWillOpen:(NSMenu *)menu {
    tracking = YES;
}
- (void)menuDidClose:(NSMenu *)menu {
    tracking = NO;
}
- (void)selectProfile:(NSMenuItem *)item {
    pending = item.tag;
}
- (void)showDashboard:(id)sender {
    tunrook_show();
}
@end
static TunrookMenu *controller;

// A monochrome template follows the system's light/dark menu bar appearance.
static NSImage *tower(NSInteger state) {
    NSImage *icon = [NSImage
         imageWithSize:NSMakeSize(19, 18)
               flipped:NO
        drawingHandler:^BOOL(NSRect rect) {
          (void)rect;
          NSBezierPath *path = [NSBezierPath bezierPath];
          NSPoint points[] = {{2, 16},  {6, 16},  {6, 13},  {8, 13},  {8, 16}, {11, 16},  {11, 13},
                              {13, 13}, {13, 16}, {17, 16}, {17, 11}, {15, 9}, {15.5, 4}, {17, 3},
                              {17, 1},  {2, 1},   {2, 3},   {3.5, 4}, {4, 9},  {2, 11}};
          [path appendBezierPathWithPoints:points count:sizeof(points) / sizeof(NSPoint)];
          [path closePath];
          [NSColor.blackColor setFill];
          if (state == 2) {
              [path fill];
              NSBezierPath *check = [NSBezierPath bezierPath];
              [check moveToPoint:NSMakePoint(6.5, 6.6)];
              [check lineToPoint:NSMakePoint(8.7, 4.4)];
              [check lineToPoint:NSMakePoint(13, 9)];
              check.lineWidth = 1.8;
              check.lineCapStyle = NSLineCapStyleRound;
              NSGraphicsContext.currentContext.compositingOperation = NSCompositingOperationClear;
              [check stroke];
          } else {
              [path addClip];
              [path appendBezierPathWithRoundedRect:NSMakeRect(7, -2, 5, 10)
                                            xRadius:2.5
                                            yRadius:2.5];
              path.windingRule = NSWindingRuleEvenOdd;
              [[NSColor.blackColor colorWithAlphaComponent:state == 1 ? 0.55 : 1] setFill];
              [path fill];
          }
          return YES;
        }];
    icon.template = YES;
    return icon;
}

void tunrook_install(void *view, const uint8_t *bytes, size_t length) {
    dashboard = [(__bridge NSView *)view window];
    NSImage *appIcon = [[NSImage alloc] initWithData:[NSData dataWithBytes:bytes length:length]];
    if (appIcon.valid) {
        appIcon.template = NO;
        NSApp.applicationIconImage = appIcon;
        [NSApp.dockTile display];
    }
    controller = [TunrookMenu new];
    NSMenu *bar = NSApp.mainMenu ?: [NSMenu new];
    if (!bar.numberOfItems)
        [bar addItem:[NSMenuItem new]];
    NSMenuItem *appItem = [bar itemAtIndex:0];
    NSMenu *appMenu = appItem.submenu ?: [[NSMenu alloc] initWithTitle:@"Tunrook"];
    if (![appMenu itemWithTitle:@"Quit Tunrook"]) {
        [appMenu addItemWithTitle:@"Close Window"
                           action:@selector(performClose:)
                    keyEquivalent:@"w"];
        [appMenu addItem:NSMenuItem.separatorItem];
        [appMenu addItemWithTitle:@"Quit Tunrook" action:@selector(terminate:) keyEquivalent:@"q"];
    }
    appItem.submenu = appMenu;
    NSApp.mainMenu = bar;
    set_form_window(dashboard);
    statusItem = [NSStatusBar.systemStatusBar statusItemWithLength:NSSquareStatusItemLength];
    statusItem.button.image = tower(0);
    statusItem.button.toolTip = @"Tunrook";
    [statusItem.button setAccessibilityLabel:@"Tunrook"];
}

NSInteger tunrook_poll(void) {
    NSInteger action = pending;
    pending = -1;
    return action;
}

BOOL tunrook_update(const uint8_t *bytes, size_t length, int state) {
    if (tracking || pending >= 0 || !statusItem)
        return NO;
    NSArray *rows = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:bytes
                                                                           length:length]
                                                    options:0
                                                      error:nil];
    if (!rows)
        return NO;
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Tunrook"];
    menu.delegate = controller;
    menu.autoenablesItems = NO;
    for (NSDictionary *row in rows) {
        NSString *title = row[@"title"];
        if (!title.length) {
            [menu addItem:NSMenuItem.separatorItem];
            continue;
        }
        NSMenuItem *item = [menu addItemWithTitle:title
                                           action:@selector(selectProfile:)
                                    keyEquivalent:@""];
        item.target = controller;
        item.tag = menu.numberOfItems - 1;
        item.enabled = [row[@"enabled"] boolValue];
        item.indentationLevel = [row[@"profile"] boolValue] ? 1 : 0;
        if ([row[@"active"] boolValue])
            item.state = NSControlStateValueOn;
    }
    [menu addItem:NSMenuItem.separatorItem];
    NSMenuItem *show = [menu addItemWithTitle:@"Open Tunrook"
                                       action:@selector(showDashboard:)
                                keyEquivalent:@""];
    show.target = controller;
    NSMenuItem *quit = [menu addItemWithTitle:@"Quit Tunrook"
                                       action:@selector(terminate:)
                                keyEquivalent:@"q"];
    quit.target = NSApp;
    statusItem.menu = menu;
    statusItem.button.image = tower(state);
    statusItem.button.toolTip = [@"Tunrook · " stringByAppendingString:rows.firstObject[@"title"]];
    return YES;
}

int system_menu_enabled(void) {
    return [NSUserDefaults.standardUserDefaults boolForKey:@"ShowSystemVPNInMenu"];
}
void set_system_menu(int enabled) {
    [NSUserDefaults.standardUserDefaults setBool:enabled != 0 forKey:@"ShowSystemVPNInMenu"];
}
