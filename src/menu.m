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
    if (tracking || pending != -1 || !statusItem)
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
    NSInteger rowIndex = -1;
    NSMenu *pauses = nil;
    for (NSDictionary *row in rows) {
        rowIndex++;
        NSString *title = row[@"title"];
        if (!title.length) {
            [menu addItem:NSMenuItem.separatorItem];
            continue;
        }
        NSMenu *destination = menu;
        if ([title hasPrefix:@"Pause for "] && [row[@"enabled"] boolValue] && ![row[@"profile"] boolValue]) {
            if (!pauses) {
                pauses = [[NSMenu alloc] initWithTitle:@"Pause VPN"];
                [menu addItemWithTitle:@"Pause VPN" action:nil keyEquivalent:@""].submenu = pauses;
            }
            destination = pauses;
            title = [title substringFromIndex:@"Pause for ".length];
        }
        NSMenuItem *item = [destination addItemWithTitle:title
                                           action:@selector(selectProfile:)
                                    keyEquivalent:@""];
        item.target = controller;
        item.tag = rowIndex;
        NSArray *bars = row[@"bars"];
        if (bars.count) {
            NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0,0,264,32)];
            NSImageView *graph = [[NSImageView alloc] initWithFrame:NSMakeRect(15,5,160,22)];
            graph.image = [NSImage imageWithSize:graph.frame.size flipped:NO drawingHandler:^BOOL(NSRect rect) {
                (void)rect;
                [NSColor.systemTealColor setFill];
                CGFloat x=160-5*bars.count;
                for (NSNumber *n in bars) {
                    if (n.integerValue > 0)
                        [[NSBezierPath bezierPathWithRoundedRect:NSMakeRect(x,1,3,MAX(2,n.integerValue)) xRadius:1.5 yRadius:1.5] fill];
                    x+=5;
                }
                return YES;
            }];
            [box addSubview:graph];
            NSTextField *rate=[NSTextField labelWithString:title];
            rate.font=[NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightMedium];
            rate.frame=NSMakeRect(182,8,80,16);
            rate.textColor=NSColor.secondaryLabelColor;
            [box addSubview:rate];
            item.view=box;
        }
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

// Register a single opt-in shortcut. No keyboard event monitor is installed.
#import <Carbon/Carbon.h>
static EventHotKeyRef quickKey;
static EventHandlerRef quickHandler;
static OSStatus openQuick(EventHandlerCallRef next, EventRef event, void *ctx) {
    (void)next; (void)ctx;
    EventHotKeyID key;
    if (GetEventParameter(event,kEventParamDirectObject,typeEventHotKeyID,NULL,sizeof(key),NULL,&key) ||
        key.signature!='TRQK' || key.id!=1) return eventNotHandledErr;
    if (pending==-1 && !tracking) pending=-2;
    return noErr;
}
int quick_enable(int enabled) {
    if (!enabled) {
        if (quickKey && UnregisterEventHotKey(quickKey)) return 0;
        quickKey=NULL;
        return 1;
    }
    EventTypeSpec type={kEventClassKeyboard,kEventHotKeyPressed};
    if (!quickHandler && InstallApplicationEventHandler(openQuick,1,&type,NULL,&quickHandler)) return 0;
    if (quickKey) return 1;
    EventHotKeyID id={'TRQK',1};
    return RegisterEventHotKey(kVK_ANSI_V,controlKey|optionKey,id,GetApplicationEventTarget(),0,&quickKey)==noErr;
}
@interface QuickProfiles : NSView <NSSearchFieldDelegate>
@property(nonatomic,strong) NSArray<NSString *> *names;
@property(nonatomic,strong) NSSearchField *search;
@property(nonatomic,strong) NSPopUpButton *matches;
@end
@implementation QuickProfiles
- (void)controlTextDidChange:(NSNotification *)note {
    (void)note;
    [self.matches removeAllItems];
    NSInteger idx=0;
    for (NSString *name in self.names) {
        if (!self.search.stringValue.length || [name localizedCaseInsensitiveContainsString:self.search.stringValue]) {
            NSMenuItem *item=[[NSMenuItem alloc] initWithTitle:name action:nil keyEquivalent:@""];
            item.tag=idx;
            [self.matches.menu addItem:item];
        }
        idx++;
    }
    self.matches.enabled=self.matches.numberOfItems>0;
    if (!self.matches.enabled) [self.matches addItemWithTitle:@"No matching profiles"];
    [self.matches selectItemAtIndex:0];
}
- (BOOL)control:(NSControl *)control textView:(NSTextView *)view doCommandBySelector:(SEL)action {
    (void)control; (void)view;
    if (action==@selector(moveDown:) || action==@selector(moveUp:)) {
        NSInteger i=self.matches.indexOfSelectedItem+(action==@selector(moveDown:)?1:-1);
        [self.matches selectItemAtIndex:MAX(0,MIN(i,self.matches.numberOfItems-1))];
        return YES;
    }
    if (action==@selector(insertNewline:)) {
        if (self.matches.enabled) accept_page(self);
        return YES;
    }
    return NO;
}
@end
static NSInteger quickResult=-1;
NSInteger quick_poll(void){return quickResult;}
void quick_present(const uint8_t *bytes,size_t len) {
    quickResult=-1;
    QuickProfiles *box=[[QuickProfiles alloc] initWithFrame:NSMakeRect(0,0,336,78)];
    box.names=[NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:bytes length:len] options:0 error:nil];
    box.search=[[NSSearchField alloc] initWithFrame:NSMakeRect(0,47,336,26)];
    box.search.delegate=box;
    box.search.placeholderString=@"Search by name or protocol";
    box.matches=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(-3,6,342,28) pullsDown:NO];
    [box addSubview:box.search];
    [box addSubview:box.matches];
    [box controlTextDidChange:[NSNotification notificationWithName:NSControlTextDidChangeNotification object:box.search]];
    present_page(@"Quick Connect",@"↑ ↓  Select a profile     ↵  Connect",box,box.search,@"Connect",^(BOOL ok){
        quickResult=ok && box.matches.enabled ? box.matches.selectedItem.tag : -2;
    });
}
