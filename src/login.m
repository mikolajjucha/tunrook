#import "login.h"
#import <QuartzCore/QuartzCore.h>

static __weak NSWindow *host;

@interface TunrookPage : NSView
@property(nonatomic, strong) NSView *body;
@property(nonatomic, strong) NSTextField *heading;
@property(nonatomic, weak) NSResponder *previous;
@property(nonatomic) NSRect original;
@property(nonatomic) BOOL removal;
@property(nonatomic) BOOL saving;
@property(nonatomic, copy) BOOL (^submit)(void);
@property(nonatomic, strong) NSButton *primary;
@property(nonatomic, strong) NSTextField *error;
@property(nonatomic, strong) NSProgressIndicator *progress;

@property(nonatomic, copy) void (^finish)(BOOL);
@end
static TunrookPage *page;

@implementation TunrookPage
- (void)respond:(NSButton *)sender {
    if (self != page || self.saving)
        return;
    if (sender.tag == 1 && self.submit) {
        if (!self.submit())
            return;
        self.saving = YES;
        self.error.stringValue = @"";
        sender.title = @"Saving…";
        [self.progress startAnimation:nil];
        for (NSView *v in self.subviews)
            if ([v isKindOfClass:NSButton.class])
                [(NSButton *)v setEnabled:NO];
        return;
    }
    void (^finish)(BOOL) = self.finish;
    dismiss_page(self.body);
    finish(sender.tag == 1);
}
- (void)cancelOperation:(id)sender {
    cancel_login();
}
@end

void set_form_window(NSWindow *window) {
    host = window;
    NSMenu *bar = NSApp.mainMenu ?: [NSMenu new];
    if (![bar itemWithTitle:@"Edit"]) {
        NSMenu *edit = [[NSMenu alloc] initWithTitle:@"Edit"];
        [edit addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
        [edit addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"Z"];
        [edit addItem:NSMenuItem.separatorItem];
        [edit addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
        [edit addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
        [edit addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
        [edit addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
        NSMenuItem *item = [bar addItemWithTitle:@"Edit" action:nil keyEquivalent:@""];
        item.submenu = edit;
        NSApp.mainMenu = bar;
    }
}

void page_title(NSView *body, NSString *title) {
    if (page && page.body == body) {
        page.heading.stringValue = title;
        page.heading.toolTip = title;
    }
}

void dismiss_page(NSView *body) {
    if (!page || page.body != body)
        return;
    TunrookPage *old = page;
    page = nil;
    [host makeFirstResponder:nil];
    [old removeFromSuperview];

    if (!NSEqualSizes(host.frame.size, old.original.size) &&
        !(host.styleMask & NSWindowStyleMaskFullScreen)) {
        NSRect frame = host.frame;
        frame.origin.x = NSMidX(frame) - old.original.size.width / 2;
        frame.origin.y = NSMaxY(frame) - old.original.size.height;
        frame.size = old.original.size;
        [host setFrame:[host constrainFrameRect:frame toScreen:host.screen] display:YES];
    }
    [host makeFirstResponder:old.previous];
}
void cancel_login(void) { [page respond:nil]; }

static NSButton *button(NSString *label, BOOL primary, CGFloat right) {
    NSButton *b = [NSButton buttonWithTitle:label target:page action:@selector(respond:)];
    b.tag = primary;
    b.keyEquivalent = primary ? @"\r" : @"\033";
    b.bezelStyle = NSBezelStyleRounded;
    b.controlSize = NSControlSizeRegular;
    [b sizeToFit];
    CGFloat width = MAX(76, b.frame.size.width);
    b.frame = NSMakeRect(right - width, 9, width, 30);
    b.autoresizingMask = NSViewMinXMargin | NSViewMaxYMargin;
    [page addSubview:b];
    return b;
}

static void present(NSString *title, NSString *detail, NSView *body, NSView *focus,
                    NSString *submit, void (^finish)(BOOL), CGFloat feedback) {
    // A reconnect challenge takes priority over an unfinished deletion.
    if (page.removal)
        cancel_login();
    if (!host || page) {
        finish(NO);
        return;
    }
    BOOL web = submit == nil;
    page = [[TunrookPage alloc] initWithFrame:host.contentView.bounds];
    page.previous = host.firstResponder;
    page.original = host.frame;

    page.removal = [submit isEqualToString:@"Remove"];
    page.finish = finish;
    page.body = body;
    page.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    page.wantsLayer = YES;
    page.layer.backgroundColor =
        [NSColor colorWithSRGBRed:32 / 255.0 green:33 / 255.0 blue:38 / 255.0 alpha:1].CGColor;
    page.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    CGFloat pad = 16;
    CGFloat width = MAX(host.contentView.bounds.size.width, web ? 760 : 360);
    CGFloat inner = width - 2 * pad;
    NSTextField *note = [NSTextField wrappingLabelWithString:detail ?: @""];
    note.font = [NSFont systemFontOfSize:12];
    note.textColor = NSColor.secondaryLabelColor;
    CGFloat noteHeight =
        detail.length
            ? ceil([note.cell cellSizeForBounds:NSMakeRect(0, 0, inner, CGFLOAT_MAX)].height) + 10
            : 0;
    CGFloat docHeight = body.frame.size.height + noteHeight;

    CGFloat height =
        MAX(host.contentView.bounds.size.height, MIN(web ? 640 : 490, docHeight + 90 + feedback));
    NSRect screen = (host.screen ?: NSScreen.mainScreen).visibleFrame;
    height = MIN(height, screen.size.height - 48);
    width = MIN(width, screen.size.width);
    NSRect outer = [host frameRectForContentRect:NSMakeRect(0, 0, width, height)];
    outer.origin =
        NSMakePoint(NSMidX(host.frame) - width / 2, NSMaxY(host.frame) - outer.size.height);
    outer.origin.x = MAX(NSMinX(screen), MIN(outer.origin.x, NSMaxX(screen) - outer.size.width));
    outer.origin.y = MAX(NSMinY(screen), outer.origin.y);
    if (host.miniaturized)
        [host deminiaturize:nil];
    if (!(host.styleMask & NSWindowStyleMaskFullScreen))
        [host setFrame:outer display:YES];
    page.frame = host.contentView.bounds;
    [host.contentView addSubview:page positioned:NSWindowAbove relativeTo:nil];
    page.heading = [NSTextField labelWithString:title];
    page.heading.font = [NSFont systemFontOfSize:15 weight:NSFontWeightSemibold];
    page.heading.lineBreakMode = NSLineBreakByTruncatingMiddle;
    page.heading.toolTip = title;
    page.heading.frame = NSMakeRect(pad - 2, height - 32, width - 2 * pad, 20);
    page.heading.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [page addSubview:page.heading];
    NSRect area = NSMakeRect(pad, 48 + feedback, width - 2 * pad, height - 90 - feedback);
    if (web) {
        body.frame = NSInsetRect(area, -pad, 0);
        body.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        [page addSubview:body];
    } else {
        area = NSInsetRect(area, -5, -5);
        NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:area];

        scroll.drawsBackground = NO;
        scroll.hasVerticalScroller = YES;
        scroll.autohidesScrollers = YES;
        scroll.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        NSView *doc = [[NSView alloc]
            initWithFrame:NSMakeRect(0, 0, inner + 10, MAX(area.size.height, docHeight + 10))];
        doc.autoresizingMask = NSViewWidthSizable;
        if (noteHeight) {
            note.frame =
                NSMakeRect(5, doc.frame.size.height - noteHeight + 5, inner, noteHeight - 10);
            note.autoresizingMask = NSViewWidthSizable;
            [doc addSubview:note];
        }
        for (NSView *child in body.subviews)
            child.autoresizingMask = NSViewWidthSizable;
        body.autoresizingMask = NSViewWidthSizable;
        body.frame =
            NSMakeRect(5, doc.frame.size.height - docHeight - 5, inner, body.frame.size.height);
        [doc addSubview:body];
        scroll.documentView = doc;
        [page addSubview:scroll];
        [doc scrollPoint:NSMakePoint(0, MAX(0, doc.frame.size.height - area.size.height))];
    }
    CGFloat right = width - 10;
    if (submit) {
        NSButton *ok = button(submit, YES, right);
        page.primary = ok;
        if (page.removal) {
            ok.hasDestructiveAction = YES;
            ok.keyEquivalent = @"";
        }
        right = NSMinX(ok.frame) - 2;
    }
    button(@"Cancel", NO, right);
    [NSApp unhide:nil];
    [host makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    if (!web)
        reveal_view(body);
    [host makeFirstResponder:focus];
    if (focus && !web)
        [focus scrollRectToVisible:focus.bounds];
}
void present_page(NSString *title, NSString *detail, NSView *body, NSView *focus, NSString *submit,
                  void (^finish)(BOOL)) {
    present(title, detail, body, focus, submit, finish, 0);
}
void page_action(NSView *body, NSString *title) {
    if (page.body == body)
        page.primary.title = title;
}
void present_editor(NSString *title, NSView *body, NSView *focus, BOOL (^submit)(void),
                    void (^cancel)(void)) {
    present(
        title, nil, body, focus, @"Save profile",
        ^(BOOL accepted) {
          (void)accepted;
          cancel();
        },
        36);
    if (!page || page.body != body)
        return;
    page.submit = submit;
    page.heading.font = [NSFont systemFontOfSize:15 weight:NSFontWeightSemibold];
    page.primary.bezelColor = [NSColor colorWithSRGBRed:0.21 green:0.5 blue:0.52 alpha:1];
    for (NSView *v in page.subviews) {
        if ([v isKindOfClass:NSButton.class] && v != page.primary) {
            NSButton *back = (NSButton *)v;
            back.title = @"Cancel";
            back.bordered = NO;
            back.frame = NSMakeRect(5, 9, 65, 30);
            back.autoresizingMask = NSViewMaxXMargin | NSViewMaxYMargin;
        }
    }
    if (!NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion) {
        page.progress = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(78, 16, 16, 16)];
        page.progress.style = NSProgressIndicatorStyleSpinning;
        page.progress.controlSize = NSControlSizeSmall;
        page.progress.displayedWhenStopped = NO;
        [page addSubview:page.progress];
    }
}
void page_error(NSView *body, NSString *message) {
    if (page.body != body)
        return;
    page.saving = NO;
    [page.progress stopAnimation:nil];
    for (NSView *v in page.subviews)
        if ([v isKindOfClass:NSButton.class]) {
            [(NSButton *)v setEnabled:YES];
            if ([(NSButton *)v tag] == 1)
                [(NSButton *)v setTitle:@"Save profile"];
        }
    if (!page.error) {
        page.error = [NSTextField wrappingLabelWithString:@""];
        page.error.textColor = NSColor.systemRedColor;
        page.error.font = [NSFont systemFontOfSize:12];
        page.error.frame = NSMakeRect(16, 43, page.bounds.size.width - 32, 32);
        page.error.autoresizingMask = NSViewWidthSizable | NSViewMaxYMargin;
        [page addSubview:page.error];
    }
    page.error.stringValue = message;
    page.error.toolTip = message;
}

int reduce_motion(void) {
    return NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion;
}

void reveal_view(NSView *view) {
    if (reduce_motion())
        return;
    // Keep the model visible even if AppKit skips the animation during activation.
    view.wantsLayer = YES;
    CABasicAnimation *fade = [CABasicAnimation animationWithKeyPath:@"opacity"];
    fade.fromValue = @0;
    fade.toValue = @1;
    fade.duration = 0.15;
    [view.layer addAnimation:fade forKey:@"reveal"];
}

void accept_page(NSView *body) { if (page.body == body) [page.primary performClick:nil]; }
