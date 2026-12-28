#import "../src/menu.m"
#include <assert.h>

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];
        NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 390, 205)
                                                       styleMask:NSWindowStyleMaskTitled
                                                         backing:NSBackingStoreBuffered
                                                           defer:NO];
        window.title = @"Tunrook";
        [window makeKeyAndOrderFront:nil];
        NSData *bytes = [NSData dataWithContentsOfFile:@"assets/Tunrook.icns"];
        tunrook_install((__bridge void *)window.contentView,bytes.bytes, bytes.length);
        assert(dashboard == window);
        assert(app.applicationIconImage.valid && !app.applicationIconImage.template);
        NSBitmapImageRep *rep =
            [NSBitmapImageRep imageRepWithData:app.applicationIconImage.TIFFRepresentation];
        NSColor *color = [[rep colorAtX:rep.pixelsWide / 2 y:rep.pixelsHigh / 2]
            colorUsingColorSpace:NSColorSpace.sRGBColorSpace];
        assert(color.alphaComponent > 0.9 && color.greenComponent - color.redComponent > 0.15);
        const uint8_t rows[] =
            "[{\"title\":\"Disconnected\"},{\"title\":\"\"},{\"title\":\"OpenVPN\"},{\"title\":"
            "\"Connect  Example\",\"enabled\":true,\"profile\":true}]";
        for (int i = 0; i < 3; i++) {
            assert(tunrook_update(rows, sizeof(rows) - 1, i));
            NSImage *glyph = statusItem.button.image;
            assert(glyph.template && glyph.valid && glyph.TIFFRepresentation.length);
        }
        NSMenu *menu = statusItem.menu;
        assert(![menu itemAtIndex:0].enabled && [menu itemAtIndex:3].enabled);
        [menu performActionForItemAtIndex:3];
        assert(tunrook_poll() == 3 && tunrook_poll() == -1);
        tunrook_hide();
        dispatch_async(dispatch_get_main_queue(), ^{
          assert(!window.visible);
          [menu performActionForItemAtIndex:3];
          assert(tunrook_poll() == 3 && !window.visible);
          [menu performActionForItemAtIndex:5];
          assert(window.visible);
          puts("Dock icon, status icons, profile selection, hide and reopen passed.");
          exit(0);
        });
        [app run];
    }
}
