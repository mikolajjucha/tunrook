// Exercise the real OpenConnect response parser with a synthetic gateway.
// No external browser is launched and no network request is made.
#import "../src/sso.m"
#include <assert.h>
#include <unistd.h>

static void status(void *context, int stage) { *(int *)context = stage; }

static void testLaunch(void) {
    for (NSString *address in @[
             @"https://idp.invalid/login?state=synthetic", @"javascript:alert(1)",
             @"http://idp.invalid", @"file:///tmp/login", @"https://user@idp.invalid",
             @"https://idp.invalid/failure"
         ]) {
        int fds[2], stage = 0;
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        Login login = {.cancel = fds[0], .status = status, .context = &stage};
        __block BOOL called = NO;
        int rc = launchBrowser(&login, [NSURL URLWithString:address], ^BOOL(NSURL *url) {
          called = YES;
          assert([url.absoluteString isEqualToString:address]);
          return ![url.path isEqualToString:@"/failure"];
        });
        if ([address containsString:@"state=synthetic"]) {
            assert(!rc && called && stage == 1 && !login.error);
        } else {
            assert(rc < 0 && !stage && login.error == 6);
            assert(called == [address hasSuffix:@"/failure"]);
            struct pollfd p = {fds[0], POLLIN, 0};
            assert(poll(&p, 1, 100) > 0);
        }
        close(fds[0]);
        close(fds[1]);
    }
}

static void testView(void) {
    int fds[2], stage = 0;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    Login login = {.cancel = fds[0], .status = status, .context = &stage};
    login.vpn = openconnect_vpninfo_new("Test", NULL, NULL, NULL, NULL, &login);
    assert(login.vpn && !openconnect_set_protocol(login.vpn, "gp"));
    assert(!openconnect_parse_url(login.vpn, "https://vpn.test:8443"));
    register_sso(&login);
    NSDictionary *response = @{@"Saml-Username" : @"example", @"Prelogin-Cookie" : @"synthetic"};
    for (NSString *address in
         @[ @"https://idp.invalid:8443/", @"https://vpn.test/", @"http://vpn.test:8443/" ]) {
        assert(consumeResponse(&login, [NSURL URLWithString:address], response, @[]) == -EAGAIN);
    }
    NSURL *gateway = [NSURL URLWithString:@"https://vpn.test:8443/login"];
    assert(consumeResponse(&login, gateway, @{}, @[]) == -EAGAIN);
    assert(consumeResponse(&login, gateway, response, @[]) == 0);

    // An inline WebKit page loads a local POST bootstrap, then Stop closes it.
    int stop = fds[1];
    dispatch_async(dispatch_get_main_queue(), ^{
      [NSTimer
          scheduledTimerWithTimeInterval:0.1
                                 repeats:YES
                                   block:^(NSTimer *timer) {
                                     NSWindow *window =
                                         NSApp.mainWindow ?: NSApp.windows.firstObject;
                                     for (NSView *page in window.contentView.subviews) {
                                         for (NSView *view in page.subviews) {
                                             if (![view isKindOfClass:WKWebView.class])
                                                 continue;
                                             WKWebView *web = (WKWebView *)view;
                                             assert(
                                                 !web.configuration.websiteDataStore.isPersistent);
                                             if ([web.title isEqualToString:@"Mock login"]) {
                                                 [timer invalidate];
                                                 shutdown(stop, SHUT_WR);
                                             }
                                         }
                                     }
                                   }];
    });
    NSData *html = [@"<html><title>Mock login</title><body>Local sign-in test</body></html>"
        dataUsingEncoding:NSUTF8StringEncoding];
    NSString *uri =
        [@"data:text/html;base64," stringByAppendingString:[html base64EncodedStringWithOptions:0]];
    assert(embeddedBrowser(login.vpn, uri.UTF8String, &login) == -ECANCELED);
    assert(stage == 2 && login.error == 1);
    openconnect_vpninfo_free(login.vpn);
    close(fds[0]);
    close(fds[1]);
}

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];
        NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 390, 205)
                                                       styleMask:NSWindowStyleMaskTitled
                                                         backing:NSBackingStoreBuffered
                                                           defer:NO];
        set_form_window(window);
        [window makeKeyAndOrderFront:nil];
        assert(!openconnect_init_ssl());
        testLaunch();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
          testView();
          puts("Browser dispatch, origin checks, GlobalProtect response and WebKit cancellation "
               "passed.");
          exit(0);
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
                         exit(2);
                       });
        [app run];
    }
}
