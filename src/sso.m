#import <AppKit/AppKit.h>
#import <WebKit/WebKit.h>
#import "sso.h"
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>

static BOOL interrupted(Login *login) {
    struct pollfd p = {login->cancel, POLLIN, 0};
    return login->error || poll(&p, 1, 0) > 0;
}

static BOOL secureURL(NSURL *url) {
    return [url.scheme.lowercaseString isEqualToString:@"https"] && url.host.length && !url.user &&
           !url.password;
}

static BOOL gatewayURL(Login *login, NSURL *url) {
    const char *dns = openconnect_get_dnsname(login->vpn);
    return secureURL(url) && dns && !strcasecmp(url.host.UTF8String, dns) &&
           (url.port ? url.port.intValue : 443) == openconnect_get_port(login->vpn);
}

static int launchBrowser(Login *login, NSURL *url, BOOL (^launch)(NSURL *)) {
    if (!interrupted(login) && secureURL(url) && launch(url)) {
        if (login->status)
            login->status(login->context, 1);
        return 0;
    }
    if (!login->error)
        login->error = 6;
    // 9.12 may enter its accept loop even when launching the browser fails.
    shutdown(login->cancel, SHUT_RD);
    return -ECANCELED;
}

static int externalBrowser(struct openconnect_info *vpn, const char *uri, void *data) {
    (void)vpn;
    @autoreleasepool {
        NSURL *url = uri ? [NSURL URLWithString:@(uri)] : nil;
        return launchBrowser(data, url, ^BOOL(NSURL *target) {
          __block BOOL opened = NO;
          dispatch_sync(dispatch_get_main_queue(), ^{
            opened = [NSWorkspace.sharedWorkspace openURL:target];
          });
          return opened;
        });
    }
}

// Only gateway responses can finish a login. IdP cookies stay inside WebKit.
static int consumeResponse(Login *login, NSURL *url, NSDictionary *headers,
                           NSArray<NSHTTPCookie *> *cookies) {
    if (!gatewayURL(login, url))
        return -EAGAIN;
    const char *pairs[7] = {0};
    int i = 0;
    for (NSString *key in headers) {
        if (i >= 6)
            break;
        if ([@[ @"saml-username", @"prelogin-cookie", @"portal-userauthcookie" ]
                containsObject:key.lowercaseString] &&
            [headers[key] isKindOfClass:NSString.class] && [headers[key] length]) {
            pairs[i++] = key.UTF8String;
            pairs[i++] = [headers[key] UTF8String];
        }
    }
    const char **values = calloc(cookies.count * 2 + 1, sizeof(char *));
    if (!values)
        return -ENOMEM;
    i = 0;
    for (NSHTTPCookie *cookie in cookies) {
        NSString *domain = [cookie.domain
            stringByTrimmingCharactersInSet:[NSCharacterSet
                                                characterSetWithCharactersInString:@"."]];
        if ([domain caseInsensitiveCompare:url.host] != NSOrderedSame)
            continue;
        values[i++] = cookie.name.UTF8String;
        values[i++] = cookie.value.UTF8String;
    }
    struct oc_webview_result response = {
        .uri = url.absoluteString.UTF8String, .headers = pairs, .cookies = values};
    int rc = openconnect_webview_load_changed(login->vpn, &response);
    free(values);
    return rc;
}

@interface SSOView : NSObject <WKNavigationDelegate, NSWindowDelegate>
@property(nonatomic) Login *login;
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) WKWebView *web;
@property(nonatomic, strong) NSTimer *timer;
@property(nonatomic, strong) dispatch_semaphore_t done;
@property(nonatomic) int result;
@property(nonatomic) BOOL bootstrap;
@end

@implementation SSOView
- (void)finish:(int)error {
    if (!self.login)
        return;
    self.login->error = error;
    self.login = NULL;
    self.result = error ? -ECANCELED : 0;
    [self.timer invalidate];
    self.web.navigationDelegate = nil;
    [self.web stopLoading];
    self.window.delegate = nil;
    [self.window close];
    self.window = nil;
    self.web = nil;
    self.timer = nil;
    [NSApp activateIgnoringOtherApps:YES];
    dispatch_semaphore_signal(self.done);
}
- (void)windowWillClose:(NSNotification *)note {
    (void)note;
    self.window = nil;
    [self finish:1];
}
- (void)start:(NSString *)uri {
    if (interrupted(self.login)) {
        [self finish:1];
        return;
    }
    NSURL *url = [NSURL URLWithString:uri];
    NSData *html = nil;
    NSString *prefix = @"data:text/html;base64,";
    if ([uri hasPrefix:prefix] && !strcmp(openconnect_get_protocol(self.login->vpn), "gp")) {
        html = [[NSData alloc] initWithBase64EncodedString:[uri substringFromIndex:prefix.length]
                                                   options:0];
    }
    if (!secureURL(url) && !html.length) {
        [self finish:6];
        return;
    }
    self.window =
        [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 760, 640)
                                    styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                                              NSWindowStyleMaskResizable
                                      backing:NSBackingStoreBuffered
                                        defer:NO];
    self.window.releasedWhenClosed = NO;
    self.window.delegate = self;
    self.window.title = @"Tunrook · Single sign-on";
    WKWebViewConfiguration *config = [WKWebViewConfiguration new];
    config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
    self.web = [[WKWebView alloc] initWithFrame:self.window.contentView.bounds
                                  configuration:config];
    self.web.navigationDelegate = self;
    self.window.contentView = self.web;
    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    __weak SSOView *weakSelf = self;
    self.timer = [NSTimer scheduledTimerWithTimeInterval:0.25
                                                 repeats:YES
                                                   block:^(NSTimer *timer) {
                                                     (void)timer;
                                                     SSOView *view = weakSelf;
                                                     if (view.login && interrupted(view.login))
                                                         [view finish:1];
                                                   }];
    if (html.length) {
        // A GlobalProtect POST bootstrap must not inherit the gateway origin.
        self.bootstrap = YES;
        [self.web loadData:html
                         MIMEType:@"text/html"
            characterEncodingName:@"utf-8"
                          baseURL:[NSURL URLWithString:@"about:blank"]];
    } else {
        [self.web loadRequest:[NSURLRequest requestWithURL:url]];
    }
}
- (void)webView:(WKWebView *)web
    decidePolicyForNavigationAction:(WKNavigationAction *)action
                    decisionHandler:(void (^)(WKNavigationActionPolicy))reply {
    NSURL *url = action.request.URL;
    BOOL blank = [url.absoluteString isEqualToString:@"about:blank"];
    BOOL main = action.targetFrame.mainFrame;
    if (!secureURL(url) && !(blank && (!main || self.bootstrap))) {
        reply(WKNavigationActionPolicyCancel);
        if (main)
            [self finish:6];
        return;
    }
    if (main)
        self.bootstrap = NO;
    if (!action.targetFrame) {
        reply(WKNavigationActionPolicyCancel);
        [web loadRequest:action.request];
        return;
    }
    reply(WKNavigationActionPolicyAllow);
}
- (void)webView:(WKWebView *)web
    decidePolicyForNavigationResponse:(WKNavigationResponse *)navigation
                      decisionHandler:(void (^)(WKNavigationResponsePolicy))reply {
    NSURL *url = navigation.response.URL;
    if (!self.login || !navigation.isForMainFrame ||
        ![navigation.response isKindOfClass:NSHTTPURLResponse.class] ||
        !gatewayURL(self.login, url)) {
        reply(WKNavigationResponsePolicyAllow);
        return;
    }
    NSDictionary *headers = ((NSHTTPURLResponse *)navigation.response).allHeaderFields;
    [web.configuration.websiteDataStore.httpCookieStore getAllCookies:^(
                                                            NSArray<NSHTTPCookie *> *cookies) {
      if (!self.login) {
          reply(WKNavigationResponsePolicyCancel);
          return;
      }
      int result = consumeResponse(self.login, url, headers, cookies);
      reply(result == -EAGAIN ? WKNavigationResponsePolicyAllow : WKNavigationResponsePolicyCancel);
      if (result != -EAGAIN)
          [self finish:result == 0 ? 0 : 7];
    }];
}
- (void)webView:(WKWebView *)web didCommitNavigation:(WKNavigation *)navigation {
    (void)navigation;
    self.window.title = web.URL.host ? [@"Tunrook · " stringByAppendingString:web.URL.host]
                                     : @"Tunrook · Single sign-on";
}
- (void)webView:(WKWebView *)web
    didFailNavigation:(WKNavigation *)navigation
            withError:(NSError *)error {
    (void)web;
    (void)navigation;
    if (error.code != NSURLErrorCancelled)
        [self finish:7];
}
- (void)webView:(WKWebView *)web
    didFailProvisionalNavigation:(WKNavigation *)navigation
                       withError:(NSError *)error {
    [self webView:web didFailNavigation:navigation withError:error];
}
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)web {
    (void)web;
    [self finish:7];
}
@end

static int embeddedBrowser(struct openconnect_info *vpn, const char *uri, void *data) {
    (void)vpn;
    Login *login = data;
    if (interrupted(login))
        return -ECANCELED;
    if (login->status)
        login->status(login->context, 2);
    SSOView *view = [SSOView new];
    view.login = login;
    view.done = dispatch_semaphore_create(0);
    NSString *target = uri ? @(uri) : @"";
    dispatch_async(dispatch_get_main_queue(), ^{
      [view start:target];
    });
    dispatch_semaphore_wait(view.done, DISPATCH_TIME_FOREVER);
    return view.result;
}

void register_sso(Login *login) {
    openconnect_set_external_browser_callback(login->vpn, externalBrowser);
    openconnect_set_webview_callback(login->vpn, embeddedBrowser);
}
