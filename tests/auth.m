// Local AppKit integration test. No server, real credentials or administrator access.
#import "../src/auth.m"
#include <assert.h>
#import "../src/form.m"

static int stage;
static void check_sheet(NSWindow *parent) {
    NSWindow *sheet = parent.attachedSheet;
    if (!sheet) for (NSWindow *w in NSApp.windows) {
        if (w != parent && w.visible && w.canBecomeKeyWindow) { sheet=w;break; }
    }
    if (sheet == parent) return;
    if (!sheet || !sheet.isVisible)
        return;
    NSMutableArray *fields = [NSMutableArray array];
    NSMutableArray *views = [NSMutableArray arrayWithObject:sheet.contentView];
    NSButton *submit = nil;
    while (views.count) {
        NSView *view = views.firstObject;
        [views removeObjectAtIndex:0];
        [views addObjectsFromArray:view.subviews];
        if ([view isKindOfClass:NSTextField.class] && [(NSTextField *)view isEditable])
            [fields addObject:view];
        if ([view isKindOfClass:NSButton.class] &&
            [[(NSButton *)view title] isEqualToString:(stage % 3 == 2 ? @"Cancel" : @"Continue")])
            submit = (id)view;
    }
    if (!submit || !fields.count)
        return;
    if (stage % 3 == 0) {
        assert(fields.count == 2);
        assert(![fields[0] isKindOfClass:NSSecureTextField.class]);
        assert([fields[1] isKindOfClass:NSSecureTextField.class]);
        [fields[0] setStringValue:@"example-user"];
        [fields[1] setStringValue:@"dummy-value"];
    } else {
        assert(fields.count == 1 && [fields[0] isKindOfClass:NSSecureTextField.class]);
        [fields[0] setStringValue:@"123456"];
    }
    stage++;
    [submit performClick:nil];
}

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];
        NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 500, 500)
                                                       styleMask:NSWindowStyleMaskTitled
                                                         backing:NSBackingStoreBuffered
                                                           defer:NO];
        window.title = @"Tunrook · synthetic login test";
        [window center];
        [window makeKeyAndOrderFront:nil];
        [NSTimer scheduledTimerWithTimeInterval:0.6
                                        repeats:YES
                                          block:^(NSTimer *timer) {
                                            check_sheet(window);
                                          }];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
          int pipefd[2];
          assert(pipe(pipefd) == 0);
          Login login = {.cancel = pipefd[0]};
          assert(!openconnect_init_ssl());
          login.vpn =
              openconnect_vpninfo_new("Test", reject_certificate, NULL, challenge, quiet, &login);
          assert(login.vpn && !openconnect_parse_url(login.vpn, "https://demo.invalid"));
          struct oc_form_opt ssoToken = {.type = OC_FORM_OPT_SSO_TOKEN, .name = "token"};
          struct oc_form_opt ssoUser = {
              .type = OC_FORM_OPT_SSO_USER, .name = "user", .next = &ssoToken};
          struct oc_auth_form automaticForm = {
              .opts = &ssoUser, .message = "SAML REDIRECT authentication in progress"};
          assert(challenge(&login, &automaticForm) == OC_FORM_RESULT_OK);
          assert(!ssoToken._value && !ssoUser._value);
          struct oc_form_opt pass = {
              .type = OC_FORM_OPT_PASSWORD, .name = "password", .label = "Password"};
          struct oc_form_opt user = {
              .type = OC_FORM_OPT_TEXT, .name = "username", .label = "Username", .next = &pass};
          struct oc_auth_form form = {.opts = &user};
          assert(challenge(&login, &form) == OC_FORM_RESULT_OK);
          assert(!strcmp(user._value, "example-user") && !strcmp(pass._value, "dummy-value"));
          struct oc_form_opt code = {
              .type = OC_FORM_OPT_TEXT, .name = "otp", .label = "Verification code"};
          form.opts = &code;
          assert(challenge(&login, &form) == OC_FORM_RESULT_OK);
          assert(!strcmp(code._value, "123456"));
          assert(challenge(&login, &form) == OC_FORM_RESULT_CANCELLED);
          assert(reject_certificate(&login, "untrusted") != 0);
          openconnect_vpninfo_free(login.vpn);
          puts("Login, masked MFA, cancellation and certificate rejection passed.");
          dispatch_sync(dispatch_get_main_queue(), ^{ [window orderOut:nil]; });
          char account[513] = {0}, secret[513] = {0};
          assert(ovpn_prompt("Synthetic", 1, account, secret, sizeof(secret)) == 1);
          assert(!strcmp(account, "example-user") && !strcmp(secret, "dummy-value"));
          assert(ovpn_prompt("Synthetic", 0, account, secret, sizeof(secret)) == 1);
          assert(!strcmp(secret, "123456"));
          assert(ovpn_prompt("Synthetic", 0, account, secret, sizeof(secret)) == 0);
          dispatch_sync(dispatch_get_main_queue(), ^{ assert(!window.visible); });
          puts("OpenVPN login, masked passphrase and cancellation passed.");
          exit(0);
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
                         exit(2);
                       });
        [app run];
    }
}
