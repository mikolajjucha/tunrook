// Local AppKit integration test. No server, real credentials or administrator access.
#import "../src/auth.m"
#import "../src/editor.m"
#import "../src/form.m"
#include <assert.h>

static int stage;
// Exercise the native editor with an isolated clipboard, leaving the user's
// general pasteboard untouched.
static void paste_fixture(NSTextField *field, NSString *value) {
    assert([field.window makeFirstResponder:field]);
    NSTextView *editor = (NSTextView *)field.currentEditor;
    assert(editor && [editor respondsToSelector:@selector(paste:)]);
    NSPasteboard *test = [NSPasteboard pasteboardWithUniqueName];
    assert([test setString:value forType:NSPasteboardTypeString]);
    [editor selectAll:nil];
    assert([editor readSelectionFromPasteboard:test type:NSPasteboardTypeString]);
    assert([editor.string isEqualToString:value]);
    [test releaseGlobally];
}

static void check_editors(NSWindow *window) {
    NSData *fixture = [NSJSONSerialization dataWithJSONObject:@{
        @"title" : @"Import template",
        @"action" : @"Import",
        @"info" : @"Test",
        @"controls" : @[
            @[ @"choice", @"when", @"Connect", @[ @"Off", @"Office" ], @1 ],
            @[ @"text", @"secret1", @"Private key", @"Paste key", @"" ]
        ]
    }
                                                      options:0
                                                        error:nil];
    show_panel(fixture.bytes, fixture.length);
    assert(editor.alphaValue == 1 && editor.section.alphaValue == 1 && !editor.section.hidden);
    assert(editor.window == window &&
           [editor.fields[@"secret1"] isKindOfClass:NSSecureTextField.class]);
    assert([(NSPopUpButton *)editor.fields[@"when"] indexOfSelectedItem] == 1);
    cancel_login();
    display_editor(1, @{@"name" : @"Office", @"rows" : @[], @"network" : @YES});
    assert(editor.tabs.segmentCount == 2 && editor.fields[@"routing"] &&
           editor.fields[@"resolver"]);
    editor.tabs.selectedSegment = 1;
    [editor selectSection:editor.tabs];
    paste_fixture((NSTextField *)editor.fields[@"networks"], @"10.8.0.0/16");
    assert([editor submit]);
    editor_reply(NULL);
    for (int kind = 0; kind < 5; kind++) {
        NSRect original = window.frame;
        show_editor(kind);
        assert(editor.window == window && !window.attachedSheet);
        NSString *key = (kind == 2 || kind == 3) ? @"gateway" : @"name";
        if (kind < 2 || kind == 4)
            paste_fixture((NSTextField *)editor.fields[key], @"demo.invalid");
        NSButton *submit = nil;
        for (NSView *v in window.contentView.subviews.lastObject.subviews)
            if ([v isKindOfClass:NSButton.class] && [(NSButton *)v tag] == 1)
                submit = (NSButton *)v;
        assert(submit);
        if (kind == 2) {
            NSPopUpButton *client = (NSPopUpButton *)editor.fields[@"protocol"];
            assert(client.numberOfItems == 6);
            for (NSInteger i = 0; i < 6; i++)
                assert([client itemAtIndex:i].tag == (i >= 2 ? i + 1 : i));
        }
        if (kind == 3)
            assert(!editor.fields[@"protocol"] && editor.fortinet);
        [submit performClick:nil];
        assert(!request && submit.enabled);
        assert(editor.invalidField && editor.requiredLabel.superview == editor.invalidField.superview);
        if (kind == 4) {
            assert([editor.fields[@"psk"] isKindOfClass:NSSecureTextField.class]);
            assert(!editor.fields[@"password"]);
            editor.fields[@"host"].stringValue = @"vpn.invalid";
            editor.fields[@"user"].stringValue = @"example.user";
            paste_fixture((NSTextField *)editor.fields[@"psk"], @"dummy-key");
        } else if (kind == 0) {
            editor.fields[@"Address"].stringValue = @"10.0.0.2/32";
            editor.fields[@"PrivateKey"].stringValue = @"fixture";
            editor.fields[@"Endpoint"].stringValue = @"demo.invalid:1234";
            editor.fields[@"AllowedIPs"].stringValue = @"10.0.0.0/8";
            editor.fields[@"PublicKey"].stringValue = @"fixture";
        } else if (kind == 1)
            editor.fields[@"host"].stringValue = @"demo.invalid";
        else
            paste_fixture((NSTextField *)editor.fields[key], @"demo.invalid");
        if (kind == 2 || kind == 3)
            assert(!editor.invalidField && !editor.requiredLabel.superview);
        if (kind < 2) {
            [submit performClick:nil];
            assert(editor.sections[0].hidden && !editor.sections[1].hidden && !request);
        }
        [submit performClick:nil];
        size_t length = 0;
        const void *bytes = editor_input(&length);
        assert(bytes && length && !submit.enabled);
        NSDictionary *data = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:bytes
                                                                                    length:length]
                                                             options:0
                                                               error:nil];
        assert([data[key] isEqual:@"demo.invalid"]);
        if (kind == 2 || kind == 3)
            assert([data[@"protocol"] isEqual:kind == 3 ? @"2" : @"0"]);
        if (kind == 4)
            assert([data[@"psk"] isEqual:@"dummy-key"] && !data[@"password"]);
        editor_reply("Try again");
        assert(submit.enabled && [editor.fields[key].stringValue isEqual:@"demo.invalid"]);
        if (kind == 1) {
            [submit performClick:nil];
            editor_reply(NULL);
        } else
            cancel_login();
        assert(!editor && NSEqualSizes(original.size, window.frame.size));
        assert(editor_input(&length) && length == 0);
    }
    display_editor(
        1, @{
            @"name" : @"Office",
            @"missing" :
                @[ @[ @"file2", @"pkcs12", @"test.p12" ], @[ @"file3", @"tls-auth", @"test.key" ] ]
        });
    assert(editor.window == window && !window.attachedSheet);
    assert([editor.fields[@"file2"] isKindOfClass:NSButton.class]);
    editor.fields[@"file2"].toolTip = @"/tmp/demo.p12";
    editor.fields[@"file3"].toolTip = @"/tmp/demo.key";
    assert([editor submit]);
    size_t picked = 0;
    const void *payload = editor_input(&picked);
    assert(payload && picked);
    NSDictionary *files = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:payload
                                                                                 length:picked]
                                                          options:0
                                                            error:nil];
    assert([files[@"file2"] isEqual:@"/tmp/demo.p12"] &&
           [files[@"file3"] isEqual:@"/tmp/demo.key"]);
    editor_reply("Try another file");
    assert(editor.fields[@"file2"].enabled);
    cancel_login();
    display_editor(
        1,
        @{@"name" : @"Example",
          @"rows" : @[ @[ @"line1", @"Server", @"demo.invalid 1194" ] ]});
    assert(editor.window == window &&
           [editor.fields[@"line1"].stringValue isEqual:@"demo.invalid 1194"]);
    paste_fixture((NSTextField *)editor.fields[@"line1"], @"other.invalid 443");
    assert([editor submit]);
    size_t length = 0;
    const void *bytes = editor_input(&length);
    assert(bytes && length);
    editor_reply(NULL);
    display_editor(4, @{@"name" : @"Example", @"user" : @"demo", @"host" : @"demo.invalid"});
    assert(!editor.fields[@"psk"].stringValue.length && [editor submit]);
    editor_reply(NULL);
}

static void check_page(NSWindow *parent) {
    assert(!parent.attachedSheet);
    if (!parent.visible)
        return;
    NSMutableArray *fields = [NSMutableArray array];
    NSMutableArray *views = [NSMutableArray arrayWithObject:parent.contentView];
    NSButton *submit = nil, *remember = nil;
    while (views.count) {
        NSView *view = views.firstObject;
        [views removeObjectAtIndex:0];
        [views addObjectsFromArray:view.subviews];
        if ([view isKindOfClass:NSButton.class] &&
            [[(NSButton *)view title] isEqual:@"Remember in Keychain"])
            remember = (id)view;
        if ([view isKindOfClass:NSTextField.class] && [(NSTextField *)view isEditable])
            [fields addObject:view];
        if ([view isKindOfClass:NSButton.class] &&
            [[(NSButton *)view title]
                isEqualToString:(stage == 6                     ? @"Connect"
                                 : stage == 7 || stage == 9 || (stage < 8 && stage % 3 == 2) ? @"Cancel"
                                                                : @"Continue")])
            submit = (id)view;
    }
    if (!submit || !fields.count)
        return;
    assert((remember != nil) == (stage == 0 || (stage >= 3 && stage < 8)));
    assert(remember.state == NSControlStateValueOff);
    if (stage == 3 || stage == 6)
        remember.state = NSControlStateValueOn;
    if (stage < 6 && stage % 3 == 0) {
        assert(fields.count == 2);
        assert(![fields[0] isKindOfClass:NSSecureTextField.class]);
        assert([fields[1] isKindOfClass:NSSecureTextField.class]);
        paste_fixture(fields[0], @"example-user");
        paste_fixture(fields[1], @"dummy-value");
    } else {
        assert(fields.count == 1 && [fields[0] isKindOfClass:NSSecureTextField.class]);
        paste_fixture(fields[0], @"123456");
    }
    stage++;
    [submit performClick:nil];
}

extern void *credential_create(const char *, const void *, size_t);
extern int credential_exists(const char *);
extern int credential_forget(const char *);
extern void credential_release(void *);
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
        set_form_window(window);
        NSMenuItem *paste = [[app.mainMenu itemWithTitle:@"Edit"].submenu itemWithTitle:@"Paste"];
        assert(paste.action == @selector(paste:) && [paste.keyEquivalent isEqualToString:@"v"]);
        [window center];
        [window makeKeyAndOrderFront:nil];
        check_editors(window);
        show_remove("Synthetic", 1);
        assert(window.visible && !window.attachedSheet);
        cancel_login();
        assert(!strcmp(poll_form(), ""));
        [NSTimer scheduledTimerWithTimeInterval:0.6
                                        repeats:YES
                                          block:^(NSTimer *timer) {
                                            check_page(window);
                                          }];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
          int pipefd[2];
          assert(pipe(pipefd) == 0);
          NSString *accountID = NSUUID.UUID.UUIDString;
          const char *key = accountID.UTF8String;
          void *entry = credential_create(key, "profile", 7);
          TRCredential *item = (__bridge TRCredential *)entry;
          [item stageUser:"test" password:"discard"];
          assert([item reject] && [item commit] && !credential_exists(key));
          Login login = {
              .cancel = pipefd[0], .credential = entry, .origin = "https://demo.invalid"};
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
          form.action = "https://other.invalid";
          assert(!basic_login(&login, &form));
          form.action = NULL;
          pass.label = "Passcode";
          assert(!basic_login(&login, &form));
          pass.label = "Password";
          assert(basic_login(&login, &form));
          assert(challenge(&login, &form) == OC_FORM_RESULT_OK);
          assert([item commit] && !credential_exists(key));
          assert(!strcmp(user._value, "example-user") && !strcmp(pass._value, "dummy-value"));
          struct oc_form_opt code = {
              .type = OC_FORM_OPT_TEXT, .name = "otp", .label = "Verification code"};
          form.opts = &code;
          assert(challenge(&login, &form) == OC_FORM_RESULT_OK);
          assert(!strcmp(code._value, "123456"));
          assert(challenge(&login, &form) == OC_FORM_RESULT_CANCELLED);
          assert(reject_certificate(&login, "untrusted") != 0);
          openconnect_vpninfo_free(login.vpn);
          puts("Inline paste, login, masked MFA, cancellation and certificate rejection passed.");
          dispatch_sync(dispatch_get_main_queue(), ^{
            [window orderOut:nil];
          });
          char account[513] = {0}, secret[513] = {0};
          assert(ovpn_prompt("Synthetic", 1, account, secret, sizeof(secret), entry) == 1);
          assert(!strcmp(account, "example-user") && !strcmp(secret, "dummy-value"));
          assert(!credential_exists(key));
          assert([item commit] && credential_exists(key));
          account[0] = secret[0] = 0;
          void *other = credential_create(key, "changed", 7);
          assert(![(__bridge TRCredential *)other restoreUser:account
                                                     password:secret
                                                     capacity:513]);
          credential_release(other);
          assert(ovpn_prompt("Synthetic", 1, account, secret, 513, entry) == 1);
          assert(!strcmp(account, "example-user") && !strcmp(secret, "dummy-value"));
          assert([item reject] && !credential_exists(key));
          assert([item commit]);
          assert(ovpn_prompt("Synthetic", 0, account, secret, sizeof(secret), entry) == 1);
          assert(!strcmp(secret, "123456"));
          assert(ovpn_prompt("Synthetic", 0, account, secret, sizeof(secret), entry) == 0);
          dispatch_sync(dispatch_get_main_queue(), ^{
            assert(window.visible && !window.attachedSheet);
          });
          puts("OpenVPN login, masked passphrase and cancellation passed.");
          secret[0] = 0;
          assert(ipsec_prompt("Example", secret, sizeof(secret), entry) == 1);
          assert(!strcmp(secret, "123456"));
          assert([item commit] && credential_exists(key));
          secret[0] = 0;
          assert(ipsec_prompt("Example", secret, sizeof(secret), entry) == 1 &&
                 !strcmp(secret, "123456"));
          assert(credential_forget(key) && !credential_exists(key));
          assert(ipsec_prompt("Example", secret, sizeof(secret), entry) == 0);
          assert(ovpn_code("Synthetic",secret,129)==1 && !strcmp(secret,"123456"));
          assert(ovpn_code("Synthetic",secret,129)==0 && !credential_exists(key));
          credential_release(entry);
          puts("Keychain opt-in, profile binding, restore, rejection and deletion passed.");
          puts("IPsec profile, masked PSK and EAP password, paste and cancellation passed.");
          exit(0);
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
                         exit(2);
                       });
        [app run];
    }
}
