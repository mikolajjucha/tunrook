#import <AppKit/AppKit.h>
#include <openconnect.h>
#include <unistd.h>
#include <poll.h>

#import "sso.h"

static BOOL automatic(struct oc_form_opt *o) {
    return o->type == OC_FORM_OPT_HIDDEN || o->type == OC_FORM_OPT_SSO_USER ||
           o->type == OC_FORM_OPT_SSO_TOKEN || (o->flags & OC_FORM_OPT_IGNORE);
}

static NSString *text(const char *s) {
    return s ? ([NSString stringWithUTF8String:s] ?: @"") : @"";
}

static int reject_certificate(void *data, const char *reason) {
    (void)reason;
    ((Login *)data)->error = 2;
    return -1;
}

static void quiet(void *data, int level, const char *format, ...) {
    (void)data;
    (void)level;
    (void)format;
    // OpenConnect diagnostics can contain credentials. Never forward them to the console.
}

static BOOL cancelled(int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, 0) > 0;
}

static int challenge(void *data, struct oc_auth_form *form) {
    Login *login = data;
    if (cancelled(login->cancel))
        return OC_FORM_RESULT_CANCELLED;
    int count = 0;
    BOOL sso = NO;
    for (struct oc_form_opt *o = form->opts; o; o = o->next) {
        if (o->type == OC_FORM_OPT_SSO_TOKEN)
            sso = YES;
        if (automatic(o))
            continue;
        if (o->type != OC_FORM_OPT_TEXT && o->type != OC_FORM_OPT_PASSWORD &&
            o->type != OC_FORM_OPT_SELECT && o->type != OC_FORM_OPT_TOKEN) {
            login->error = 3;
            return OC_FORM_RESULT_ERR;
        }
        if (++count > 12 ||
            (o->type == OC_FORM_OPT_SELECT && ((struct oc_form_opt_select *)o)->nr_choices < 1)) {
            login->error = 3;
            return OC_FORM_RESULT_ERR;
        }
    }
    if (!count && sso && !form->error)
        return OC_FORM_RESULT_OK;
    if (login->status)
        login->status(login->context, 0);
    if (!count && !form->message && !form->banner && !form->error)
        return OC_FORM_RESULT_OK;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int answer = OC_FORM_RESULT_CANCELLED;
    dispatch_async(dispatch_get_main_queue(), ^{
      NSWindow *window = NSApp.mainWindow ?: NSApp.windows.firstObject;
      if (!window || window.attachedSheet || cancelled(login->cancel)) {
          dispatch_semaphore_signal(done);
          return;
      }
      NSAlert *alert = [NSAlert new];
      alert.messageText =
          [@"Sign in to " stringByAppendingString:text(openconnect_get_dnsname(login->vpn))];
      NSMutableArray *lines = [NSMutableArray array];
      for (NSString *s in @[ text(form->error), text(form->banner), text(form->message) ]) {
          if (s.length)
              [lines addObject:s];
      }
      NSString *info = [lines componentsJoinedByString:@"\n"];
      alert.informativeText =
          info.length > 500 ? [[info substringToIndex:500] stringByAppendingString:@"…"] : info;
      [alert addButtonWithTitle:@"Continue"];
      [alert addButtonWithTitle:@"Cancel"];
      NSMutableArray<NSControl *> *controls = [NSMutableArray array];
      NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 336, count * 62)];
      for (struct oc_form_opt *o = form->opts; o; o = o->next) {
          if (automatic(o))
              continue;
          CGFloat y = (count - controls.count - 1) * 62;
          NSString *label = text(o->label ?: o->name);
          NSTextField *caption = [NSTextField labelWithString:label];
          caption.frame = NSMakeRect(0, y + 32, 336, 22);
          caption.lineBreakMode = NSLineBreakByTruncatingTail;
          caption.toolTip = label;
          [box addSubview:caption];
          NSControl *control;
          if (o->type == OC_FORM_OPT_SELECT) {
              struct oc_form_opt_select *sel = (void *)o;
              NSPopUpButton *menu = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(-3, y, 342, 28)
                                                               pullsDown:NO];
              for (int i = 0; i < sel->nr_choices; i++) {
                  struct oc_choice *c = sel->choices[i];
                  [menu.menu addItemWithTitle:text(c->label ?: c->name)
                                       action:nil
                                keyEquivalent:@""];
                  if ((sel == form->authgroup_opt && i == form->authgroup_selection) ||
                      (o->_value && c->name && !strcmp(o->_value, c->name)))
                      [menu selectItemAtIndex:i];
              }
              control = menu;
          } else {
              NSString *identity = [NSString stringWithFormat:@"%@ %@", text(o->name), label];
              BOOL userField =
                  [identity rangeOfString:@"user|login|email|account|domain|realm"
                                  options:NSRegularExpressionSearch | NSCaseInsensitiveSearch]
                      .location != NSNotFound;
              BOOL secure =
                  o->type != OC_FORM_OPT_TEXT || !userField || (o->flags & OC_FORM_OPT_NUMERIC) ||
                  [identity rangeOfString:@"otp|passcode|token|verification|code|pin|password"
                                  options:NSRegularExpressionSearch | NSCaseInsensitiveSearch]
                          .location != NSNotFound;
              NSTextField *field = secure ? [NSSecureTextField new] : [NSTextField new];
              field.frame = NSMakeRect(0, y, 336, 26);
              if (!secure)
                  field.stringValue = text(o->_value);
              control = field;
          }
          [control setAccessibilityLabel:label];
          [controls addObject:control];
          [box addSubview:control];
      }
      if (count > 5) {
          NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 356, 310)];
          scroll.hasVerticalScroller = YES;
          scroll.documentView = box;
          [box scrollPoint:NSMakePoint(0, count * 62 - 310)];
          alert.accessoryView = scroll;
      } else if (count) {
          alert.accessoryView = box;
      }
      alert.window.initialFirstResponder = controls.firstObject;
      [NSApp activateIgnoringOtherApps:YES];
      [alert
          beginSheetModalForWindow:window
                 completionHandler:^(NSModalResponse response) {
                   if (response == NSAlertFirstButtonReturn) {
                       answer = OC_FORM_RESULT_OK;
                       int index = 0;
                       for (struct oc_form_opt *o = form->opts; o; o = o->next) {
                           if (automatic(o))
                               continue;
                           NSControl *control = controls[index++];
                           const char *value;
                           if (o->type == OC_FORM_OPT_SELECT) {
                               struct oc_form_opt_select *sel = (void *)o;
                               NSInteger selected = [(NSPopUpButton *)control indexOfSelectedItem];
                               if (selected < 0 || selected >= sel->nr_choices) {
                                   answer = OC_FORM_RESULT_ERR;
                                   break;
                               }
                               value = sel->choices[selected]->name;
                               if (sel == form->authgroup_opt && form->authgroup_selection >= 0 &&
                                   selected != form->authgroup_selection)
                                   answer = OC_FORM_RESULT_NEWGROUP;
                           } else {
                               value = control.stringValue.UTF8String;
                           }
                           if (!value || openconnect_set_option_value(o, value)) {
                               answer = OC_FORM_RESULT_ERR;
                               break;
                           }
                       }
                   } else {
                       login->error = 1;
                   }
                   for (NSControl *c in controls)
                       if ([c isKindOfClass:NSTextField.class])
                           c.stringValue = @"";
                   dispatch_semaphore_signal(done);
                 }];
    });
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    return answer;
}

int authenticate(const char *protocol, const char *url, int cancel, StatusCallback status,
                 void *context, Login **out) {
    @autoreleasepool {
        if (!&openconnect_init_ssl || openconnect_init_ssl())
            return 4;
        Login *login = calloc(1, sizeof(Login));
        if (!login)
            return 4;
        login->cancel = cancel;
        login->status = status;
        login->context = context;
        login->vpn =
            openconnect_vpninfo_new("Tunrook", reject_certificate, NULL, challenge, quiet, login);
        if (!login->vpn) {
            free(login);
            return 4;
        }
        if (!strcmp(protocol, "anyconnect") || !strcmp(protocol, "gp"))
            register_sso(login);
        openconnect_set_cancel_fd(login->vpn, cancel);
        int failed = openconnect_set_protocol(login->vpn, protocol) ||
                     openconnect_parse_url(login->vpn, url) ||
                     openconnect_obtain_cookie(login->vpn);
        openconnect_set_cancel_fd(login->vpn, -1);
        login->context = NULL;
        login->status = NULL;
        if (failed || login->error) {
            openconnect_vpninfo_free(login->vpn);
            int error = login->error;
            free(login);
            return error ?: 5;
        }
        *out = login;
        return 0;
    }
}

int send_login(Login *login, int fd, const char *protocol) {
    struct openconnect_info *vpn = login->vpn;
    const char *lines[] = {protocol,
                           openconnect_get_connect_url(vpn),
                           openconnect_get_peer_cert_hash(vpn),
                           openconnect_get_dnsname(vpn),
                           openconnect_get_hostname(vpn),
                           openconnect_get_cookie(vpn)};
    for (int i = 0; i < 6; i++) {
        const char *p = lines[i];
        if (!p || !*p || strpbrk(p, "\r\n") || strlen(p) > 65535)
            return -1;
        size_t left = strlen(p);
        while (left) {
            ssize_t n = write(fd, p, left);
            if (n <= 0)
                return -1;
            left -= n;
            p += n;
        }
        if (write(fd, "\n", 1) != 1)
            return -1;
    }
    return 0;
}
void release_login(Login *login) {
    openconnect_vpninfo_free(login->vpn);
    free(login);
}
