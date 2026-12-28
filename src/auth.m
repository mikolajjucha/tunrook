#import "credential.h"
#import "login.h"
#import <AppKit/AppKit.h>
#include <openconnect.h>
#include <poll.h>
#include <unistd.h>

#import "sso.h"

int bundled_openconnect_ready(void) {
    return !openconnect_init_ssl();
}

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

// Only offer storage for an unambiguous two-field form at the configured gateway.
// Keep custom instructions, group selection, redirects, tokens and SSO on the general path.
static BOOL basic_login(Login *login, struct oc_auth_form *form) {
    struct oc_form_opt *u = form->opts, *p = u ? u->next : NULL;
    if (!login->credential || !login->origin || !p || p->next || u->type != OC_FORM_OPT_TEXT ||
        p->type != OC_FORM_OPT_PASSWORD || u->flags || p->flags || u->_value || p->_value ||
        form->banner || form->message || form->error || form->authgroup_opt ||
        ![text(u->name) isEqual:@"username"] || ![text(p->name) isEqual:@"password"] ||
        ![@[ @"password", @"password:" ] containsObject:text(p->label).lowercaseString] ||
        ![@[ @"username", @"username:" ] containsObject:text(u->label).lowercaseString])
        return NO;
    NSURL *url = [NSURL URLWithString:@(login->origin)];
    NSURL *dest =
        form->action ? [NSURL URLWithString:text(form->action) relativeToURL:url].absoluteURL : url;
    return [url.host.lowercaseString
               isEqual:text(openconnect_get_dnsname(login->vpn)).lowercaseString] &&
           (url.port.intValue ?: 443) == openconnect_get_port(login->vpn) &&
           [dest.scheme isEqual:@"https"] && [dest.host isEqual:url.host] &&
           (dest.port.intValue ?: 443) == (url.port.intValue ?: 443) && !dest.user &&
           !dest.password;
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
    TRCredential *entry = (__bridge TRCredential *)login->credential;
    if (form->error && entry.attempted && ![entry reject]) {
        login->error = 8;
        return OC_FORM_RESULT_ERR;
    }
    if (basic_login(login, form)) {
        char user[513] = {0}, pass[513] = {0};
        int rc = signin_prompt("OpenConnect · Sign in", login->origin, "Password", user, pass,
                               sizeof(pass), login->credential, 0);
        if (rc == 1 && (openconnect_set_option_value(form->opts, user) ||
                        openconnect_set_option_value(form->opts->next, pass)))
            rc = -1;
        memset_s(user, sizeof(user), 0, sizeof(user));
        memset_s(pass, sizeof(pass), 0, sizeof(pass));
        if (rc == 1)
            return OC_FORM_RESULT_OK;
        login->error = rc == 0 ? 1 : rc == -2 ? 8 : 5;
        return rc == 0 ? OC_FORM_RESULT_CANCELLED : OC_FORM_RESULT_ERR;
    }
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int answer = OC_FORM_RESULT_CANCELLED;
    dispatch_async(dispatch_get_main_queue(), ^{
      if (cancelled(login->cancel)) {
          dispatch_semaphore_signal(done);
          return;
      }
      NSString *title =
          [@"Sign in to " stringByAppendingString:text(openconnect_get_dnsname(login->vpn))];
      NSMutableArray *lines = [NSMutableArray array];
      for (NSString *s in @[ text(form->error), text(form->banner), text(form->message) ]) {
          if (s.length)
              [lines addObject:s];
      }
      NSString *info = [lines componentsJoinedByString:@"\n"];
      NSString *detail =
          info.length > 500 ? [[info substringToIndex:500] stringByAppendingString:@"…"] : info;
      BOOL needsCode = NO;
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
              if ([identity rangeOfString:@"otp|passcode|token|verification|one.time|authenticator"
                  options:NSRegularExpressionSearch|NSCaseInsensitiveSearch].location != NSNotFound)
                  needsCode = YES;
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
      if (needsCode)
          [NSNotificationCenter.defaultCenter postNotificationName:@"TunrookNeedsCode" object:nil];
      present_page(title, detail, box, controls.firstObject, @"Continue", ^(BOOL accepted) {
        if (accepted) {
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
      });
    });
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    return answer;
}

int authenticate(const char *protocol, const char *url, int cancel, StatusCallback status,
                 void *context, void *credential, Login **out) {
    @autoreleasepool {
        if (openconnect_init_ssl())
            return 4;
        Login *login = calloc(1, sizeof(Login));
        if (!login)
            return 4;
        login->cancel = cancel;
        login->status = status;
        login->context = context;
        login->credential = credential;
        login->origin = url;
        login->vpn =
            openconnect_vpninfo_new("Tunrook", reject_certificate, NULL, challenge, quiet, login);
        if (!login->vpn) {
            free(login);
            return 4;
        }
        if (!strcmp(protocol, "anyconnect") || !strcmp(protocol, "gp"))
            register_sso(login);
        if ([NSBundle.mainBundle.bundlePath hasSuffix:@".app"] &&
            openconnect_set_cafile(login->vpn, "/etc/ssl/cert.pem")) {
            openconnect_vpninfo_free(login->vpn);
            free(login);
            return 4;
        }
        openconnect_set_cancel_fd(login->vpn, cancel);
        int failed = openconnect_set_protocol(login->vpn, protocol) ||
                     openconnect_parse_url(login->vpn, url) ||
                     openconnect_obtain_cookie(login->vpn);
        openconnect_set_cancel_fd(login->vpn, -1);
        login->context = NULL;
        login->credential = NULL;
        login->origin = NULL;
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
