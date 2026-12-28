#import "login.h"

// Each section is a small form in the existing dashboard. Field identifiers
// are the schema shared with editor.rs, never user-supplied directives.
@interface ProfileEditor : NSView
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSControl *> *fields;
@property(nonatomic, strong) NSMutableArray<NSView *> *sections;
@property(nonatomic, strong) NSSegmentedControl *tabs;
@property(nonatomic, strong) NSTextField *hint;
@property(nonatomic, strong) NSView *section;
@property(nonatomic, strong) NSControl *first;
@property(nonatomic) CGFloat y;
@end
static ProfileEditor *editor;
static NSMutableData *request;

@implementation ProfileEditor
- (void)updateAction {
    page_action(self, self.tabs && self.tabs.selectedSegment == 0 ? @"Next →" : @"Save profile");
}
- (void)selectSection:(NSSegmentedControl *)sender {
    [self updateAction];
    for (NSView *v in self.sections)
        v.hidden = v != self.sections[sender.selectedSegment];
    reveal_view(self.sections[sender.selectedSegment]);
    for (NSView *row in self.sections[sender.selectedSegment].subviews) {
        for (NSView *view in row.subviews)
            if ([view isKindOfClass:NSTextField.class] && [(NSTextField *)view isEditable]) {
                [self.window makeFirstResponder:view];
                return;
            }
    }
    [self.window makeFirstResponder:sender];
}
- (void)beginSection {
    NSView *v =
        [[NSView alloc] initWithFrame:NSMakeRect(0, 0, self.bounds.size.width,
                                                 self.bounds.size.height - (self.tabs ? 40 : 0))];
    v.hidden = self.sections.count > 0;
    [self.sections addObject:v];
    [self addSubview:v];
    self.section = v;
    self.y = v.bounds.size.height;
}
- (void)row:(NSString *)label key:(NSString *)key control:(NSControl *)control {
    self.y -= 38;
    NSView *row = [[NSView alloc] initWithFrame:NSMakeRect(0, self.y, self.bounds.size.width, 38)];
    row.autoresizingMask = NSViewWidthSizable;
    NSTextField *caption = [NSTextField labelWithString:label];
    caption.font = [NSFont systemFontOfSize:12];
    caption.textColor = NSColor.secondaryLabelColor;
    caption.frame = NSMakeRect(0, 10, 106, 18);
    control.frame = NSMakeRect(108, 6, row.bounds.size.width - 108, 26);
    control.autoresizingMask = NSViewWidthSizable;
    control.accessibilityLabel = label;
    control.identifier = key;
    [row addSubview:caption];
    [row addSubview:control];
    [self.section addSubview:row];
    self.fields[key] = control;
    if (!self.first)
        self.first = control;
}
- (void)field:(NSString *)label key:(NSString *)key hint:(NSString *)hint {
    BOOL secret = [key isEqual:@"PrivateKey"] || [key isEqual:@"PresharedKey"];
    NSTextField *field = secret ? [NSSecureTextField new] : [NSTextField new];
    field.placeholderString = hint;
    field.usesSingleLineMode = YES;
    field.font = [NSFont systemFontOfSize:13];
    [self row:label key:key control:field];
}
- (NSPopUpButton *)choice:(NSString *)label key:(NSString *)key values:(NSArray *)values {
    NSPopUpButton *popup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
    [popup addItemsWithTitles:values];
    [self row:label key:key control:popup];
    return popup;
}
- (void)choose:(NSButton *)button {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.allowsMultipleSelection = NO;
    panel.canChooseDirectories = NO;
    panel.prompt = @"Choose";
    [panel beginSheetModalForWindow:self.window
                  completionHandler:^(NSModalResponse response) {
                    if (response == NSModalResponseOK) {
                        button.superview.subviews.lastObject.hidden = NO;
                        button.toolTip = panel.URL.path;
                        button.title = panel.URL.lastPathComponent;
                    }
                  }];
}
- (void)clearFile:(NSButton *)button {
    if (request)
        return;
    NSButton *file = (NSButton *)self.fields[button.identifier];
    button.hidden = YES;
    file.toolTip = nil;
    file.title = @"Choose file…";
}
- (void)file:(NSString *)label key:(NSString *)key {
    NSButton *pick = [NSButton buttonWithTitle:@"Choose file…"
                                        target:self
                                        action:@selector(choose:)];
    pick.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [self row:label key:key control:pick];
    NSRect rect = pick.frame;
    rect.size.width -= 31;
    pick.frame = rect;
    NSButton *clear = [NSButton buttonWithTitle:@"×" target:self action:@selector(clearFile:)];
    clear.hidden = YES;
    clear.identifier = key;
    clear.accessibilityLabel = [@"Clear " stringByAppendingString:label];
    clear.frame = NSMakeRect(NSMaxX(rect) + 4, 6, 27, 26);
    clear.autoresizingMask = NSViewMinXMargin;
    [pick.superview addSubview:clear];
}
- (void)note:(NSString *)text {
    NSTextField *hint = [NSTextField wrappingLabelWithString:text];
    hint.font = [NSFont systemFontOfSize:12];
    hint.textColor = NSColor.secondaryLabelColor;
    hint.frame = NSMakeRect(2, 0, self.bounds.size.width - 4, self.y - 9);
    hint.autoresizingMask = NSViewWidthSizable;
    [self.section addSubview:hint];
    self.hint = hint;
}
- (void)wireguard {
    [self beginSection];
    [self field:@"Profile" key:@"name" hint:@"Home lab"];
    [self field:@"Address" key:@"Address" hint:@"10.0.0.2/32"];
    [self field:@"Private key" key:@"PrivateKey" hint:@"Device private key"];
    [self field:@"DNS" key:@"DNS" hint:@"Optional · 10.0.0.1"];
    [self field:@"MTU" key:@"MTU" hint:@"Automatic"];
    [self field:@"Listen port" key:@"ListenPort" hint:@"Automatic"];
    [self note:@"Use the address and private key assigned to this Mac. Add the remote endpoint "
               @"under Peer."];
    [self beginSection];
    [self field:@"Endpoint" key:@"Endpoint" hint:@"vpn.example.com:51820"];
    [self field:@"Public key" key:@"PublicKey" hint:@"Peer public key"];
    [self field:@"Allowed IPs" key:@"AllowedIPs" hint:@"10.0.0.0/24, fd00::/64"];
    [self field:@"Preshared key" key:@"PresharedKey" hint:@"Optional"];
    [self field:@"Keepalive" key:@"PersistentKeepalive" hint:@"Seconds · optional"];
    [self note:@"Allowed IPs select the routes through this peer. For all traffic use 0.0.0.0/0, "
               @"::/0. Import a .conf file for multiple peers."];
}
- (void)openvpn {
    [self beginSection];
    [self field:@"Profile" key:@"name" hint:@"Studio"];
    [self field:@"Server" key:@"host" hint:@"vpn.example.com"];
    [self field:@"Port" key:@"port" hint:@"1194"];
    self.fields[@"port"].stringValue = @"1194";
    [self choice:@"Transport" key:@"transport" values:@[ @"UDP", @"TCP" ]];
    NSPopUpButton *login = [self choice:@"Sign in"
                                    key:@"login"
                                 values:@[ @"Certificate only", @"Username and password" ]];
    [login selectItemAtIndex:1];
    [self note:@"Choose the CA or a PKCS#12 bundle under Identity. Tunrook asks for credentials "
               @"when connecting."];
    [self beginSection];
    [self file:@"CA certificate" key:@"ca"];
    [self file:@"Client cert" key:@"cert"];
    [self file:@"Private key" key:@"key"];
    [self file:@"PKCS#12" key:@"pkcs12"];
    [self choice:@"TLS protection"
             key:@"tls"
          values:@[
              @"None", @"tls-auth · direction 1", @"tls-auth · direction 0", @"tls-crypt",
              @"tls-crypt-v2"
          ]];
    [self file:@"TLS key" key:@"tlsFile"];
    [self note:@"Choose a client certificate and key together, or a PKCS#12 bundle. Files are "
               @"copied into Keychain."];
    [self beginSection];
    [self field:@"DNS servers" key:@"dns" hint:@"10.0.0.53, fd00::53"];
    [self field:@"Split domains" key:@"domains" hint:@"corp.example, lab.example"];
    [self note:@"Leave both fields empty to use settings from the server. Enter domain suffixes to "
               @"restrict these resolvers to matching names. Split DNS requires OpenVPN 2.7 or "
               @"later."];
}
- (void)protocolChanged:(NSPopUpButton *)sender {
    self.hint.stringValue = @[
        @"Enter the VPN hostname, optionally followed by a port or group path. Browser sign-in opens when requested.",
        @"Use the GlobalProtect portal or gateway hostname. SAML opens inside Tunrook when requested.",
        @"Use the FortiGate SSL VPN address and port, for example vpn.example.com:10443.",
        @"Enter your Pulse Secure gateway. Select a realm when prompted during sign-in.",
        @"Enter your Juniper Network Connect sign-in URL, including its path if needed.",
        @"Enter the F5 BIG-IP access portal URL supplied by your administrator.",
        @"Enter the Array Networks SSL VPN gateway and its optional port."
    ][sender.indexOfSelectedItem];
}
- (void)gateway {
    [self beginSection];
    [self field:@"Gateway" key:@"gateway" hint:@"vpn.example.com:443/group"];
    NSPopUpButton *protocol =
        [self choice:@"Protocol"
                 key:@"protocol"
              values:@[
                  @"Cisco AnyConnect", @"GlobalProtect", @"Fortinet FortiGate", @"Pulse Secure",
                  @"Juniper Network Connect", @"F5 BIG-IP", @"Array Networks"
              ]];
    protocol.target = self;
    protocol.action = @selector(protocolChanged:);
    [self note:@""];
    [self protocolChanged:protocol];
}
- (BOOL)submit {
    if (self.tabs && self.tabs.selectedSegment == 0) {
        self.tabs.selectedSegment = 1;
        [self selectSection:self.tabs];
        return NO;
    }
    NSMutableDictionary *values = [NSMutableDictionary dictionary];
    for (NSString *key in self.fields) {
        NSControl *control = self.fields[key];
        if ([control isKindOfClass:NSPopUpButton.class]) {
            values[key] = @([(NSPopUpButton *)control indexOfSelectedItem]).stringValue;
        } else if ([control isKindOfClass:NSButton.class]) {
            values[key] = control.toolTip ?: @"";
        } else
            values[key] = control.stringValue;
        control.enabled = NO;
    }
    self.tabs.enabled = NO;
    request = [[NSJSONSerialization dataWithJSONObject:values options:0 error:nil] mutableCopy];
    return YES;
}
@end

void show_editor(int kind) {
    request = nil;
    editor = [[ProfileEditor alloc] initWithFrame:NSMakeRect(0, 0, 358, kind == 2 ? 132 : 330)];
    editor.fields = [NSMutableDictionary dictionary];
    editor.sections = [NSMutableArray array];
    if (kind != 2) {
        NSArray *labels =
            kind == 0 ? @[ @"Interface", @"Peer" ] : @[ @"Server", @"Identity", @"DNS" ];
        editor.tabs =
            [NSSegmentedControl segmentedControlWithLabels:labels
                                              trackingMode:NSSegmentSwitchTrackingSelectOne
                                                    target:editor
                                                    action:@selector(selectSection:)];
        editor.tabs.selectedSegment = 0;
        editor.tabs.frame = NSMakeRect(0, editor.bounds.size.height - 30, 358, 28);
        editor.tabs.segmentDistribution = NSSegmentDistributionFill;
        [editor addSubview:editor.tabs];
    }
    if (kind == 0)
        [editor wireguard];
    else if (kind == 1)
        [editor openvpn];
    else
        [editor gateway];
    present_editor(
        @[ @"Add WireGuard profile", @"Add OpenVPN profile", @"Add OpenConnect gateway" ][kind],
        editor, editor.first,
        ^BOOL {
          return [editor submit];
        },
        ^{
          editor = nil;
        });
    [editor updateAction];
}

const void *editor_input(size_t *size) {
    *size = request.length;
    return editor ? request.bytes : (const void *)"";
}
void editor_reply(const char *error) {
    [request resetBytesInRange:NSMakeRange(0, request.length)];
    request = nil;
    if (error) {
        for (NSControl *control in editor.fields.allValues)
            control.enabled = YES;
        editor.tabs.enabled = YES;
        page_error(editor, @(error));
    } else {
        dismiss_page(editor);
        editor = nil;
    }
}
