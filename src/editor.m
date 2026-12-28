#import "login.h"

// Each section is a small form in the existing dashboard. Field identifiers
// are the schema shared with editor.rs, never user-supplied directives.
static NSColor *tint(void) { return [NSColor colorWithSRGBRed:0.56 green:0.83 blue:0.80 alpha:1]; }

@interface ProfileEditor : NSView <NSTextFieldDelegate>
@property(nonatomic) BOOL fortinet;
@property(nonatomic) BOOL updating;
@property(nonatomic) BOOL imported;
@property(nonatomic) BOOL custom;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSControl *> *fields;
@property(nonatomic, strong) NSMutableArray<NSView *> *sections;
@property(nonatomic, strong) NSSegmentedControl *tabs;
@property(nonatomic, strong) NSTextField *hint;
@property(nonatomic, strong) NSView *section;
@property(nonatomic, strong) NSControl *first;
@property(nonatomic, weak) NSControl *invalidField;
@property(nonatomic, strong) NSTextField *requiredLabel;
@property(nonatomic) CGFloat y;
@end
static ProfileEditor *editor;
static NSMutableData *request;

@implementation ProfileEditor
- (void)updateAction {
    page_action(self, self.tabs && !self.imported && !self.fields[@"psk"] &&
                              self.tabs.selectedSegment == 0
                          ? @"Next →"
                          : @"Save profile");
}
- (void)clearRequired {
    if (!self.invalidField)
        return;
    NSView *row = self.invalidField.superview;
    row.layer.borderColor = tint().CGColor;
    row.layer.borderWidth = self.invalidField.currentEditor ? 1 : 0;
    [self.requiredLabel removeFromSuperview];
    self.invalidField = nil;
    page_error(self, @"");
}
- (void)markRequired:(NSControl *)field {
    [self clearRequired];
    self.invalidField = field;
    NSView *row = field.superview;
    row.layer.borderWidth = 1;
    row.layer.borderColor = NSColor.systemRedColor.CGColor;
    NSTextField *badge = [NSTextField labelWithString:@"Required"];
    badge.textColor = NSColor.systemRedColor;
    badge.font = [NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
    badge.alignment = NSTextAlignmentRight;
    badge.autoresizingMask = NSViewMinXMargin;
    badge.frame = NSMakeRect(row.bounds.size.width - 80, 25, 68, 16);
    self.requiredLabel = badge;
    [row addSubview:badge];
}
- (void)selectSection:(NSSegmentedControl *)sender {
    [self clearRequired];
    page_error(self, @"");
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
- (void)controlTextDidChange:(NSNotification *)note {
    if (self.invalidField == note.object &&
        [[self.invalidField.stringValue stringByTrimmingCharactersInSet:
          NSCharacterSet.whitespaceAndNewlineCharacterSet] length])
        [self clearRequired];
    NSString *key = [note.object identifier];
    if ([key isEqual:@"networks"])
        [(NSPopUpButton *)self.fields[@"routing"] selectItemAtIndex:3];
    if ([key isEqual:@"dns"] || [key isEqual:@"domains"])
        [(NSPopUpButton *)self.fields[@"resolver"] selectItemAtIndex:2];
}
- (void)controlTextDidBeginEditing:(NSNotification *)note {
    if (self.invalidField == note.object) return;
    NSView *tile = [note.object superview];
    tile.layer.borderColor = tint().CGColor;
    tile.layer.borderWidth = 1;
}
- (void)controlTextDidEndEditing:(NSNotification *)note {
    if (self.invalidField == note.object) return;
    NSView *tile = [note.object superview];
    tile.layer.borderWidth = 0;
}
- (void)row:(NSString *)label key:(NSString *)key control:(NSControl *)control {
    BOOL input = [control isKindOfClass:NSTextField.class];
    CGFloat height = input ? 46 : 32;
    self.y -= height + 8;
    NSView *row =
        [[NSView alloc] initWithFrame:NSMakeRect(0, self.y, self.bounds.size.width, height)];
    row.autoresizingMask = NSViewWidthSizable;
    row.wantsLayer = YES;
    row.layer.backgroundColor =
        [NSColor colorWithSRGBRed:0.164 green:0.17 blue:0.202 alpha:1].CGColor;
    row.layer.cornerRadius = 6;
    NSTextField *caption = [NSTextField labelWithString:label];
    caption.font = [NSFont systemFontOfSize:input ? 11 : 12 weight:NSFontWeightMedium];
    caption.textColor = [NSColor colorWithSRGBRed:0.70 green:0.73 blue:0.80 alpha:1];
    caption.frame =
        input ? NSMakeRect(12, 25, row.bounds.size.width - 24, 16) : NSMakeRect(12, 7, 112, 18);
    control.frame = input ? NSMakeRect(10, 4, row.bounds.size.width - 20, 21)
                          : NSMakeRect(124, 3, row.bounds.size.width - 132, 26);
    control.autoresizingMask = NSViewWidthSizable;
    control.accessibilityLabel = label;
    control.identifier = key;
    [row addSubview:caption];
    [row addSubview:control];
    [self.section addSubview:row];
    self.fields[key] = control;
    if (input && !self.first)
        self.first = control;
}
- (void)field:(NSString *)label key:(NSString *)key hint:(NSString *)hint {
    BOOL secret = [key hasPrefix:@"secret"] || [key isEqual:@"psk"] ||
                  [key isEqual:@"PrivateKey"] || [key isEqual:@"PresharedKey"];
    NSTextField *field = secret ? [NSSecureTextField new] : [NSTextField new];
    field.bezeled = NO;
    field.drawsBackground = NO;
    field.focusRingType = NSFocusRingTypeNone;
    field.delegate = self;
    field.placeholderAttributedString = [[NSAttributedString alloc]
        initWithString:hint
            attributes:@{NSForegroundColorAttributeName : [NSColor colorWithWhite:0.65 alpha:1]}];
    field.usesSingleLineMode = YES;
    field.font = [NSFont systemFontOfSize:13];
    [self row:label key:key control:field];
}
- (NSPopUpButton *)choice:(NSString *)label key:(NSString *)key values:(NSArray *)values {
    NSPopUpButton *popup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
    popup.bordered = NO;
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
    pick.bordered = NO;
    pick.contentTintColor = tint();
    pick.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [self row:label key:key control:pick];
    NSRect rect = pick.frame;
    rect.size.width -= 31;
    pick.frame = rect;
    NSButton *clear = [NSButton buttonWithTitle:@"×" target:self action:@selector(clearFile:)];
    clear.hidden = YES;
    clear.identifier = key;
    clear.accessibilityLabel = [@"Clear " stringByAppendingString:label];
    clear.frame = NSMakeRect(NSMaxX(rect) + 4, 3, 27, 26);
    clear.autoresizingMask = NSViewMinXMargin;
    [pick.superview addSubview:clear];
}
- (void)note:(NSString *)text {
    NSTextField *hint = [NSTextField wrappingLabelWithString:text];
    hint.font = [NSFont systemFontOfSize:12];
    hint.textColor = [NSColor colorWithSRGBRed:0.68 green:0.70 blue:0.75 alpha:1];
    hint.frame = NSMakeRect(0, 0, self.bounds.size.width, self.y - 8);
    hint.autoresizingMask = NSViewWidthSizable;
    [self.section addSubview:hint];
    self.hint = hint;
}
- (void)wireguard {
    [self beginSection];
    [self field:@"Connection name" key:@"name" hint:@"Home lab"];
    [self field:@"Device address · CIDR" key:@"Address" hint:@"10.0.0.2/32"];
    [self field:@"Private key" key:@"PrivateKey" hint:@"Device private key"];
    [self field:@"DNS" key:@"DNS" hint:@"Optional · 10.0.0.1"];
    [self note:@"Use the Address and PrivateKey from [Interface]. Next, enter the server details "
               @"from [Peer]."];
    [self beginSection];
    [self field:@"Endpoint" key:@"Endpoint" hint:@"vpn.example.com:51820"];
    [self field:@"Public key" key:@"PublicKey" hint:@"Paste the server’s public key"];
    [self field:@"Allowed IPs" key:@"AllowedIPs" hint:@"10.0.0.0/24, fd00::/64"];
    [self field:@"Preshared key" key:@"PresharedKey" hint:@"Optional"];
    [self note:@"Allowed IPs select the routes through this peer. For all traffic use 0.0.0.0/0, "
               @"::/0. Import a .conf file for multiple peers."];
    [self beginSection];
    [self field:@"MTU" key:@"MTU" hint:@"Automatic"];
    [self field:@"Listen port" key:@"ListenPort" hint:@"Automatic"];
    [self field:@"Keepalive" key:@"PersistentKeepalive" hint:@"Seconds · optional"];
    [self note:@"Optional. Keep the defaults unless your VPN instructions specify these values."];
}
- (void)tlsChanged:(NSPopUpButton *)sender {
    self.fields[@"tlsFile"].superview.hidden = sender.indexOfSelectedItem == 0;
}
- (void)openvpn {
    [self beginSection];
    [self field:@"Connection name" key:@"name" hint:@"Studio"];
    [self field:@"Server address" key:@"host" hint:@"vpn.example.com"];
    [self field:@"Port" key:@"port" hint:@"1194"];
    self.fields[@"port"].stringValue = @"1194";
    [self choice:@"Transport" key:@"transport" values:@[ @"UDP", @"TCP" ]];
    NSPopUpButton *login = [self choice:@"Sign in"
                                    key:@"login"
                                 values:@[ @"Certificate only", @"Username and password", @"Password + MFA (SCRV1)" ]];
    [login selectItemAtIndex:1];
    [self note:@"Choose the CA or a PKCS#12 bundle under Identity. Tunrook asks for credentials "
               @"when connecting."];
    [self beginSection];
    [self file:@"CA certificate" key:@"ca"];
    [self file:@"Client cert" key:@"cert"];
    [self file:@"Private key" key:@"key"];
    [self file:@"PKCS#12" key:@"pkcs12"];
    NSPopUpButton *tls = [self choice:@"TLS protection"
                                  key:@"tls"
                               values:@[
                                   @"None", @"tls-auth · direction 1", @"tls-auth · direction 0",
                                   @"tls-crypt", @"tls-crypt-v2"
                               ]];
    [self file:@"TLS key" key:@"tlsFile"];
    tls.target = self;
    tls.action = @selector(tlsChanged:);
    [self tlsChanged:tls];
    [self note:@"Choose a client certificate and key together, or a PKCS#12 bundle. Files are "
               @"copied into Keychain."];
    [self beginSection];
    [self networkFields:NO];
}
- (void)networkFields:(BOOL)existing {
    NSPopUpButton *mode = [self
        choice:@"VPN routes"
           key:@"routing"
        values:@[ @"Keep profile", @"Server settings", @"All IPv4 traffic", @"Selected networks" ]];
    if (!existing)
        [mode selectItemAtIndex:1];
    [self field:@"Networks · comma-separated CIDRs" key:@"networks" hint:@"10.0.0.0/8, fd00::/64"];
    NSPopUpButton *resolver =
        [self choice:@"DNS"
                 key:@"resolver"
              values:@[ @"Keep profile", @"Server settings", @"Custom servers" ]];
    if (!existing)
        [resolver selectItemAtIndex:1];
    [self field:@"DNS servers" key:@"dns" hint:@"10.0.0.53, fd00::53"];
    [self field:@"Split domains" key:@"domains" hint:@"corp.example, lab.example"];
    [self note:@"Selected networks ignores server routes. Include the DNS server’s network in your "
               @"list. Leave split domains blank for default DNS."];
}
- (void)protocolChanged:(NSPopUpButton *)sender {
    self.hint.stringValue = @[
        @"Use the server address from Cisco Secure Client. Sign in when you connect.",
        @"Use the GlobalProtect portal or gateway hostname. SAML opens inside Tunrook when requested.",
        @"", @"Enter your Pulse Secure gateway. Select a realm when prompted during sign-in.",
        @"Enter your Juniper Network Connect sign-in URL, including its path if needed.",
        @"Enter the F5 BIG-IP access portal URL supplied by your administrator.",
        @"Enter the Array Networks SSL VPN gateway and its optional port."
    ][sender.selectedItem.tag];
}
- (void)ipsec {
    [self beginSection];
    [self field:@"Connection name" key:@"name" hint:@"Work"];
    [self field:@"Remote gateway" key:@"host" hint:@"IP address or vpn.example.com"];
    [self field:@"Username · EAP" key:@"user" hint:@"Your VPN username"];
    [self field:@"Pre-shared key · PSK" key:@"psk" hint:@"Paste the key supplied by IT"];
    [self note:@"The key is saved in Keychain. Enter your account password when connecting. Both "
               @"phases use SHA-256."];
    [self beginSection];
    [self field:@"Local ID · optional" key:@"local" hint:@"Defaults to your username"];
    [self field:@"Remote ID · optional"
            key:@"remote"
           hint:@"Any gateway ID authenticated by the PSK"];
    [self field:@"Remote network · optional" key:@"subnet" hint:@"10.0.0.0/24"];
    [self
        note:
            @"Leave the network empty to accept routes negotiated with the gateway, possibly all "
            @"IPv4 traffic. To limit the tunnel to one subnet, enter its IPv4 address and prefix."];
}
- (void)gateway {
    [self beginSection];
    if (!self.fortinet) {
        NSPopUpButton *protocol =
            [self choice:@"VPN client"
                     key:@"protocol"
                  values:@[
                      @"Cisco AnyConnect", @"GlobalProtect", @"Pulse Secure",
                      @"Juniper Network Connect", @"F5 BIG-IP", @"Array Networks"
                  ]];
        // Protocol IDs follow PROTOCOLS in openconnect.rs. Fortinet has its own entry screen.
        for (NSMenuItem *item in protocol.itemArray) {
            NSInteger index = [protocol indexOfItem:item];
            item.tag = index >= 2 ? index + 1 : index;
        }
        protocol.target = self;
        protocol.action = @selector(protocolChanged:);
    }
    [self field:@"Remote gateway"
            key:@"gateway"
           hint:self.fortinet ? @"vpn.example.com:10443"
                              : @"vpn.example.com or vpn.example.com/group"];
    [self field:@"Connection name · optional" key:@"name" hint:@"Work"];
    if (self.fortinet) {
        [self note:@"SSL VPN only. Include the port after a colon if your instructions specify "
                   @"one. For IPsec, select Cancel and choose IPsec VPN."];
    } else {
        [self note:@""];
        [self protocolChanged:(NSPopUpButton *)self.fields[@"protocol"]];
    }
}
- (BOOL)checkRequired {
    [self clearRequired];
    NSArray *keys =
        self.fields[@"psk"]       ? @[ @"name", @"host", @"user", @"psk" ]
        : self.fields[@"gateway"] ? @[ @"gateway" ]
        : self.fields[@"host"]
            ? @[ @"name", @"host", @"port" ]
            : @[ @"name", @"Address", @"PrivateKey", @"Endpoint", @"PublicKey", @"AllowedIPs" ];
    if (self.custom)
        return YES;
    if (self.imported)
        keys = @[ @"name" ];
    for (NSString *key in keys) {
        if (self.updating && [key isEqual:@"psk"])
            continue;
        NSControl *field = self.fields[key];
        if (self.tabs && !self.fields[@"psk"] && self.tabs.selectedSegment == 0 &&
            ![field isDescendantOf:self.sections[0]])
            continue;
        if (![field.stringValue
                 stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]
                 .length) {
            for (NSUInteger i = 0; i < self.sections.count; i++) {
                if (self.tabs && [field isDescendantOf:self.sections[i]]) {
                    self.tabs.selectedSegment = i;
                    [self selectSection:self.tabs];
                }
            }
            [self.window makeFirstResponder:field];
            [self markRequired:field];
            page_error(self, [NSString stringWithFormat:@"Enter %@ to continue.",
                                                        field.accessibilityLabel.lowercaseString]);
            [self updateAction];
            return NO;
        }
    }
    return YES;
}
- (BOOL)submit {
    if (![self checkRequired])
        return NO;
    if (self.tabs && !self.imported && !self.fields[@"psk"] && self.tabs.selectedSegment == 0) {
        self.tabs.selectedSegment = 1;
        [self selectSection:self.tabs];
        return NO;
    }
    NSMutableDictionary *values = [NSMutableDictionary dictionary];
    if (self.fortinet)
        values[@"protocol"] = @"2";
    for (NSString *key in self.fields) {
        NSControl *control = self.fields[key];
        if ([control isKindOfClass:NSPopUpButton.class]) {
            NSPopUpButton *popup = (NSPopUpButton *)control;
            values[key] =
                @([key isEqual:@"protocol"] ? popup.selectedItem.tag : popup.indexOfSelectedItem)
                    .stringValue;
        } else if ([control isKindOfClass:NSButton.class]) {
            values[key] = control.toolTip ?: @"";
        } else
            values[key] = control.stringValue;
        control.enabled = NO;
    }
    if (values[@"routing"] && ![values[@"routing"] isEqual:@"3"])
        [values removeObjectForKey:@"networks"];
    if (values[@"resolver"] && ![values[@"resolver"] isEqual:@"2"])
        [values removeObjectsForKeys:@[@"dns",@"domains"]];
    if (self.fields[@"tlsFile"].superview.hidden)
        [values removeObjectForKey:@"tlsFile"];
    self.tabs.enabled = NO;
    request = [[NSJSONSerialization dataWithJSONObject:values options:0 error:nil] mutableCopy];
    return YES;
}
@end

static void display_editor(int kind, NSDictionary *values) {
    BOOL network = [values[@"network"] boolValue];
    NSArray *rows = values[@"rows"];
    NSArray *missing = values[@"missing"];
    request = nil;
    editor =
        [[ProfileEditor alloc] initWithFrame:NSMakeRect(0, 0, 358,
                                                        missing ? 130 + 40 * missing.count
                                                        : rows  ? MAX(338, 172 + 54 * rows.count)
                                                        : kind == 3 ? 174
                                                        : kind == 2 ? 208
                                                        : kind == 0 ? 316
                                                                    : 338)];
    editor.fields = [NSMutableDictionary dictionary];
    editor.sections = [NSMutableArray array];
    editor.fortinet = kind == 3;
    editor.updating = values != nil;
    editor.imported = rows != nil || missing != nil;
    if (network || (!editor.imported && (kind < 2 || kind == 4))) {
        NSArray *labels = network     ? @[ @"Profile", @"Network" ]
                          : kind == 4 ? @[ @"Connection", @"Advanced" ]
                          : kind == 0 ? @[ @"This Mac", @"Peer", @"Advanced" ]
                                      : @[ @"Server", @"Identity", @"Network" ];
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
    if (missing) {
        [editor beginSection];
        [editor field:@"Connection name" key:@"name" hint:@"Work"];
        for (NSArray *file in missing) {
            [editor file:file[1] key:file[0]];
            NSButton *button = (NSButton *)editor.fields[file[0]];
            button.title = [@"Choose " stringByAppendingString:file[2]];
        }
        [editor note:@"These files were missing or unreadable. Choose each one to complete the "
                     @"import. Originals stay unchanged."];
    } else if (rows) {
        [editor beginSection];
        [editor field:@"Connection name" key:@"name" hint:@"Work"];
        for (NSArray *row in rows) {
            [editor field:row[1] key:row[0] hint:@"Enter a value"];
            editor.fields[row[0]].stringValue = row[2];
        }
        if ([values[@"addDNS"] boolValue])
            [editor field:@"DNS · optional" key:@"newDNS" hint:@"10.0.0.53"];
        [editor note:network
                         ? @"Clear a route or DNS value to remove it. Use Network to replace rules."
                         : @"Keys stay in Keychain. Allowed IPs select routes per peer."];
        if (network) {
            [editor beginSection];
            [editor networkFields:YES];
        }
    } else if (kind == 4)
        [editor ipsec];
    else if (kind == 0)
        [editor wireguard];
    else if (kind == 1)
        [editor openvpn];
    else
        [editor gateway];
    for (NSString *key in values) {
        NSControl *control = editor.fields[key];
        if (!control)
            continue;
        if ([control isKindOfClass:NSPopUpButton.class]) {
            [(NSPopUpButton *)control selectItemWithTag:[values[key] integerValue]];
            [editor protocolChanged:(NSPopUpButton *)control];
        } else
            control.stringValue = values[key];
    }
    for (NSString *key in values[@"settings"]) {
        NSControl *control = editor.fields[key];
        NSString *value = values[@"settings"][key];
        if ([control isKindOfClass:NSPopUpButton.class])
            [(NSPopUpButton *)control selectItemAtIndex:value.integerValue];
        else
            control.stringValue = value;
    }
    if (values && editor.fields[@"psk"]) {
        NSTextField *secret = (NSTextField *)editor.fields[@"psk"];
        secret.placeholderString = @"Leave blank to keep existing key";
    }
    NSString *title =
        @[ @"WireGuard", @"OpenVPN", @"Work VPN", @"FortiGate · SSL VPN", @"IPsec · IKEv2" ][kind];
    present_editor(
        missing  ? @"Complete OpenVPN import"
        : values ? [@"Edit " stringByAppendingString:title]
                 : title,
        editor, editor.first,
        ^BOOL {
          return [editor submit];
        },
        ^{
          editor = nil;
        });
    [editor updateAction];
}

void show_editor(int kind) { display_editor(kind, nil); }
void show_existing(int kind, const void *input, size_t length) {
    NSDictionary *data = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:input
                                                                                length:length]
                                                         options:0
                                                           error:nil];
    display_editor(kind, data);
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

// Only local code supplies row types, labels and identifiers.
void show_panel(const void *input, size_t length) {
    NSDictionary *data = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:input
                                                                                length:length]
                                                         options:0
                                                           error:nil];
    NSArray *rows = data[@"controls"];
    request = nil;
    NSTextField *note = [NSTextField wrappingLabelWithString:data[@"info"]];
    note.font = [NSFont systemFontOfSize:12];
    CGFloat height = 16 + ceil([note.cell cellSizeForBounds:NSMakeRect(0, 0, 354, CGFLOAT_MAX)].height);
    for (NSArray *row in rows)
        height += [row[0] isEqual:@"choice"] || [row[0] isEqual:@"pick"] ? 40 : 54;
    editor = [[ProfileEditor alloc] initWithFrame:NSMakeRect(0, 0, 358, height)];
    editor.fields = [NSMutableDictionary dictionary];
    editor.sections = [NSMutableArray array];
    editor.imported = YES;
    editor.custom = YES;
    [editor beginSection];
    for (NSArray *row in rows) {
        NSString *key = row[1];
        if ([row[0] isEqual:@"pick"])
            [editor file:row[2] key:key];
        else if ([row[0] isEqual:@"choice"]) {
            NSPopUpButton *popup = [editor choice:row[2] key:key values:row[3]];
            [popup selectItemAtIndex:[row[4] integerValue]];
        } else {
            [editor field:row[2] key:key hint:row[3]];
            editor.fields[key].stringValue = row[4];
        }
    }
    [editor note:data[@"info"]];
    present_editor(
        data[@"title"], editor, editor.first,
        ^BOOL {
          return [editor submit];
        },
        ^{
          editor = nil;
        });
    page_action(editor, data[@"action"]);
}
