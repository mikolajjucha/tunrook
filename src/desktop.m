#import <AppKit/AppKit.h>
#import <CommonCrypto/CommonDigest.h>
#import <ServiceManagement/ServiceManagement.h>
#import <UserNotifications/UserNotifications.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>

static NSString *const alerts = @"TunnelNotifications";
static NSString *const dock = @"HideDock";
static NSString *const resume = @"ReconnectOnWake";
static NSString *const network = @"ReconnectOnNetwork";
static NSString *const startup = @"StartupProfile";
static unsigned power;
static BOOL bundled(void);
@interface TunnelAlerts : NSObject <UNUserNotificationCenterDelegate>
@end
@implementation TunnelAlerts
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))done {
    (void)center;
    (void)notification;
    done(UNNotificationPresentationOptionBanner);
}
@end
static void policy(BOOL hide) {
    [NSApp setActivationPolicy:hide ? NSApplicationActivationPolicyAccessory
                                    : NSApplicationActivationPolicyRegular];
}
void desktop_notice(int event);
void desktop_install(void) {
    [NSNotificationCenter.defaultCenter addObserverForName:@"TunrookNeedsCode" object:nil
        queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            (void)note;
            desktop_notice(3);
        }];
    if (bundled()) {
        static TunnelAlerts *delegate;
        delegate = [TunnelAlerts new];
        UNUserNotificationCenter.currentNotificationCenter.delegate = delegate;
    }
    NSNotificationCenter *c = NSWorkspace.sharedWorkspace.notificationCenter;
    [c addObserverForName:NSWorkspaceWillSleepNotification
                   object:nil
                    queue:NSOperationQueue.mainQueue
               usingBlock:^(NSNotification *note) {
                 (void)note;
                 power |= 1;
               }];
    [c addObserverForName:NSWorkspaceDidWakeNotification
                   object:nil
                    queue:NSOperationQueue.mainQueue
               usingBlock:^(NSNotification *note) {
                 (void)note;
                 power |= 2;
               }];
    if ([NSUserDefaults.standardUserDefaults boolForKey:dock])
        policy(YES);
}
unsigned desktop_power(void) {
    unsigned value = power;
    power = 0;
    return value;
}
static BOOL bundled(void) {
    return [NSBundle.mainBundle.bundleIdentifier isEqual:@"io.github.mikolajjucha.tunrook"];
}
unsigned desktop_settings(void) {
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    SMAppServiceStatus login =
        bundled() ? SMAppService.mainAppService.status : SMAppServiceStatusNotRegistered;
    return ([d boolForKey:@"GlobalQuickConnect"] ? 64 : 0) | ([d boolForKey:network] ? 32 : 0) | (login == SMAppServiceStatusEnabled ? 1 : 0) |
           ([d boolForKey:resume] ? 2 : 0) | ([d boolForKey:alerts] ? 4 : 0) |
           ([d boolForKey:dock] ? 8 : 0) | (login == SMAppServiceStatusRequiresApproval ? 16 : 0);
}
int desktop_change(unsigned bit, int on) {
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    switch (bit) {
    case 1:
        if (!bundled())
            return 0;
        if (!on)
            return [SMAppService.mainAppService unregisterAndReturnError:nil];
        if (SMAppService.mainAppService.status != SMAppServiceStatusRequiresApproval &&
            ![SMAppService.mainAppService registerAndReturnError:nil])
            return 0;
        if (SMAppService.mainAppService.status == SMAppServiceStatusRequiresApproval)
            [SMAppService openSystemSettingsLoginItems];
        return 1;
    case 2:
        [d setBool:on forKey:resume];
        return 1;
    case 4:
        if (!bundled())
            return 0;
        [d setBool:on forKey:alerts];
        if (on)
            [UNUserNotificationCenter.currentNotificationCenter
                requestAuthorizationWithOptions:UNAuthorizationOptionAlert
                              completionHandler:^(BOOL granted, NSError *error) {
                                (void)error;
                                if (!granted)
                                    dispatch_async(dispatch_get_main_queue(), ^{
                                      [d setBool:NO forKey:alerts];
                                      [NSWorkspace.sharedWorkspace
                                          openURL:[NSURL URLWithString:
                                                             @"x-apple.systempreferences:com.apple."
                                                             @"Notifications-Settings.extension"]];
                                    });
                              }];
        return 1;
    case 64:
        [d setBool:on forKey:@"GlobalQuickConnect"];
        return 1;
    case 32:
        [d setBool:on forKey:network];
        return 1;
    case 8:
        policy(on);
        [d setBool:on forKey:dock];
        return 1;
    default:
        return 0;
    }
}
void desktop_notice(int event) {
    if (!bundled() || ![NSUserDefaults.standardUserDefaults boolForKey:alerts])
        return;
    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
    content.title = @"Tunrook";
    content.body = event == 3 ? @"Enter your one-time code in Tunrook."
                   : event == 4 ? @"VPN interrupted. Retrying automatically."
                   : event == 5 ? @"The monitored service is unreachable."
                   : event == 6 ? @"Connecting to your backup VPN."
                   : event == 1   ? @"VPN connected."
                   : event == 2 ? @"VPN connection ended unexpectedly."
                                : @"VPN disconnected.";
    [UNUserNotificationCenter.currentNotificationCenter
        addNotificationRequest:[UNNotificationRequest requestWithIdentifier:@"connection"
                                                                    content:content
                                                                    trigger:nil]
         withCompletionHandler:nil];
}
// Only opaque identifiers are stored in defaults, never profile names or gateways.
static NSString *identifier(const char *key) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(key, (CC_LONG)strlen(key), hash);
    return [[NSData dataWithBytes:hash length:sizeof(hash)] base64EncodedStringWithOptions:0];
}
int desktop_rank(const char *key, int update) {
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    NSString *ID = identifier(key), *star = [@"favorite." stringByAppendingString:ID];
    if (update == 1)
        [d setBool:![d boolForKey:star] forKey:star];
    if (update == 2)
        [d setObject:ID forKey:@"LastConnected"];
    if (update == 4) {
        if ([[d stringForKey:startup] isEqual:ID])
            [d removeObjectForKey:startup];
        else
            [d setObject:ID forKey:startup];
    }
    if (update == 3) {
        if ([[d stringForKey:startup] isEqual:ID])
            [d removeObjectForKey:startup];
        [d removeObjectForKey:star];
        if ([[d stringForKey:@"LastConnected"] isEqual:ID])
            [d removeObjectForKey:@"LastConnected"];
    }
    return ([[d stringForKey:startup] isEqual:ID] ? 4 : 0) | ([d boolForKey:star] ? 2 : 0) |
           ([[d stringForKey:@"LastConnected"] isEqual:ID] ? 1 : 0);
}

typedef void (*Receive)(void *, const char *, const char *, uint32_t, uint32_t);
int tunnel_interfaces(void *ctx, Receive receive) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list))
        return 0;
    for (struct ifaddrs *p = list; p; p = p->ifa_next) {
        if (!p->ifa_addr || strncmp(p->ifa_name, "utun", 4))
            continue;
        int family = p->ifa_addr->sa_family;
        char ip[INET6_ADDRSTRLEN] = {0};
        if (family == AF_LINK && p->ifa_data) {
            struct if_data *data = p->ifa_data;
            receive(ctx, p->ifa_name, "", data->ifi_ibytes, data->ifi_obytes);
        } else if (family == AF_INET) {
            if (inet_ntop(family, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, ip, sizeof(ip)))
                receive(ctx, p->ifa_name, ip, 0, 0);
        } else if (family == AF_INET6) {
            struct in6_addr *addr = &((struct sockaddr_in6 *)p->ifa_addr)->sin6_addr;
            if (!IN6_IS_ADDR_LINKLOCAL(addr) && inet_ntop(family, addr, ip, sizeof(ip)))
                receive(ctx, p->ifa_name, ip, 0, 0);
        }
    }
    freeifaddrs(list);
    return 1;
}

// Only observe physical links. A VPN adding its own utun must never trigger a restart.
uint64_t physical_network(void) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list))
        return UINT64_MAX;
    uint64_t signature = 0;
    for (struct ifaddrs *p = list; p; p = p->ifa_next) {
        if (!p->ifa_addr || strncmp(p->ifa_name, "en", 2) || !(p->ifa_flags & IFF_UP) ||
            !(p->ifa_flags & IFF_RUNNING))
            continue;
        if (p->ifa_addr->sa_family == AF_INET) {
            uint32_t ip = ntohl(((struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr);
            if (ip && (ip >> 16) != 0xa9fe)
                signature += ((uint64_t)if_nametoindex(p->ifa_name) << 32) | ip;
        } else if (p->ifa_addr->sa_family == AF_INET6) {
            struct in6_addr *ip = &((struct sockaddr_in6 *)p->ifa_addr)->sin6_addr;
            if (!IN6_IS_ADDR_LINKLOCAL(ip) && !IN6_IS_ADDR_UNSPECIFIED(ip))
                signature |= 1ULL << 63;
        }
    }
    freeifaddrs(list);
    return signature;
}

#import <CoreLocation/CoreLocation.h>
#import <CoreWLAN/CoreWLAN.h>
static CLLocationManager *location;
void wifi_access(void) {
    if (!bundled())
        return;
    if (!location)
        location = [CLLocationManager new];
    if (location.authorizationStatus == kCLAuthorizationStatusNotDetermined)
        [location requestWhenInUseAuthorization];
}
int wifi_current(char *buf, size_t len) {
    @autoreleasepool {
        NSString *ssid = CWWiFiClient.sharedWiFiClient.interface.ssid;
        return ssid.length && [ssid getCString:buf maxLength:len encoding:NSUTF8StringEncoding];
    }
}
static int stored_rule(NSString *prefix, const char *idString, const char *write, char *buf, size_t len) {
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    NSString *key = [prefix stringByAppendingString:identifier(idString)];
    if (write) {
        if (*write)
            [d setObject:@(write) forKey:key];
        else
            [d removeObjectForKey:key];
        return 1;
    }
    return [[d stringForKey:key] getCString:buf maxLength:len encoding:NSUTF8StringEncoding];
}

int wifi_rule(const char *idString, const char *write, char *buf, size_t len) {
    return stored_rule(@"wifi.", idString, write, buf, len);
}
void recovery_key(const char *idString, char *buf, size_t len) {
    [identifier(idString) getCString:buf maxLength:len encoding:NSUTF8StringEncoding];
}
int recovery_rule(const char *idString, const char *write, char *buf, size_t len) {
    return stored_rule(@"recovery.", idString, write, buf, len);
}
