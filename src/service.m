#import "service.h"
#import <ServiceManagement/ServiceManagement.h>
#include <fcntl.h>

static SMAppService *service(void) {
    return [SMAppService daemonServiceWithPlistName:@TR_SERVICE ".plist"];
}

// 0 = optional, 1 = enabled, 2 = waiting for approval, 3 = portable installation.
int broker_status(void) {
    @autoreleasepool {
        if (![NSBundle.mainBundle.bundlePath isEqual:@TR_APP] || !protected_file(@TR_APP))
            return 3;
        switch (service().status) {
        case SMAppServiceStatusEnabled:
            return 1;
        case SMAppServiceStatusRequiresApproval:
            return 2;
        default:
            return 0;
        }
    }
}
int broker_change(int enable) {
    @autoreleasepool {
        if (broker_status() == 3)
            return 0;
        if (!enable)
            return [service() unregisterAndReturnError:nil];
        if (!protected_install())
            return 0;
        if (![service() registerAndReturnError:nil] && broker_status() != 2)
            return 0;
        if (broker_status() == 2)
            [SMAppService openSystemSettingsLoginItems];
        return 1;
    }
}

int broker_connect(uint64_t kind) {
    @autoreleasepool {
        if (broker_status() != 1)
            return -1;
        NSString *peer = requirement(@TR_BIN "TunrookBroker");
        if (!peer)
            return -2;
        xpc_connection_t conn = xpc_connection_create_mach_service(
            TR_SERVICE, NULL, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
        if (!conn || xpc_connection_set_peer_code_signing_requirement(conn, peer.UTF8String))
            return -2;
        xpc_connection_set_event_handler(conn, ^(xpc_object_t e) {
          (void)e;
        });
        xpc_connection_resume(conn);
        xpc_object_t msg = xpc_dictionary_create_empty();
        xpc_dictionary_set_uint64(msg, "engine", kind);
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block xpc_object_t response = nil;
        xpc_connection_send_message_with_reply(
            conn, msg, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(xpc_object_t r) {
              response = r;
              dispatch_semaphore_signal(done);
            });
        long timeout =
            dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
        xpc_connection_cancel(conn);
        if (timeout || !response || xpc_get_type(response) != XPC_TYPE_DICTIONARY)
            return -2;
        int fd = xpc_dictionary_dup_fd(response, "channel");
        if (fd < 0)
            return -2;
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
            close(fd);
            return -2;
        }
        return fd;
    }
}
