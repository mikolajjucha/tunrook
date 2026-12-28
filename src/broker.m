#import "service.h"
#include <fcntl.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>

// No user-supplied paths, arguments, environment or shell. Only a connected
// socket is inherited at descriptor 3. Each protocol has its own validator.
static const char *engine(uint64_t kind) {
    switch (kind) {
    case 1:
        return TR_BIN "TunrookWG";
    case 2:
        return TR_BIN "TunrookOVPN";
    case 3:
        return TR_BIN "TunrookTunnel";
    case 4:
        return TR_BIN "TunrookIPsec";
    default:
        return NULL;
    }
}
static int launch(const char *path, pid_t *pid) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair))
        return -1;
    posix_spawn_file_actions_t files;
    posix_spawnattr_t attrs;
    if (posix_spawn_file_actions_init(&files))
        goto fail;
    if (posix_spawnattr_init(&attrs)) {
        posix_spawn_file_actions_destroy(&files);
        goto fail;
    }
    char *args[] = {(char *)path, "--channel", NULL};
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    int bad = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
              posix_spawn_file_actions_addopen(&files, 0, "/dev/null", O_RDONLY, 0) ||
              posix_spawn_file_actions_addopen(&files, 1, "/dev/null", O_WRONLY, 0) ||
              posix_spawn_file_actions_addopen(&files, 2, "/dev/null", O_WRONLY, 0) ||
              posix_spawn_file_actions_adddup2(&files, pair[1], 3) ||
              posix_spawn(pid, path, &files, &attrs, args, env);
    posix_spawn_file_actions_destroy(&files);
    posix_spawnattr_destroy(&attrs);
    if (bad)
        goto fail;
    close(pair[1]);
    return pair[0];
fail:
    close(pair[0]);
    close(pair[1]);
    return -1;
}
// Bind each request to the actual installed process, using the message audit
// token. A copy of the GUI next to different libraries must not be accepted.
static BOOL installed_sender(xpc_object_t msg, NSString *expected) {
    SecCodeRef code = NULL;
    if (SecCodeCreateWithXPCMessage(msg, 0, &code))
        return NO;
    CFDictionaryRef raw = NULL;
    BOOL valid =
        SecCodeCheckValidity(code, 0, NULL) == errSecSuccess &&
        SecCodeCopySigningInformation(code, kSecCSSigningInformation, &raw) == errSecSuccess;
    CFRelease(code);
    if (!valid)
        return NO;
    NSDictionary *info = CFBridgingRelease(raw);
    NSURL *file = info[(__bridge id)kSecCodeInfoMainExecutable];
    return [file.path isEqual:expected];
}
#ifndef TR_BROKER_TEST
static pid_t active;
static void handle(xpc_object_t msg, xpc_connection_t peer) {
    if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY)
        return;
    xpc_object_t response = xpc_dictionary_create_reply(msg);
    if (!response)
        return;
    struct stat console;
    const char *path = engine(xpc_dictionary_get_uint64(msg, "engine"));
    if (!active && path && !stat("/dev/console", &console) && console.st_uid != 0 &&
        console.st_uid == xpc_connection_get_euid(peer) &&
        installed_sender(msg, @TR_BIN "Tunrook") && protected_install()) {
        pid_t pid = 0;
        int fd = launch(path, &pid);
        if (fd >= 0) {
            active = pid;
            xpc_dictionary_set_fd(response, "channel", fd);
            close(fd);
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
              while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {
              }
              dispatch_async(dispatch_get_main_queue(), ^{
                active = 0;
              });
            });
        }
    }
    xpc_connection_send_message(peer, response);
}
int main(void) {
    @autoreleasepool {
        if (geteuid() != 0 || !protected_install())
            return 1;
        NSString *client = requirement(@TR_BIN "Tunrook");
        if (!client)
            return 1;
        static xpc_connection_t listener;
        listener = xpc_connection_create_mach_service(TR_SERVICE, dispatch_get_main_queue(),
                                                      XPC_CONNECTION_MACH_SERVICE_LISTENER);
        if (!listener ||
            xpc_connection_set_peer_code_signing_requirement(listener, client.UTF8String))
            return 1;
        xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
          if (xpc_get_type(peer) != XPC_TYPE_CONNECTION)
              return;
          xpc_connection_set_target_queue(peer, dispatch_get_main_queue());
          xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
            @autoreleasepool {
                handle(msg, peer);
            }
          });
          xpc_connection_resume(peer);
        });
        xpc_connection_resume(listener);
        dispatch_main();
    }
}
#endif
