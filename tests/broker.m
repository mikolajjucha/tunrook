// Local tests use the calling user's identity. Nothing is registered with launchd.
#define TR_BROKER_TEST
#import "../src/broker.m"
#include <assert.h>

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--channel")) {
        char b;
        return read(3, &b, 1) == 1 && b == 'Q' && write(3, "R", 1) == 1 ? 0 : 1;
    }
    @autoreleasepool {
        assert(geteuid() != 0 && argc == 2);
        assert(!engine(0) && !engine(5) && !engine(UINT64_MAX));
        for (int i = 1; i <= 4; i++)
            assert(engine(i));
        assert(!protected_file(@(argv[0])));
        if (!protected_file(@TR_APP))
            assert(!protected_install());
        assert(protected_file(@"/bin/sh"));
        NSString *mac = @(argv[1]);
        for (NSString *exe in @[ @"Tunrook", @"TunrookBroker" ]) {
            NSString *req = requirement([mac stringByAppendingPathComponent:exe]);
            assert(req && req.length == 50);
            SecRequirementRef ref = NULL;
            assert(!SecRequirementCreateWithString((__bridge CFStringRef)req, 0, &ref));
            CFRelease(ref);
        }
        NSString *selfPath =
            NSProcessInfo.processInfo.arguments.firstObject.stringByStandardizingPath;
        if (!selfPath.isAbsolutePath)
            selfPath = [NSFileManager.defaultManager.currentDirectoryPath
                stringByAppendingPathComponent:selfPath];
        dispatch_queue_t q = dispatch_queue_create("broker.test", DISPATCH_QUEUE_SERIAL);
        xpc_connection_t listener = xpc_connection_create(NULL, q);
        NSString *identity = requirement(selfPath);
        assert(identity &&
               !xpc_connection_set_peer_code_signing_requirement(listener, identity.UTF8String));
        xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
          if (xpc_get_type(peer) != XPC_TYPE_CONNECTION)
              return;
          xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
            if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY)
                return;
            assert(installed_sender(msg, selfPath));
            assert(!installed_sender(msg, @"/bin/sh"));
            xpc_object_t response = xpc_dictionary_create_reply(msg);
            int pair[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
            assert(write(pair[0], "X", 1) == 1);
            xpc_dictionary_set_fd(response, "channel", pair[1]);
            close(pair[0]);
            close(pair[1]);
            xpc_connection_send_message(peer, response);
          });
          xpc_connection_resume(peer);
        });
        xpc_connection_resume(listener);
        xpc_connection_t client =
            xpc_connection_create_from_endpoint(xpc_endpoint_create(listener));
        xpc_connection_set_event_handler(client, ^(xpc_object_t e) {
          (void)e;
        });
        xpc_connection_resume(client);
        xpc_object_t reply =
            xpc_connection_send_message_with_reply_sync(client, xpc_dictionary_create_empty());
        assert(xpc_get_type(reply) == XPC_TYPE_DICTIONARY);
        int received = xpc_dictionary_dup_fd(reply, "channel");
        char token;
        assert(received >= 0 && read(received, &token, 1) == 1 && token == 'X');
        close(received);
        xpc_connection_cancel(client);
        xpc_connection_cancel(listener);
        pid_t pid;
        int fd = launch(argv[0], &pid);
        assert(fd >= 0);
        char b;
        assert(write(fd, "Q", 1) == 1 && read(fd, &b, 1) == 1 && b == 'R');
        close(fd);
        int status;
        assert(waitpid(pid, &status, 0) == pid && status == 0);
        puts("Broker allowlist, ownership, installed code requirements and inherited channel "
             "passed.");
    }
}
