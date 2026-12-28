// One-shot tunnel supervisor. No shell, configuration file, or user-specified executable.
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <limits.h>

static int line(int fd, char *buf, size_t cap) {
    for (size_t i = 0; i < cap; i++) {
        if (read(fd, buf + i, 1) != 1 || !buf[i] || buf[i] == '\r')
            return -1;
        if (buf[i] == '\n') {
            buf[i] = 0;
            return i ? 0 : -1;
        }
    }
    return -1;
}
static int allowed(const char *protocol) {
    const char *names[] = {"anyconnect", "gp", "fortinet", "pulse", "nc", "f5", "array"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++)
        if (!strcmp(protocol, names[i]))
            return 1;
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 2)
        return 1;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    if (strlcpy(addr.sun_path, argv[1], sizeof(addr.sun_path)) >= sizeof(addr.sun_path))
        return 1;
    int inherited = !strcmp(argv[1], "--channel");
    int fd = inherited ? 3 : socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || (!inherited && connect(fd, (struct sockaddr *)&addr, sizeof(addr))) ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
        return 1;
    struct timeval timeout = {15, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    char proto[32], url[8192], cert[512], dns[512], host[512], resolve[1026];
    if (line(fd, proto, sizeof(proto)) || !allowed(proto) || line(fd, url, sizeof(url)) ||
        strncmp(url, "https://", 8) || line(fd, cert, sizeof(cert)) || line(fd, dns, sizeof(dns)) ||
        line(fd, host, sizeof(host)))
        return 1;
    snprintf(resolve, sizeof(resolve), "%s:%s", dns, host);
    int logs[2], input[2];
    if (pipe(logs) || pipe(input))
        return 1;
    char cookie[65537];
    if (line(fd, cookie, sizeof(cookie) - 1))
        return 1;
    size_t size = strlen(cookie);
    cookie[size++] = '\n';
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0) {
        if (dup2(input[0], STDIN_FILENO) < 0 || dup2(logs[1], STDOUT_FILENO) < 0 ||
            dup2(logs[1], STDERR_FILENO) < 0)
            _exit(1);
        close(fd);
        close(input[0]);
        close(input[1]);
        close(logs[0]);
        close(logs[1]);
#ifdef MOCK_CLIENT
        char dummy[64];
        if (!fgets(dummy, sizeof(dummy), stdin) || strcmp(dummy, "synthetic-cookie\n"))
            _exit(2);
        dprintf(2, "Configured as 10.1.2.3\n");
        sleep(8);
        _exit(3);
#else
        const char *client = access("/opt/homebrew/bin/openconnect", X_OK) == 0
                                 ? "/opt/homebrew/bin/openconnect"
                                 : "/usr/local/bin/openconnect";
        char path[PATH_MAX], script[PATH_MAX+4];
        uint32_t cap=sizeof(path);
        if (_NSGetExecutablePath(path,&cap) || !strrchr(path,'/')) _exit(1);
        *strrchr(path,'/')=0;
        int packaged = strstr(path, "/Contents/MacOS") != NULL;
        if (packaged) {
            // OpenConnect passes the script to a shell. Never interpolate shell syntax.
            if (strchr(path,39) || strlen(path)+32 >= PATH_MAX) _exit(1);
            snprintf(script,sizeof(script),"'%s/../Resources/vpnc-script'",path);
            strlcat(path,"/openconnect",sizeof(path));
            client=path;
        }
        char *const env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
        char *const args[] = {(char *)client, "--non-inter", "--cookie-on-stdin",
                              "--protocol",   proto,         "--servercert",
                              cert,           "--resolve",   resolve,
                              packaged ? "--script" : "--", packaged ? script : url,
                              packaged ? "--cafile" : NULL, "/etc/ssl/cert.pem","--",url,NULL};
        execve(client, args, env);
        _exit(1);
#endif
    }
    close(logs[1]);
    signal(SIGPIPE, SIG_IGN);
    close(input[0]);
    size_t sent = 0;
    while (sent < size) {
        ssize_t count = write(input[1], cookie + sent, size - sent);
        if (count <= 0)
            break;
        sent += count;
    }
    memset_s(cookie, sizeof(cookie), 0, sizeof(cookie));
    close(input[1]);
    // The control channel now carries only EOF or a stop request.

    int stopped = 0, connected = 0;
    char buf[4096];
    size_t used = 0;
    for (;;) {
        int status;
        pid_t ended = waitpid(pid, &status, WNOHANG);
        if (ended == pid || (ended < 0 && errno != EINTR))
            break;
        struct pollfd fds[] = {{fd, POLLIN, 0}, {logs[0], POLLIN, 0}};
        int n = poll(fds, 2, 200);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 || (fds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            kill(pid, SIGTERM);
            stopped = 1;
            break;
        }
        if (fds[1].revents) {
            ssize_t len = read(logs[0], buf + used, sizeof(buf) - 1 - used);
            if (len <= 0) {
                if (len < 0 && errno == EINTR)
                    continue;
                break;
            }
            used += len;
            buf[used] = 0;
            if (!connected && (strstr(buf, "Configured as ") || strstr(buf, "Connected as "))) {
                const char *address = strstr(buf, "Configured as ");
                address = address ? address + strlen("Configured as ")
                                  : strstr(buf, "Connected as ") + strlen("Connected as ");
                size_t count = strspn(address, "0123456789abcdefABCDEF.:");
                if (count && count < INET6_ADDRSTRLEN && address[count]) {
                    unsigned char ip[16];
                    char frame[2 + INET6_ADDRSTRLEN] = {'T', (char)count};
                    memcpy(frame + 2, address, count);
                    if (inet_pton(AF_INET, frame + 2, ip) == 1 ||
                        inet_pton(AF_INET6, frame + 2, ip) == 1)
                        write(fd, frame, count + 2);
                }
                connected = 1;
                write(fd, "C", 1);
            }
            if (used > 64) {
                memmove(buf, buf + used - 64, 64);
                used = 64;
            }
        }
    }
    close(logs[0]);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {
    }
    close(fd);
    return stopped ? 0 : 1;
}
