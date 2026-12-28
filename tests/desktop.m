#import "../src/desktop.m"
#include <assert.h>

int main(void) {
    @autoreleasepool {
        // The test executable has its own defaults domain. Never register login items.
        assert(!bundled());
        desktop_install();
        char buffer[128] = {0};
        assert(wifi_rule("fixture", "dummy", NULL, 0));
        assert(wifi_rule("fixture", NULL, buffer, sizeof(buffer)) && !strcmp(buffer, "dummy"));
        assert(recovery_rule("fixture", "policy", NULL, 0));
        assert(recovery_rule("fixture",NULL,buffer,sizeof(buffer)) && !strcmp(buffer,"policy"));
        assert(wifi_rule("fixture",NULL,buffer,sizeof(buffer)) && !strcmp(buffer,"dummy"));
        assert(recovery_rule("fixture","",NULL,0));
        assert(wifi_rule("fixture", "", NULL, 0));
        assert(!wifi_rule("fixture", NULL, buffer, sizeof(buffer)));
        NSNotificationCenter *center = NSWorkspace.sharedWorkspace.notificationCenter;
        [center postNotificationName:NSWorkspaceWillSleepNotification object:nil];
        [center postNotificationName:NSWorkspaceDidWakeNotification object:nil];
        assert(desktop_power() == 3 && desktop_power() == 0);
        const char *first = "test-a", *second = "test-b";
        desktop_rank(first, 3);
        desktop_rank(second, 3);
        assert(desktop_rank(first, 1) == 2);
        assert(desktop_rank(first, 2) == 3);
        assert(desktop_rank(second, 2) == 1);
        assert(desktop_rank(first, 0) == 2);
        assert(desktop_rank(first, 4) == 6);
        assert(desktop_rank(second, 4) == 5);
        assert(desktop_rank(first, 0) == 2);
        assert(desktop_rank(second, 4) == 1);
        assert(desktop_rank(first, 3) == 0 && desktop_rank(second, 3) == 0);
        assert(desktop_change(2, 1) && (desktop_settings() & 2));
        assert(desktop_change(2, 0) && !(desktop_settings() & 2));
        [NSUserDefaults.standardUserDefaults removeObjectForKey:resume];
        assert(desktop_change(32, 1) && (desktop_settings() & 32));
        [NSUserDefaults.standardUserDefaults removeObjectForKey:network];
        assert(physical_network() != UINT64_MAX);
        puts("Sleep events, wake preference, favorites and last profile passed.");
    }
}
