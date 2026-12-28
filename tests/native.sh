#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
# Compile independently, then run AppKit tests one at a time on the same desktop.
flags=$(pkg-config --cflags --libs openconnect)
pids=""
clang -fobjc-arc tests/auth.m src/keychain.m -framework Security src/login.m -framework QuartzCore src/sso.m -framework AppKit -framework WebKit $flags -o target/auth-test &
pids="$pids $!"
clang -fobjc-arc tests/sso.m src/login.m -framework QuartzCore -framework AppKit -framework WebKit $flags -o target/sso-test &
pids="$pids $!"
clang -fobjc-arc tests/dns.m -framework Foundation -framework SystemConfiguration -o target/dns-test &
pids="$pids $!"
clang -fobjc-arc tests/menu.m src/login.m -framework QuartzCore -framework Carbon -framework AppKit -o target/menu-test &
pids="$pids $!"
clang -fobjc-arc -Wall -Wextra -Werror tests/desktop.m -framework AppKit -framework ServiceManagement -framework UserNotifications -framework CoreWLAN -framework CoreLocation -o target/desktop-test &
pids="$pids $!"
failed=0
for pid in $pids; do
    wait "$pid" || failed=1
done
[ "$failed" = 0 ] || exit 1
target/auth-test
target/sso-test
target/dns-test
target/menu-test
target/desktop-test
