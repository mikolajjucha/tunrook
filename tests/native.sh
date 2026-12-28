#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -fobjc-arc tests/auth.m src/keychain.m -framework Security src/login.m -framework QuartzCore src/sso.m -framework AppKit -framework WebKit $(pkg-config --cflags --libs openconnect) -o target/auth-test
clang -fobjc-arc tests/sso.m src/login.m -framework QuartzCore -framework AppKit -framework WebKit $(pkg-config --cflags --libs openconnect) -o target/sso-test
target/auth-test
target/sso-test
clang -fobjc-arc tests/dns.m -framework Foundation -framework SystemConfiguration -o target/dns-test
target/dns-test
clang -fobjc-arc tests/menu.m src/login.m -framework QuartzCore -framework Carbon -framework AppKit -o target/menu-test
target/menu-test
clang -fobjc-arc -Wall -Wextra -Werror tests/desktop.m -framework AppKit -framework ServiceManagement -framework UserNotifications -framework CoreWLAN -framework CoreLocation -o target/desktop-test
target/desktop-test
