#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -fobjc-arc tests/auth.m src/keychain.m -framework Security src/login.m src/sso.m -framework AppKit -framework WebKit $(pkg-config --cflags --libs openconnect) -o target/auth-test
clang -fobjc-arc tests/sso.m src/login.m -framework AppKit -framework WebKit $(pkg-config --cflags --libs openconnect) -o target/sso-test
target/auth-test
target/sso-test
clang -fobjc-arc tests/dns.m -framework Foundation -framework SystemConfiguration -o target/dns-test
target/dns-test
clang -fobjc-arc tests/menu.m src/login.m -framework AppKit -o target/menu-test
target/menu-test
