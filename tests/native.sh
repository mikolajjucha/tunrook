#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
clang -fobjc-arc tests/auth.m src/sso.m -framework AppKit -framework WebKit $(pkg-config --cflags --libs openconnect) -o target/auth-test
clang -fobjc-arc tests/sso.m -framework AppKit -framework WebKit $(pkg-config --cflags --libs openconnect) -o target/sso-test
target/auth-test
target/sso-test
