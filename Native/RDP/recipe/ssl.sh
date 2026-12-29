#!/bin/bash
set -euo pipefail
cd "$1"
if /usr/bin/nc -nvz -w 1 127.0.0.1 1 >ssl-block.log 2>&1; then exit 1; fi
grep -Ei 'Operation not permitted|Permission denied' ssl-block.log
cd openssl-3.5.10
# Libraries only. No system install or configuration, no loadable provider directory.
flags=(-arch arm64 -mmacosx-version-min=27.0 -isysroot "$SDKROOT" -Werror=unguarded-availability-new)
export CFLAGS="${flags[*]}" LDFLAGS="-arch arm64 -mmacosx-version-min=27.0 -isysroot $SDKROOT"
# An explicit RANLIB replaces OpenSSL's Darwin command, including its -c flag.
export RANLIB="$RANLIB -c"
/usr/bin/perl ./Configure darwin64-arm64-cc no-shared no-module no-dso no-tests no-autoload-config no-engine --prefix=/private/var/empty/myterm-lab --openssldir=/private/var/empty/myterm-lab >../ssl-configure.log 2>&1 || { tail -16 ../ssl-configure.log;exit 2; }
"$MAKE" -j6 build_libs >../ssl-build.log 2>&1 || { tail -10 ../ssl-build.log;exit 3; }
shasum -a 256 libssl.a libcrypto.a
