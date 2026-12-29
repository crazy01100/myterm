#!/bin/bash
set -euo pipefail
cd "$1"
cm="$2"
mkdir -p tls
/bin/bash ssl.sh "$PWD"
cp -R openssl-3.5.10/include tls/include
cp openssl-3.5.10/{libcrypto,libssl}.a tls/
/bin/bash font.sh "$PWD" "$cm"
/bin/bash desktop.sh "$PWD" "$cm" "$PWD/tls"
