#!/bin/bash
set -euo pipefail
cd "$1"
cm="$2"
p="$1/prefix"
base=(-G "Unix Makefiles" -DCMAKE_MAKE_PROGRAM=${CC%/*}/make -DCMAKE_AR=${CC%/*}/ar -DCMAKE_RANLIB=${CC%/*}/ranlib -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_SYSROOT="$SDKROOT" -DCMAKE_OSX_DEPLOYMENT_TARGET=27.0 -DCMAKE_SKIP_BUILD_RPATH=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$p" -DCMAKE_PREFIX_PATH="$p" -DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF -DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF -DCMAKE_IGNORE_PREFIX_PATH="/usr/local;/opt/homebrew" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_INSTALL_RPATH= -DCMAKE_PROJECT_INCLUDE="$PWD/private-paths.cmake")
if /usr/bin/nc -nvz -w 1 127.0.0.1 1 >font-block.log 2>&1; then exit 1; fi
grep -Ei 'Operation not permitted|Permission denied' font-block.log
# Build SDL from the locked upstream archive.
"$cm" -S third/SDL3-3.4.22 -B sdl "${base[@]}" -DSDL_SHARED=ON -DSDL_STATIC=OFF -DSDL_TESTS=OFF -DSDL_TEST_LIBRARY=OFF -DSDL_EXAMPLES=OFF -DSDL_INSTALL=ON -DSDL_INSTALL_DOCS=ON -DSDL_FRAMEWORK=OFF -DSDL_HIDAPI=OFF -DSDL_JOYSTICK=OFF -DSDL_HAPTIC=OFF -DSDL_SENSOR=OFF >sdl-config.log 2>&1 || { tail -20 sdl-config.log;exit 1; }
"$cm" --build sdl --parallel 6 --target install >sdl-build.log 2>&1 || { tail -18 sdl-build.log;exit 1; }
"$cm" -S third/freetype-2.15.0 -B ft "${base[@]}" -DBUILD_SHARED_LIBS=OFF -DFT_DISABLE_BZIP2=ON -DFT_DISABLE_PNG=ON -DFT_DISABLE_HARFBUZZ=ON -DFT_DISABLE_BROTLI=ON -DFT_DISABLE_HVF=ON -DFT_DISABLE_ZLIB=ON >ft-config.log 2>&1 || { tail -17 ft-config.log;exit 2; }
"$cm" --build ft --parallel 6 --target install >ft-build.log 2>&1 || { tail -14 ft-build.log;exit 3; }
"$cm" -S third/SDL3_ttf-3.2.2 -B ttf "${base[@]}" -DBUILD_SHARED_LIBS=ON -DSDLTTF_VENDORED=OFF -DSDLTTF_SAMPLES=OFF -DSDLTTF_INSTALL=ON -DSDLTTF_HARFBUZZ=OFF -DSDLTTF_PLUTOSVG=OFF -DSDL3_DIR="$p/lib/cmake/SDL3" >ttf-config.log 2>&1 || { tail -15 ttf-config.log;exit 4; }
"$cm" --build ttf --parallel 6 --target install >ttf-build.log 2>&1 || { tail -14 ttf-build.log;exit 5; }
file "$p/lib/"libSDL3_ttf*.dylib
otool -L "$p/lib/libSDL3_ttf.0.dylib"
