#!/bin/zsh
# Shared by the App build and standalone Swift tests.

myterm_probe_swiftui() {
    SDKROOT="$1" /usr/bin/xcrun swiftc -typecheck -swift-version 5 -sdk "$1" \
        -target arm64-apple-macosx27.0 - <<'SWIFT'
import SwiftUI
struct StateProbe: View {
    @State private var shown = false
    var body: some View { Button("Check") { shown.toggle() } }
}
SWIFT
}

myterm_select_sdk() {
    local requested="${SDKROOT:-}" sdk version diagnostic
    sdk="$(/usr/bin/xcrun --sdk "${requested:-macosx}" --show-sdk-path)" || return 1
    version="$(/usr/bin/xcrun --sdk "$sdk" --show-sdk-version)" || return 1
    if [[ ! -d "$sdk/System/Library/Frameworks/AppKit.framework" || ${version%%.*} -lt 26 ]]; then
        print -u2 -- "MyTerm requires a macOS 26 or newer SDK: $sdk"
        return 1
    fi
    if ! diagnostic="$(myterm_probe_swiftui "$sdk" 2>&1)"; then
        if [[ -n "$requested" || "$version" != 27.2 || "$diagnostic" != *"plugin for module 'SwiftUIMacros' not found"* ]]; then
            print -ru2 -- "$diagnostic"
            return 1
        fi
        print -u2 -- "Default SDK 27.2 lacks SwiftUIMacros. Checking installed macOS 26.5 SDK."
        sdk="$(/usr/bin/xcrun --sdk macosx26.5 --show-sdk-path)" || return 1
        [[ "$(/usr/bin/xcrun --sdk "$sdk" --show-sdk-version)" == 26.5 ]] || return 1
        myterm_probe_swiftui "$sdk" || return 1
    fi
    export SDKROOT="$sdk"
    print -u2 -- "MyTerm Swift SDK: $SDKROOT"
}

myterm_swiftc() {
    /usr/bin/xcrun swiftc -sdk "${SDKROOT:?Select an SDK first}" -target arm64-apple-macosx27.0 "$@"
}

myterm_product_directory() {
    local scratch="$1" result="$2"
    if [[ "$result" != /* || "$result" == *$'\n'* || "$result" == *$'\r'* ||
          ! -d "$result" || -L "$scratch" || "${result:A}" != "${scratch:A}"/* ]]; then
        print -u2 -- "Invalid SwiftPM product path for $scratch"
        return 1
    fi
    print -r -- "${result:A}"
}

# The compiler and the bundle must agree. Offline mode controls cloud resources only.
myterm_native_rdp_enabled() {
    [[ "${channel:-}" == (development|candidate) && "${MYTERM_NATIVE_RDP:-${MYTERM_RDP_P4:-0}}" == 1 ]]
}

myterm_swift_build() {
    local config="$1" scratch="$2" products
    local -a args=(-c "$config" --arch arm64 --sdk "${SDKROOT:?Select an SDK first}"
                   --scratch-path "$scratch" --disable-automatic-resolution)
    if myterm_native_rdp_enabled &&
        [[ "$config" == release && "$scratch" == "${project_dir:-}/.build-app" ]]; then
        [[ -f "$rdp_pin" && ! -L "$rdp_pin" ]] || return 1
        args+=(-Xswiftc -DMYTERM_RDP_P4 -Xlinker -sectcreate -Xlinker __TEXT
               -Xlinker __rdp_seal -Xlinker "$rdp_pin")
    fi
    if [[ -n "${3:-}" ]]; then
        args+=(--target "$3")
    fi
    if [[ -L "$scratch" ]]; then
        print -u2 -- "Refusing a redirected SwiftPM scratch directory: $scratch"
        return 1
    fi
    /usr/bin/xcrun swift build "${args[@]}" >&2 || return 1
    products="$(/usr/bin/xcrun swift build "${args[@]}" --show-bin-path)" || return 1
    myterm_product_directory "$scratch" "$products"
}

myterm_verify_release_products() {
    local dir="$1" root="$2" exe="$1/MySSHClient"
    if [[ ! -x "$exe" || ! -f "$exe" || -L "$exe" ||
          -e "$dir/MySSHClient_MySSHClient.bundle" || -L "$dir/MySSHClient_MySSHClient.bundle" ||
          "$(/usr/bin/lipo -archs "$exe")" != arm64 ||
          "$(/usr/bin/otool -l "$exe" | /usr/bin/awk '$1 == "minos" {print $2}')" != 27.0 ||
          "$(/usr/bin/otool -L "$exe" | /usr/bin/awk '/Sparkle\.framework/ {print $1}')" != @rpath/Sparkle.framework/* ]]; then
        print -u2 -- "Unexpected Release binary, platform, linkage or resources in $dir"
        return 1
    fi
    "$root/scripts/verify-packaged-resources.sh" --swiftterm-bundle "$dir/SwiftTerm_SwiftTerm.bundle"
}

# swift-build exports a module and one linked object per target. The older
# native driver exports Modules and per-source objects. Never mix layouts.
myterm_test_link_args() {
    local dir="$1" module="$2" target headers
    local -a targets=("$module") objects
    typeset -ga myterm_link_args
    myterm_link_args=()
    [[ "$module" != Sodium ]] || targets+=(_Clibsodium)
    if [[ -d "$dir/$module.swiftmodule" && ! -e "$dir/Modules/$module.swiftmodule" ]]; then
        myterm_link_args=(-I "$dir")
        for target in "${targets[@]}"; do
            [[ -f "$dir/$target.o" ]] || { print -u2 -- "Missing $target.o in $dir"; return 1; }
            myterm_link_args+=("$dir/$target.o")
        done
        headers="$dir/include/Clibsodium"
    elif [[ -f "$dir/Modules/$module.swiftmodule" && ! -e "$dir/$module.swiftmodule" && ! -e "$dir/$module.o" ]]; then
        myterm_link_args=(-I "$dir/Modules")
        for target in "${targets[@]}"; do
            objects=("$dir/$target.build"/*.o(N.))
            (( ${#objects} )) || { print -u2 -- "Missing objects for $target in $dir"; return 1; }
            myterm_link_args+=("${objects[@]}")
        done
        headers="$PWD/.build/checkouts/swift-sodium/Clibsodium.xcframework/macos-arm64_arm64e_x86_64/Headers/Clibsodium"
    else
        print -u2 -- "Missing $module module in $dir"
        return 1
    fi
    if [[ "$module" == Sodium ]]; then
        [[ -f "$headers/module.modulemap" && -f "$dir/libsodium.a" ]] || {
            print -u2 -- "Missing Clibsodium headers or archive for $dir"; return 1
        }
        myterm_link_args+=(-Xcc "-fmodule-map-file=$headers/module.modulemap" -Xcc -I -Xcc "$headers" "$dir/libsodium.a")
    fi
}
