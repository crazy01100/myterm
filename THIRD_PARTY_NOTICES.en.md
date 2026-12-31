# MyTerm third-party licenses and redistribution notices

[繁體中文](THIRD_PARTY_NOTICES.md) | **English**

MyTerm’s original code and documentation use the [MIT License](LICENSE). Third-party code, fonts and icons retain their respective terms. The tables below link to the original licenses and copyright notices for the versions used. Preserve the applicable texts when redistributing the software.

## Main application

See [Package.resolved](Package.resolved) for the Swift package versions and the [native component inventory](Config/Security/native-components.json) for the bundled libsodium version.

| Component and source | Purpose | License and notices |
|---|---|---|
| [SwiftTerm](Vendor/SwiftTerm/) | Terminal display and input | [MIT](Vendor/SwiftTerm/LICENSE) |
| [Sparkle 2.11.2](https://github.com/sparkle-project/Sparkle/tree/2.11.2) | App updates and signature verification | [Sparkle and bundled licenses](Licenses/Sparkle.txt) |
| [swift-sodium 0.12.0](https://github.com/jedisct1/swift-sodium/tree/0.12.0) | Swift cryptography interface | [ISC](Licenses/swift-sodium.txt) |
| [libsodium 1.0.22](https://github.com/jedisct1/libsodium/tree/1.0.22-RELEASE) | Cryptography library bundled with swift-sodium | [ISC](Licenses/libsodium.txt) |

## Optional native RDP desktop

The default source build hands connections to a separately installed Windows App. Builds with the native desktop include the components below. The [build manifest](Native/RDP/manifest.json) records their sources, versions and file hashes.

| Component and source | Purpose | License and notices |
|---|---|---|
| [FreeRDP 3.35.1](https://github.com/FreeRDP/FreeRDP/tree/3.35.1) | RDP client and graphics decoding | [Apache 2.0](Licenses/RDP/FreeRDP-WinPR.txt) |
| [WinPR 3.35.1](https://github.com/FreeRDP/FreeRDP/tree/3.35.1/winpr) | Platform compatibility and authentication | [Apache 2.0](Licenses/RDP/FreeRDP-WinPR.txt) · [cpufeatures NOTICE](Licenses/RDP/WinPR-cpufeatures-NOTICE.txt) |
| [OpenSSL 3.5.10](https://github.com/openssl/openssl/tree/openssl-3.5.10) | TLS and cryptography | [Apache 2.0](Licenses/RDP/OpenSSL.txt) |
| [SDL 3.4.22](https://github.com/libsdl-org/SDL/tree/release-3.4.22) | Window management, rendering, keyboard and pointer input | [zlib](Licenses/RDP/SDL3.txt) |
| [SDL_ttf 3.2.2](https://github.com/libsdl-org/SDL_ttf/tree/release-3.2.2) | Text rendering | [zlib](Licenses/RDP/SDL3_ttf.txt) |
| [FreeType 2.15.0](https://freetype.org/) | Font processing | MyTerm uses the [FreeType License](Licenses/RDP/FreeType.txt) · [License options](Licenses/RDP/FreeType-options.txt) · [Additional source notices](Licenses/RDP/FreeType-additional-notices.txt) |
| [Open Sans](https://github.com/FreeRDP/FreeRDP/tree/3.35.1/resources/font) | Interface font from the FreeRDP 3.35.1 source tree | [SIL Open Font License 1.1](Licenses/RDP/Open-Sans.txt) |

MyTerm modifies the FreeRDP SDL3 client to handle session state, login and certificate dialogs, local peer verification with the existing OpenSSL library, keyboard and pointer input, initial window placement, synchronized presentation, live resize redraws, display scaling, dynamic resolution, plain text clipboard commands and single-file copy and paste over CLIPRDR with in-window progress. See the [per-file change notices](Native/RDP/MyTerm-Changes.txt), [patch inventory](Native/RDP/patches.json) and [patches](Native/RDP/patches/).

This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit.

This software is based in part on the work of the FreeType Team. Portions of this software are copyright © 2026 The FreeType Project (www.freetype.org). All rights reserved.

## What to include when redistributing

- **Source and patches.** Include the applicable licenses, copyright notices, modification notices and NOTICE files. When distributing files derived from FreeRDP, preserve the original notices and mark each modified file clearly. See [Apache 2.0, section 4](https://www.apache.org/licenses/LICENSE-2.0).
- **App bundles and ZIP archives.** Provide the licenses and credits for the components you ship. Main application licenses are in `Contents/Resources/Licenses/`. SwiftTerm and icon notices remain in `Contents/Resources/SwiftTerm-LICENSE.txt` and `Contents/Resources/PlatformIcons/NOTICE.txt`. The native desktop’s licenses and change notices are in `Contents/Helpers/MyTerm Desktop.app/Contents/Resources/Licenses/` inside the app. Check the main app’s dependencies and assets when repackaging it.
- **Upstream archives and build tools.** This repository provides build recipes and patches. If you also distribute upstream archives or build tools such as CMake, review their terms and those of any dependencies they include.
- **Icons and marks.** Follow the [platform icon notices](Sources/MySSHClient/Resources/PlatformIcons/NOTICE.txt) and [README brand asset terms](Resources/Readme/NOTICE.md). Trademarks belong to their respective owners.

Before distributing or deploying MyTerm, review [Microsoft RDP technology licensing](https://www.microsoft.com/en-us/legal/intellectualproperty/tech-licensing/programs), the [conditions of the patent pledge for open source developers](https://learn.microsoft.com/en-us/openspecs/dev_center/ms-devcentlp/d84cac00-b312-44ee-9156-23bde6477c3d) and [Windows Server Remote Desktop Services access terms](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-client-access-license) separately for your use case. This notice grants no Microsoft protocol patent rights or server access rights.

[Project overview](README.en.md) · [Build and maintenance guide](DEVELOPMENT.en.md)
