# WSP Protocol — Cross-Platform, Ownership, Minification & CI Audit

**Date:** December 5, 2026  
**Scope:** Full-repository ownership & licensing, Windows/macOS/Linux cross-platform audit across Rust (6 standalone crates + root C-ABI), all 14 language SDKs, and the Electron `WSP` desktop browser, plus zero-dependency minification and GitHub Actions CI/Release matrices.

---

## 1. Repository Ownership & Governance

| File | Status | Purpose |
| --- | --- | --- |
| `LICENSE` | Created | Dual **MIT OR Apache-2.0** license (standard Rust/systems dual license matching `Cargo.toml`, `sdk/ts/package.json`, `sdk/python/pyproject.toml`, `sdk/csharp/Wsp.Sdk.csproj`, `helium-browser/package.json`). |
| `SECURITY.md` | Created | Cryptographic guarantees (`X25519MLKEM768`, `ML-DSA-65`, HKDF/HMAC-SHA256 frame MAC, CRIME/BREACH defense), honest threat model & explicit non-goals, memory-safety boundary (`#![forbid(unsafe_code)]` across all 6 core crates + isolated `src/ffi.rs` C-ABI boundary with `catch_unwind`), and private vulnerability disclosure SLA. |
| `.gitignore` | Hardened | Prevents accidental commits of `target/`, `helium-browser/node_modules/`, `helium-browser/dist/`, `helium-browser/release*/`, `helium-browser/ui-min/`, `*.db*`, `*.log`, SDK build caches (`__pycache__/`, `sdk/cpp/build/`, `sdk/csharp/{bin,obj}/`, `sdk/java/target/`, `sdk/kotlin/{.gradle,build}/`, `sdk/swift/.build/`, `sdk/zig/{zig-out,.zig-cache}/`), local browser profiles, and scratch artifacts. |

### Zero-`unsafe` Boundary Verification
- **6 Standalone Core Crates (`wsp-varint`, `wsp-wire`, `wsp-compress`, `wsp-sec`, `wsp-scheduler`, `wsp-transport`):** 100% `#![forbid(unsafe_code)]`.
- **Root Rust Protocol Modules (`src/codec/`, `src/bindings/`, `src/auth.rs`, `src/tls.rs`, `src/engine.rs`, `src/storage.rs`, `src/contract.rs`, `src/dashboard.rs`):** 0 `unsafe` blocks.
- **C-ABI Boundary (`src/ffi.rs`):** Sole `unsafe` surface in the Rust codebase; all 24 `extern "C"` exports guard against NULL pointers, validate buffer capacities before writing, pair opaque handle allocation/free, and wrap execution in `std::panic::catch_unwind`.
- **Managed SDK Safety:** `sdk/csharp/Wsp.Sdk.csproj` enforces `<AllowUnsafeBlocks>false</AllowUnsafeBlocks>` and `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.

---

## 2. Cross-Platform Compatibility Audit (Windows / macOS / Linux)

### 2.1 Rust Core & Universal 24-Symbol C-ABI
- Shared library build target (`crate-type = ["rlib", "cdylib"]`) produces:
  - **Windows:** `wsp.dll` (+ `wsp.dll.lib` import library) and `wsp.exe`
  - **macOS:** `libwsp.dylib` and `wsp`
  - **Linux:** `libwsp.so` and `wsp`
- `sdk/c/wsp.h` uses portable symbol export macros (`__declspec(dllexport/dllimport)` on `_WIN32`/`__CYGWIN__`, `__attribute__((visibility("default")))` on macOS/Linux).
- **Live Verification (`target/release/wsp.dll`):** **24/24** C-ABI symbols verified present; `wsp_abi_version() == 0x00010002`, `wsp_abi_capabilities() == 0x1F`, `wsp_pq_selfcheck() == 1`.

### 2.2 All 14 SDKs Native Library Loader & Path Audit

| # | Language / SDK | Library Loader / Strategy | Windows (`wsp.dll`) | macOS (`libwsp.dylib`) | Linux (`libwsp.so`) | Audit Notes |
| --: | --- | --- | :---: | :---: | :---: | --- |
| 1 | **Rust** (`Cargo.toml`, `crates/*`) | Native Rust crates (`rlib`/`cdylib`) | PASS | PASS | PASS | Pure Rust + `aws-lc-rs` / `ring` / `fips204`; 6 standalone crates `#![forbid(unsafe_code)]`. |
| 2 | **C99** (`sdk/c/wsp.h`) | Standard C header + `WSP_API` macros | PASS | PASS | PASS | Clean `#if defined(_WIN32)` vs GCC/Clang default visibility guard. |
| 3 | **C++20** (`sdk/cpp/CMakeLists.txt`, `wsp.hpp`) | CMake `find_library(NAMES wsp.dll wsp)` + per-OS `RPATH` / DLL copy | PASS | PASS | PASS | Copies `wsp.dll` post-build on `WIN32`; sets `$ORIGIN` on Linux and `@executable_path` on Apple. |
| 4 | **Python 3** (`sdk/python/wsp_sdk.py`) | `ctypes.CDLL` + `WSP_LIB_PATH` + `_platform_lib_names()` | PASS | PASS | PASS | Uses `pathlib.Path`; checks `win` -> `wsp.dll`, `darwin` -> `libwsp.dylib`, else `libwsp.so`. **8/8 tests PASS.** |
| 5 | **TypeScript / JS** (`sdk/ts/wsp-codec.mjs`, `wsp.min.mjs`) | Pure ESM (zero native deps, Node 20+ & Browser) | PASS | PASS | PASS | Pure JS/ESM with WebCrypto / pure-JS SHA-256 & RFC 1951 deflate. **19/19 tests PASS** on both source & minified. |
| 6 | **Go** (`sdk/go/wsp.go`, `client.go`) | Pure Go stdlib (zero cgo, `crypto/tls` + `0x11EC`) | PASS | PASS | PASS | Pure Go; zero OS-specific paths. **6/6 tests PASS.** |
| 7 | **C# / .NET 8** (`sdk/csharp/WspNative.cs`) | `[DllImport("wsp")]` (.NET standard cross-OS probe) | PASS | PASS | PASS | .NET automatically resolves `"wsp"` to `wsp.dll` (Win), `libwsp.dylib` (macOS), `libwsp.so` (Linux). *Note:* Optional future enhancement: add `NativeLibrary.SetDllImportResolver` to also honor `WSP_LIB_PATH`. |
| 8 | **Java 22 FFM** (`sdk/java/.../WspNative.java`) | Panama `SymbolLookup.libraryLookup` + `os.name` + `WSP_LIB_PATH` / `-Dwsp.library.path` | PASS | PASS | PASS | Uses `Path.of(...)` (OS-independent) and maps `win` -> `wsp.dll`, `mac`/`darwin` -> `libwsp.dylib`, else `libwsp.so`. |
| 9 | **Kotlin** (`sdk/kotlin/.../WspClient.kt`) | Delegates native loading to Java `WspNative` | PASS | PASS | PASS | Inherits full cross-platform resolution from `WspNative`. |
| 10 | **Swift** (`sdk/swift/Package.swift`) | SwiftPM `CWsp` system library (`link "wsp"`) | N/A (Apple/Linux) | PASS | PASS | Uses `.linkedLibrary("wsp")` and `-L../../target/release` scoped to `[.macOS, .linux]`; supports macOS/iOS/tvOS/watchOS/Linux. |
| 11 | **Dart / Flutter** (`sdk/dart/lib/wsp.dart`) | `dart:ffi` `DynamicLibrary.open` + `Platform.isWindows/isMacOS/isIOS` | PASS | PASS | PASS | Uses `Platform.pathSeparator`, `WSP_LIB_PATH`, `DynamicLibrary.process()` on iOS, `wsp.dll`/`libwsp.dylib`/`libwsp.so` on desktop/Android. *Note:* `wsp.dart` currently binds the first 17 symbols (core + QUIC); `WSP-TP` symbols (18–24) can be added as an additive update. |
| 12 | **Ruby** (`sdk/ruby/lib/wsp.rb`) | Stdlib `Fiddle` + `RbConfig::CONFIG["host_os"]` + `WSP_LIB_PATH` | PASS | PASS | PASS | Uses `File.join`; maps `mswin|mingw|cygwin` -> `wsp.dll`, `darwin` -> `libwsp.dylib`, else `libwsp.so`. |
| 13 | **PHP** (`sdk/php/src/WspClient.php`) | Native `ext-ffi` + `PHP_OS_FAMILY` + `WSP_LIB_PATH` | PASS | PASS | PASS | Uses `DIRECTORY_SEPARATOR`; maps `Windows` -> `wsp.dll`, `Darwin` -> `libwsp.dylib`, default -> `libwsp.so`. |
| 14 | **Zig** (`sdk/zig/build.zig`, `src/wsp.zig`) | `@cImport("wsp.h")` + `linkSystemLibrary("wsp")` | PASS | PASS | PASS | Configurable `-Dwsp-lib-dir` (defaults to `../../target/release`); Zig resolves per-target shared/import library automatically. |

### 2.3 Desktop Browser (`helium-browser/`) Cross-Platform Fixes Applied
1. **`helium-browser/wsp-sidecar.js`:**
   - Replaced hardcoded `wsp.exe` lookup order with OS-aware `WSP_BIN_NAME = process.platform === 'win32' ? 'wsp.exe' : 'wsp'` and `WSP_LIB_NAME` (`wsp.dll` / `libwsp.dylib` / `libwsp.so`).
   - Added `isRegularFile()` checks so non-file paths never falsely match, added `WSP_BIN_PATH` / `WSP_LIB_PATH` env overrides, added `resolveWspLibraryPath()`, included `target/debug/wsp` for POSIX dev builds, scoped `windowsHide: process.platform === 'win32'`, and added POSIX `EADDRINUSE` alongside Windows `10048` in port-conflict detection.
   - Updated error strings and status payload (`platform`, `binaryName`, `libraryName`, `libraryPath`) to remove all Windows-only assumptions.
2. **`helium-browser/main.js`:**
   - Fixed window icon resolution (`APP_ICON_PATH`) to use `ui/assets/wsp.ico` on `win32` and `ui/assets/wsp-logo.png` on `darwin`/`linux` (guarded by `fs.existsSync`).
   - Added macOS `app.on('activate')` handler to re-open a browser window (and ensure the `wsp` sidecar is running) when the dock icon is clicked with zero open windows, and kept the sidecar alive across `window-all-closed` on macOS (stopping cleanly on `before-quit`).
   - Preserved `process.platform === 'darwin' ? input.meta : input.control` shortcuts and added native macOS `Cmd+[` / `Cmd+]` / `Cmd+ArrowLeft/Right` history navigation alongside `Alt+ArrowLeft/Right`.
3. **`helium-browser/package.json`:**
   - Added `"license": "MIT OR Apache-2.0"`, `"minify:ui": "node scripts/minify-ui.mjs"`, `"package:mac"` (`darwin`/`arm64` + `wsp` + `libwsp.dylib` + `wsp-logo.png`), `"package:mac:x64"` (`darwin`/`x64`), and `"package:linux"` (`linux`/`x64` + `wsp` + `libwsp.so` + `wsp-logo.png`) alongside `"package:win"`.

---

## 3. Minification Byte Savings Report

### 3.1 Browser UI Assets (`helium-browser/scripts/minify-ui.mjs --dry-run`)
Updated `PRIORITY_FILES` to include `search.css`, `search.html`, and `search.js` alongside all 7 core UI assets (10 files total):

| File | Before (B) | After (B) | Saved (B) | Reduction |
| --- | ---: | ---: | ---: | ---: |
| `chrome.css` | 30,975 | 24,095 | 6,880 | -22.2% |
| `chrome.html` | 18,910 | 14,522 | 4,388 | -23.2% |
| `chrome.js` | 36,583 | 27,635 | 8,948 | -24.5% |
| `ntp.html` | 17,241 | 12,505 | 4,736 | -27.5% |
| `proof.html` | 57,197 | 43,382 | 13,815 | -24.2% |
| `security.html` | 35,690 | 26,701 | 8,989 | -25.2% |
| `architecture.html` | 75,126 | 59,565 | 15,561 | -20.7% |
| `search.css` | 23,831 | 18,297 | 5,534 | -23.2% |
| `search.html` | 8,271 | 6,061 | 2,210 | -26.7% |
| `search.js` | 40,300 | 28,227 | 12,073 | -30.0% |
| **TOTAL (10 files)** | **344,124 (336.06 KB)** | **260,990 (254.87 KB)** | **83,134 (81.19 KB)** | **-24.2%** |

- **Syntax Validation:** `6/6` minified JS files & inline `<script>` blocks passed `node --check`.
- **Source JS Validation:** `9/9` `.js` files across `helium-browser/` and `helium-browser/ui/` passed `node --check`.

### 3.2 TypeScript / ESM SDK (`sdk/ts/wsp-codec.mjs` -> `sdk/ts/wsp.min.mjs`)

| Metric | `wsp-codec.mjs` | `wsp.min.mjs` | Saved | Reduction |
| --- | ---: | ---: | ---: | ---: |
| Raw UTF-8 Size | 187,402 B (183.01 KiB) | 141,972 B (138.64 KiB) | 45,430 B (44.37 KiB) | -24.2% |
| Gzip-9 Transfer Size | 38,230 B (37.33 KiB) | 31,557 B (30.82 KiB) | 6,673 B (6.52 KiB) | -17.5% |
| Named ESM Exports | 129 | 129 | 100% parity | 0 diffs |

- **Combined Raw Minification Savings (UI + TS SDK):** `128,564 B` (`125.55 KiB`, `-24.2%` overall).

---

## 4. CI & Cross-Platform Release Matrix

### `.github/workflows/ci.yml` (8 Jobs)
- **`rust-and-c-abi`** (`ubuntu-latest`, `macos-latest`, `windows-latest`): `cargo clippy -D warnings` on all 6 standalone crates, `cargo test` on all 6 crates + root core/PQ/FFI suites, release `cdylib` build, and automated 24-symbol C-ABI verification (`wsp.dll` / `libwsp.so` / `libwsp.dylib`, `ABI == 0x00010002`, `caps == 0x1F`, `wsp_pq_selfcheck() == 1`).
- **`sdk-python`** (3 OSes): `python sdk/python/test_sdk.py` against platform native library.
- **`sdk-node-ts-and-browser`** (3 OSes): `test-codec.mjs`, `minify-sdk.mjs`, `minify-ui.mjs --dry-run`, and `node --check` on all browser `.js` files.
- **`sdk-go`** (3 OSes): `go test -v -count=1 ./...`.
- **`sdk-cpp`** (3 OSes): CMake configure & Release build against platform native library.
- **`sdk-csharp`** (3 OSes): `dotnet build sdk/csharp/Wsp.Sdk.csproj -c Release` (.NET 8, zero-`unsafe`).
- **`sdk-java`** (3 OSes): `mvn -f sdk/java/pom.xml -B test-compile` (JDK 22 Panama FFM).
- **`sdk-swift`** (`macos-latest`): `swift build --package-path sdk/swift` against `libwsp.dylib`.

### `.github/workflows/release.yml` (4 Jobs, tag `v*`)
- **`build-native`:** Produces signed-checksum archives for `windows-x64`, `macos-arm64`, `macos-x64`, and `linux-x64` (`wsp` binary, shared library, `sdk/c/wsp.h`, `LICENSE`, `SECURITY.md`).
- **`build-sdks`:** Packages `@wsp-protocol/sdk` npm tarball, Python wheel/sdist, Java 22 JAR, and `.NET` NuGet `.nupkg`.
- **`build-browser`:** Bundles `WSP` Electron desktop browser for `windows-x64`, `macos-arm64`, `macos-x64`, and `linux-x64` with matching embedded `wsp` sidecar & shared library.
- **`publish-release`:** Generates `SHA256SUMS.txt` and publishes the GitHub Release via `softprops/action-gh-release@v2`.

---

## 5. Verification Summary

| Verification Suite | Command | Result |
| --- | --- | --- |
| TS/ESM SDK (unminified) | `node sdk/ts/test-codec.mjs` | **19/19 PASS** |
| TS/ESM SDK (minified parity & tests) | `node sdk/ts/minify-sdk.mjs` | **19/19 PASS** (`129/129` exports) |
| Go SDK | `cd sdk/go && go test -v -count=1 ./...` | **6/6 PASS** |
| Python SDK (`ctypes` -> `wsp.dll`) | `python sdk/python/test_sdk.py` | **8/8 PASS** |
| C-ABI 24-Symbol Export & Self-Check | Python `ctypes.CDLL` check on `wsp.dll` | **24/24 PASS** (`ABI=0x00010002`, `caps=0x1F`, `pq=1`) |
| Browser UI Minifier Dry-Run | `node helium-browser/scripts/minify-ui.mjs --dry-run` | **10/10 files**, **6/6 JS blocks PASS** (`-83,134 B` / `-24.2%`) |
| Browser JS Syntax Check | `node --check` on `helium-browser/*.js` & `ui/*.js` | **9/9 PASS** |
| Workflow YAML & Package JSON Validation | PyYAML `safe_load` + `json.loads` | **3/3 PASS** (`ci.yml`, `release.yml`, `package.json`) |
