{
  description = "carbyne - no_std, no_main Rust core library";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          miriToolchain = pkgs.rust-bin.selectLatestNightlyWith (toolchain:
            toolchain.minimal.override {
              extensions = [ "miri" "rust-src" ];
            });
          # Kani is not in nixpkgs, so we package the upstream release archive. Its compiler
          # links against one exact nightly, named in the archive's `rust-toolchain-version`.
          # Bump the version, the three hashes and the nightly date together, then re-check
          # the `--ignore-global-asm` flag in the justfile and the `not(kani)` gate on the
          # panic handler in carbyne-sys.
          kaniVersion = "0.68.0";
          kaniNightly = "2026-08-21";
          kaniArchives = {
            x86_64-linux = {
              triple = "x86_64-unknown-linux-gnu";
              hash = "sha256-MuK0hNc+3gu/ZKLPCHnEJZQiSX2K7E7mfUSN6a54Q9M=";
            };
            aarch64-linux = {
              triple = "aarch64-unknown-linux-gnu";
              hash = "sha256-AELSaIvxVQJw3vSnnJaq7qE4YxgYy0q1SAEg8tUalCw=";
            };
            aarch64-darwin = {
              triple = "aarch64-apple-darwin";
              hash = "sha256-pdOaXV50glOlU6pi8pXGw5coeSeijl4yaR1/8u2gw5g=";
            };
          };
          kaniToolchain = pkgs.rust-bin.nightly.${kaniNightly}.minimal.override {
            extensions = [ "rust-src" "rustc-dev" "llvm-tools" ];
          };
          kani = pkgs.stdenv.mkDerivation {
            pname = "kani";
            version = kaniVersion;
            src = pkgs.fetchurl {
              url = "https://github.com/model-checking/kani/releases/download/kani-${kaniVersion}/kani-${kaniVersion}-${kaniArchives.${system}.triple}.tar.gz";
              hash = kaniArchives.${system}.hash;
            };
            nativeBuildInputs = pkgs.lib.optionals isLinux [ pkgs.autoPatchelfHook ];
            # `kaniToolchain` is here so autoPatchelf can resolve `librustc_driver`.
            buildInputs = pkgs.lib.optionals isLinux [ pkgs.stdenv.cc.cc.lib kaniToolchain ];
            dontConfigure = true;
            dontBuild = true;
            dontStrip = true;
            # kani-driver finds its files relative to its own path, expects the nightly at
            # `toolchain/`, and picks cargo-plugin mode from the name it is invoked as.
            installPhase = ''
              mkdir -p $out/bin $out/libexec
              cp -r . $out/libexec/kani
              ln -s ${kaniToolchain} $out/libexec/kani/toolchain
              for name in kani cargo-kani; do
                cat > $out/bin/$name <<EOF
              #!${pkgs.runtimeShell}
              export PATH="$out/libexec/kani/bin:${kaniToolchain}/bin:\$PATH"
              exec -a $name "$out/libexec/kani/bin/kani-driver" "\$@"
              EOF
                chmod +x $out/bin/$name
              done
            '';
          };
          python = pkgs.python314;
          pythonEnv = {
            PYTHONDONTWRITEBYTECODE = "1";
            UV_PYTHON = "${python}/bin/python3";
            UV_PYTHON_PREFERENCE = "only-system";
            UV_PYTHON_DOWNLOADS = "never";
            UV_OFFLINE = "1";
          };
          isLinux = pkgs.stdenv.hostPlatform.isLinux;
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          darwinBuildInputs = pkgs.lib.optionals isDarwin [
            pkgs.apple-sdk_15
            (pkgs.darwinMinVersionHook "15.4")
          ];
          pkgsX86 = nixpkgs.legacyPackages.x86_64-linux;
          pkgsArm64 = nixpkgs.legacyPackages.aarch64-linux;
          gnuClosure = if isLinux then pkgs.closureInfo {
            rootPaths = [ pkgs.bashInteractive pkgs.coreutils ];
          } else null;
          mkDefaultShell = if isDarwin then pkgs.mkShell else pkgs.mkShellNoCC;
          iosClang = pkgs.writeShellScriptBin "carbyne-ios-clang" ''
            set -euo pipefail
            dev_dir="''${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
            case "$dev_dir" in /nix/store/*) dev_dir="/Applications/Xcode.app/Contents/Developer" ;; esac
            sdk="''${IPHONEOS_SDK_PATH:-$(DEVELOPER_DIR="$dev_dir" /usr/bin/xcrun --sdk iphoneos --show-sdk-path)}"
            exec env DEVELOPER_DIR="$dev_dir" /usr/bin/xcrun --sdk iphoneos clang \
              -target arm64-apple-ios18.4 \
              -miphoneos-version-min=18.4 \
              -isysroot "$sdk" \
              "$@"
          '';
          iosSimClang = pkgs.writeShellScriptBin "carbyne-ios-sim-clang" ''
            set -euo pipefail
            dev_dir="''${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
            case "$dev_dir" in /nix/store/*) dev_dir="/Applications/Xcode.app/Contents/Developer" ;; esac
            sdk="''${IPHONESIMULATOR_SDK_PATH:-$(DEVELOPER_DIR="$dev_dir" /usr/bin/xcrun --sdk iphonesimulator --show-sdk-path)}"
            exec env DEVELOPER_DIR="$dev_dir" /usr/bin/xcrun --sdk iphonesimulator clang \
              -target arm64-apple-ios18.4-simulator \
              -mios-simulator-version-min=18.4 \
              -isysroot "$sdk" \
              "$@"
          '';
        in
        {
          default = mkDefaultShell ({
            packages = [
              rustToolchain
              python
              pkgs.uv
              pkgs.ruff
              pkgs.ty
              pkgs.just
              pkgs.cargo-mutants
              pkgs.lld
            ] ++ pkgs.lib.optionals isLinux [
              pkgs.mold-unwrapped
            ];
            buildInputs = darwinBuildInputs;

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
          } // pythonEnv);

          miri = pkgs.mkShell ({
            packages = [
              miriToolchain
              python
              pkgs.uv
              pkgs.just
              pkgs.lld
            ] ++ pkgs.lib.optionals isLinux [
              pkgs.mold-unwrapped
            ];
            buildInputs = darwinBuildInputs;
          } // pythonEnv);

          kani = pkgs.mkShellNoCC ({
            packages = [
              kani
              kaniToolchain
              pkgs.just
              # For `just kani-mutants`.
              python
              pkgs.uv
              pkgs.cargo-mutants
            ];
          } // pythonEnv);

          crypto = pkgs.mkShell ({
            packages = [
              rustToolchain
              python
              pkgs.uv
              pkgs.just
              pkgs.lld
              pkgs.openssl
              pkgs.openssl.dev
              pkgs.go
            ] ++ pkgs.lib.optionals isLinux [
              pkgs.mold-unwrapped
              pkgs.valgrind
              pkgs.qemu-user
            ];
            buildInputs = darwinBuildInputs;

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
            CARBYNE_CRYPTO_SHELL = "1";
            CARBYNE_OPENSSL_INCLUDE_DIR = "${pkgs.openssl.dev}/include";
            CARBYNE_OPENSSL_LIB_DIR = "${pkgs.openssl.out}/lib";
            GOTOOLCHAIN = "local";
          } // pkgs.lib.optionalAttrs isLinux {
            CARBYNE_ARM64_VALGRIND_DIR = "${pkgsArm64.valgrind}";
          } // pythonEnv);

          interop = mkDefaultShell ({
            packages = [
              rustToolchain
              python
              pkgs.uv
              pkgs.just
              pkgs.lld
              pkgs.openssl
              pkgs.go
              pkgs.nodejs
              pkgs.curl
              pkgs.dig
            ] ++ pkgs.lib.optionals isLinux [
              pkgs.mold-unwrapped
              pkgs.valgrind
            ];
            buildInputs = darwinBuildInputs;

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
            CARBYNE_INTEROP_SHELL = "1";
            GOTOOLCHAIN = "local";
          } // pythonEnv);
        } // pkgs.lib.optionalAttrs isDarwin {
          ios = pkgs.mkShellNoCC ({
            packages = [
              rustToolchain
              python
              pkgs.uv
              pkgs.ruff
              pkgs.ty
              pkgs.just
              pkgs.lld
              iosClang
              iosSimClang
            ];

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
            IPHONEOS_DEPLOYMENT_TARGET = "18.4";
            CARBYNE_IOS_SHELL = "1";
            CARBYNE_PINNED_XCODE_VERSION = "27.1";
            CARBYNE_PINNED_XCODE_BUILD = "27A9275";
            CARBYNE_PINNED_IOS_SDK_BUILD = "24A94232";
            CARGO_TARGET_AARCH64_APPLE_IOS_LINKER = "${iosClang}/bin/carbyne-ios-clang";
            CARGO_TARGET_AARCH64_APPLE_IOS_SIM_LINKER = "${iosSimClang}/bin/carbyne-ios-sim-clang";

            shellHook = ''
              unset SDKROOT
              dev_dir="''${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
              case "$dev_dir" in
                /nix/store/*) dev_dir="/Applications/Xcode.app/Contents/Developer" ;;
              esac
              export DEVELOPER_DIR="$dev_dir"
              if [ ! -d "$DEVELOPER_DIR" ]; then
                echo "ERROR: DEVELOPER_DIR not found: $DEVELOPER_DIR" >&2
                exit 1
              fi
              xcode_ver="$(/usr/bin/xcodebuild -version 2>/dev/null || true)"
              xcode_num="$(printf '%s\n' "$xcode_ver" | awk '/^Xcode / {print $2}')"
              xcode_bld="$(printf '%s\n' "$xcode_ver" | awk '/^Build version / {print $3}')"
              ios_sdk="$(/usr/bin/xcrun --sdk iphoneos --show-sdk-path 2>/dev/null || true)"
              sim_sdk="$(/usr/bin/xcrun --sdk iphonesimulator --show-sdk-path 2>/dev/null || true)"
              ios_bld="$(/usr/bin/xcrun --sdk iphoneos --show-sdk-build-version 2>/dev/null || true)"
              sim_bld="$(/usr/bin/xcrun --sdk iphonesimulator --show-sdk-build-version 2>/dev/null || true)"
              if [ -z "$ios_sdk" ] || [ -z "$sim_sdk" ]; then
                echo "ERROR: Xcode iphoneos/iphonesimulator SDKs not found under $DEVELOPER_DIR" >&2
                exit 1
              fi
              if [ "''${CARBYNE_ALLOW_UNPINNED_XCODE:-0}" != "1" ]; then
                if [ "$xcode_num" != "$CARBYNE_PINNED_XCODE_VERSION" ] \
                  || [ "$xcode_bld" != "$CARBYNE_PINNED_XCODE_BUILD" ] \
                  || [ "$ios_bld" != "$CARBYNE_PINNED_IOS_SDK_BUILD" ] \
                  || [ "$sim_bld" != "$CARBYNE_PINNED_IOS_SDK_BUILD" ]; then
                  echo "ERROR: host Xcode mismatch (got Xcode $xcode_num/$xcode_bld SDK $ios_bld/$sim_bld, pinned $CARBYNE_PINNED_XCODE_VERSION/$CARBYNE_PINNED_XCODE_BUILD SDK $CARBYNE_PINNED_IOS_SDK_BUILD). Set CARBYNE_ALLOW_UNPINNED_XCODE=1 to override." >&2
                  exit 1
                fi
              fi
              export IPHONEOS_SDK_PATH="$ios_sdk"
              export IPHONESIMULATOR_SDK_PATH="$sim_sdk"
            '';
          } // pythonEnv);
        } // pkgs.lib.optionalAttrs isLinux {
          providers = pkgs.mkShell ({
            packages = [
              rustToolchain
              pkgs.just
              pkgs.cmake
              pkgs.ninja
              pkgs.perl
              pkgs.pkg-config
              pkgs.go
              pkgs.clang
              pkgs.llvmPackages.libclang
              pkgs.openssl
              pkgs.openssl.dev
            ];

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
            LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
            OPENSSL_INCLUDE_DIR = "${pkgs.openssl.dev}/include";
            OPENSSL_LIB_DIR = "${pkgs.openssl.out}/lib";
            GOTOOLCHAIN = "local";
          } // pythonEnv);

          qemu = pkgs.mkShellNoCC ({
            packages = [
              rustToolchain
              python
              pkgs.uv
              pkgs.just
              pkgs.lld
              pkgs.mold-unwrapped
              pkgs.qemu_test
              pkgs.qemu-user
              pkgs.cpio
              pkgs.gzip
              pkgs.file
              pkgs.binutils
            ];

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";

            BUSYBOX_STATIC_X86 = "${pkgsX86.pkgsStatic.busybox}/bin/busybox";
            BUSYBOX_STATIC_ARM64 = "${pkgsArm64.pkgsStatic.busybox}/bin/busybox";

            GNU_BASH_BIN = "${pkgs.bashInteractive}/bin/bash";
            GNU_COREUTILS_BIN = "${pkgs.coreutils}/bin";
            GNU_CLOSURE_INFO = "${gnuClosure}";

            KERNEL_X86_6_1 = "${pkgsX86.linux_6_1}/bzImage";
            KERNEL_X86_6_6 = "${pkgsX86.linux_6_6}/bzImage";
            KERNEL_X86_6_12 = "${pkgsX86.linux_6_12}/bzImage";
            KERNEL_X86_6_18 = "${pkgsX86.linux_6_18}/bzImage";
            KERNEL_X86_7_3 = "${pkgsX86.linux_7_3}/bzImage";
            KERNEL_X86_ZEN = "${pkgsX86.linux_zen}/bzImage";

            KERNEL_ARM64_6_12 = "${pkgsArm64.linux_6_12}/Image";
            KERNEL_ARM64_6_18 = "${pkgsArm64.linux_6_18}/Image";
          } // pythonEnv);
        });
    };
}
