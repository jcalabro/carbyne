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
