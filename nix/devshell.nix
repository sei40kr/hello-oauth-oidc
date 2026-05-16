{ inputs, pkgs, ... }:
let
  pre-commit-check = import ./checks/pre-commit-check.nix { inherit inputs pkgs; };
  rust-toolchain = inputs.fenix.packages.${pkgs.stdenv.hostPlatform.system}.stable.toolchain;
in
pkgs.mkShell {
  # Add build dependencies
  packages = [
    rust-toolchain
    pkgs.openssl
    pkgs.pkg-config
  ];

  # Add environment variables
  env = {
    PKG_CONFIG_PATH = "${pkgs.openssl.dev}/lib/pkgconfig";
  };

  shellHook = ''
    ${pre-commit-check.shellHook}

    # Load custom bash code
  '';
}
