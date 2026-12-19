{
  description = "zohobr - Local IMAP/SMTP bridge for Zoho Mail using OAuth 2.0 and the Zoho Mail REST API";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    let
      nixosModule = import ./nix/nixos-module.nix { inherit self; };
    in
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        zohobr = pkgs.rustPlatform.buildRustPackage {
          pname = "zohobr";
          version = "0.1.0";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.dbus pkgs.sqlite ];
          meta = with pkgs.lib; {
            description = "Local IMAP/SMTP bridge for Zoho Mail";
            license = licenses.mit;
            mainProgram = "zohobr";
          };
        };
      in
      {
        packages = {
          default = zohobr;
          zohobr = zohobr;
        };

        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            cargo
            rustc
            rustfmt
            clippy
            pkg-config
            dbus
            sqlite
          ];
        };
      }
    ) // {
      nixosModules = {
        default = nixosModule;
        zohobr = nixosModule;
      };
    };
}
