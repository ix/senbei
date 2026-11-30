{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-26.05";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        packageName = "senbei";
      in {
        packages.${packageName} =
          pkgs.haskellPackages.callCabal2nix packageName self {};

        packages.default = self.packages.${system}.${packageName};

        devShells.default = pkgs.haskell.packages.ghc984.shellFor {
          packages = ps: [ self.packages.${system}.${packageName} ];
          nativeBuildInputs = with pkgs; [
            haskellPackages.haskell-language-server
            ghcid
            cabal-install
            fourmolu
          ];
        };
      });
}
