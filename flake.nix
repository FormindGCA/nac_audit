{
  description = "nac_audit - scripts to audit Network Access Control (NAC, 802.1X)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));
      callPackage =
        pkgs:
        pkgs.callPackage ./package.nix {
          arptables-compat = pkgs.callPackage ./arptables.nix { };
        };
    in
    {
      packages = forAllSystems (pkgs: {
        default = self.packages.${pkgs.system}.nac-audit;
        nac-audit = callPackage pkgs;
      });

      overlays.default = final: prev: {
        nac-audit = callPackage final;
      };

      nixosModules.default = import ./module.nix;

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [ self.packages.${pkgs.system}.default ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
