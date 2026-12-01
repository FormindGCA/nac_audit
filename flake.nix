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
      # The package builds from this repository, so changes to the scripts
      # are picked up directly instead of being carried as patches against
      # a pinned upstream fetch.
      src = nixpkgs.lib.fileset.toSource {
        root = ./.;
        fileset = nixpkgs.lib.fileset.unions [
          ./nac_audit_setup.sh
          ./awareness.sh
          ./nac_audit.service
          ./nac-audit.conf.example
          ./README.md
          ./LICENSE
        ];
      };
      callPackage =
        pkgs:
        pkgs.callPackage ./package.nix {
          arptables-compat = pkgs.callPackage ./arptables.nix { };
          inherit src;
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

      # Minimal example host: validates the module against a real NixOS
      # evaluation (nix flake check) and serves as documentation.
      nixosConfigurations.example = nixpkgs.lib.nixosSystem {
        modules = [
          self.nixosModules.default
          {
            nixpkgs.hostPlatform = "x86_64-linux";
            nixpkgs.overlays = [ self.overlays.default ];
            # Boilerplate so the example evaluates as a complete NixOS
            # configuration (nix flake check); replace with your real
            # hardware setup.
            fileSystems."/".device = "nodev";
            fileSystems."/".fsType = "tmpfs";
            boot.loader.grub.devices = [ "nodev" ];
            services.nac-audit = {
              enable = true;
              switchInterface = "enp2s0";
              clientInterface = "enp1s0";
              sshCallback.enable = true;
              callbacks = [
                {
                  port = 50443;
                  targetPort = 443;
                }
              ];
            };
          }
        ];
      };

      checks = forAllSystems (pkgs: {
        # Build the package and syntax-check the scripts (as the README
        # promises for `nix flake check`).
        package = self.packages.${pkgs.system}.nac-audit;
        bash-syntax = pkgs.runCommand "nac-audit-bash-syntax" { } ''
          bash -n ${./nac_audit_setup.sh}
          bash -n ${./awareness.sh}
          touch $out
        '';
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [ self.packages.${pkgs.system}.default ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
