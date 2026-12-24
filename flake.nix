{
  description = "fTPM TA for the Radxa Orion O6 (CIX Sky1), built for the deployed CIX OP-TEE 3.17 core";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/4691ae751d04d00e787c50133f94a85d7fae4431";
    # CIX OP-TEE 3.17 source (cixtech/cix_opensource__tee__op-tee). The cixtech
    # repository is no longer public; this fork carries the identical commit.
    cix-optee = {
      url = "github:rogurr/cix_opensource__tee__op-tee/cc66640f3815da4defc50f72b66ae3bac97cd48a";
      flake = false;
    };
    ms-tpm-20-ref = {
      url = "github:microsoft/ms-tpm-20-ref/9bdd9f0aaba5e54b3c314cfff02cf532281a067e";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, cix-optee, ms-tpm-20-ref }:
    let
      system = "aarch64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      # radxa/edk2-non-osi f567460e07814038c6ff1aef79cc5c71ba237b83 (public).
      nonOsi = path: hash: pkgs.fetchurl {
        url = "https://raw.githubusercontent.com/radxa/edk2-non-osi/f567460e07814038c6ff1aef79cc5c71ba237b83/Platform/CIX/Sky1/PackageTool/${path}";
        inherit hash;
      };
      oemPrivateKey = nonOsi "Keys/oem_privatekey.pem" "sha256-Q4ruTjEn8tHLSJpsgJIDq7GTqDcJ6L9XsVqlIIkwX3E=";
      oemPublicKey = nonOsi "Keys/oem_publickey.pem" "sha256-3+KKmj3upcz/axybeMVVtj8GhHaQ65domsDwlpi9i3g=";

      python = pkgs.python3.withPackages (ps: [ ps.cryptography ps.pyelftools ]);

      # The reference turns on every PCR bank of a new TPM. Leave SHA-1 off; the
      # firmware setup menu can still turn it on.
      msTpm20Ref = pkgs.runCommand "ms-tpm-20-ref" { } ''
        cp -r ${ms-tpm-20-ref} $out && chmod -R u+w $out
        substituteInPlace $out/TPMCmd/tpm/src/subsystem/PCR.c --replace-fail \
          'pcrSelect[i] = 0xFF;' \
          'pcrSelect[i] = CryptHashGetAlgByIndex(gp.pcrAllocated.count) == TPM_ALG_SHA1 ? 0 : 0xFF;'
      '';

      devkit = pkgs.callPackage ./nix/devkit.nix { src = cix-optee; inherit python; };
      ta = pkgs.callPackage ./nix/ta.nix {
        inherit devkit msTpm20Ref python oemPrivateKey oemPublicKey;
      };
      taLiveTest = ta.override { liveTest = true; };
      nvTest = pkgs.callPackage ./nix/nv-test.nix {
        inherit devkit;
        msTpm20Ref = ms-tpm-20-ref;
      };
      liveTest = pkgs.callPackage ./nix/livetest.nix { ta = taLiveTest; };
    in
    {
      packages.${system} = {
        inherit devkit ta;
        ta-livetest = taLiveTest;
        nv-test = nvTest;
        livetest = liveTest;
        default = ta;
      };
      checks.${system} = {
        inherit ta;
        nv-test = nvTest;
      };
    };
}
