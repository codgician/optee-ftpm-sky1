# TA development kit (export-ta_arm64) from CIX OP-TEE 3.17 cc66640, native aarch64.
# Only user-space libraries/headers/make fragments are built; the core is not.
{ gcc13Stdenv, src, python, which }:

gcc13Stdenv.mkDerivation {
  pname = "cix-optee-ta-devkit";
  version = "3.17-cc66640";
  inherit src;

  patches = [ ../patches/optee_os/0001-libutee-arithmetic-for-ftpm.patch ];

  nativeBuildInputs = [ python which ];

  # OP-TEE passes its own freestanding flags; Nix hardening (stack protector,
  # fortify, PIE) would change the user-mode ABI the devkit libraries assume.
  hardeningDisable = [ "all" ];
  # Keep the static libraries exactly as OP-TEE built them.
  dontStrip = true;

  postPatch = ''
    patchShebangs scripts
  '';

  makeFlags = [
    "PLATFORM=cix"
    "PLATFORM_FLAVOR=sky1"
    "ARCH=arm"
    "CROSS_COMPILE="
    "CROSS_COMPILE64="
    "CFG_ARM64_core=y"
    "CFG_USER_TA_TARGETS=ta_arm64"
    # Release log level: errors only, both for libutee and the default of TAs.
    "CFG_TEE_TA_LOG_LEVEL=1"
    "CFG_TEE_CORE_LOG_LEVEL=1"
    "O=out"
  ];
  buildFlags = [ "ta_dev_kit" ];
  enableParallelBuilding = true;

  installPhase = ''
    runHook preInstall
    cp -r out/export-ta_arm64 $out
    runHook postInstall
  '';
}
