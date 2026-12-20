# fTPM TA (UUID bc50d971-d4c9-42c4-82cb-343fb7f37896) as a signed, unencrypted
# bootstrap TA for the deployed CIX OP-TEE 3.17 core.
#
# liveTest: same TA, UUID and signing, but NV in REE FS storage and without
# INSTANCE_KEEP_ALIVE (flags 0x4), for loading it from Linux via a temporary
# tee-supplicant on the board without touching the secure NOR storage.
{ lib, gcc13Stdenv, devkit, msTpm20Ref, python, oemPrivateKey, oemPublicKey
, liveTest ? false }:

let
  uuid = "bc50d971-d4c9-42c4-82cb-343fb7f37896";
  storageId = if liveTest then "TEE_STORAGE_PRIVATE_REE" else "TEE_STORAGE_PRIVATE_NOR";
  expectFlags = if liveTest then "0x4" else "0x14";
in
gcc13Stdenv.mkDerivation {
  pname = if liveTest then "ftpm-ta-sky1-livetest" else "ftpm-ta-sky1";
  version = "0";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Makefile
      ../sub.mk
      ../fTPM.c
      ../include
      ../platform
      ../reference
      ../tee
      ../scripts/inspect-ta.py
      ../scripts/sign-ta.py
    ];
  };

  nativeBuildInputs = [ python ];
  hardeningDisable = [ "all" ];
  # The Nix ld wrapper would add a DT_RUNPATH with $out and glibc to the TA.
  NIX_DONT_SET_RPATH = true;
  NIX_NO_SELF_RPATH = true;
  dontStrip = true;
  passthru = { inherit devkit; };
  enableParallelBuilding = true;

  makeFlags = [
    "TA_DEV_KIT_DIR=${devkit}"
    "CFG_MS_TPM_20_REF=${msTpm20Ref}"
    "CFG_FTPM_TA_TEE_STORAGE_ID=${storageId}"
    "CFG_FTPM_TA_KEEP_ALIVE=${if liveTest then "n" else "y"}"
    "CFG_TA_MEASURED_BOOT=n"
    "CFG_TA_DEBUG=n"
    "CFG_TEE_TA_LOG_LEVEL=1"
    "CFG_ENCRYPT_TA=n"
    # Same bootstrap TA version as the vendor TA it replaces.
    "CFG_TA_VERSION=0"
    # Signed with the OEM TA key the deployed core accepts.
    "TA_SIGN_KEY=${oemPrivateKey}"
    "CROSS_COMPILE="
    "CROSS_COMPILE64="
    "O=out"
  ];
  # Deterministic RSA-PSS signing (same format as the devkit's sign_encrypt.py).
  preBuild = ''
    makeFlagsArray+=("SIGN_ENC=python3 $PWD/scripts/sign-ta.py")
  '';

  doCheck = true;
  # Independent checks: our inspector (OEM public key, header, flags) and the
  # devkit's own sign_encrypt.py verifier.
  checkPhase = ''
    runHook preCheck
    python3 scripts/inspect-ta.py --ta out/${uuid}.ta --elf out/${uuid}.elf \
      --pubkey ${oemPublicKey} --uuid ${uuid} --expect-flags ${expectFlags} \
      --json inspect.json
    python3 ${devkit}/scripts/sign_encrypt.py verify --key ${oemPublicKey} \
      --uuid ${uuid} --in out/${uuid}.ta
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p $out
    cp out/${uuid}.ta out/${uuid}.elf out/${uuid}.stripped.elf out/${uuid}.map $out/
    cp out/${uuid}.ta $out/fTPM.bin
    cp inspect.json $out/
    (cd $out && sha256sum fTPM.bin ${uuid}.ta ${uuid}.elf ${uuid}.stripped.elf > SHA256SUMS)
    runHook postInstall
  '';
}
