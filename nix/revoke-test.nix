# Native host test of TA_FTPM_REVOKE (test/revoke): the real fTPM.c entry
# points with the TPM library, NV and PPI replaced by counting stubs. PPI is
# built enabled here so its denial is checked on the real path.
{ lib, stdenv, devkit, msTpm20Ref }:

stdenv.mkDerivation {
  name = "ftpm-revoke-host-test";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../fTPM.c
      ../include
      ../platform/CmdResponse.c
      ../platform/include
      ../reference/include
      ../test/revoke
    ];
  };

  buildPhase = ''
    runHook preBuild
    $CC -std=gnu11 -O1 -g -Wall -Wextra -Werror \
      -fsanitize=address,undefined -fno-sanitize-recover=all \
      -DTRACE_LEVEL=1 -DCFG_FTPM_EMULATE_PPI=1 \
      -include reference/include/VendorString.h \
      -include platform/include/Platform.h \
      -include test/revoke/host.h \
      -Iinclude -Iplatform/include -Ireference/include \
      -I${msTpm20Ref}/TPMCmd/tpm/include \
      -I${msTpm20Ref}/TPMCmd/tpm/include/prototypes \
      -I${msTpm20Ref}/TPMCmd/Platform/include \
      -idirafter ${devkit}/include \
      fTPM.c platform/CmdResponse.c test/revoke/test_revoke.c \
      -o revoke-test
    runHook postBuild
  '';

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    ./revoke-test | tee revoke-test.log
    runHook postCheck
  '';

  installPhase = ''
    mkdir -p $out
    cp revoke-test.log $out/
  '';
}
