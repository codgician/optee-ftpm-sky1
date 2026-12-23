# NV fault test (test/nv): platform/NVMem.c over a fake of the GP storage
# syscalls, built natively with ASan/UBSan against the devkit's GP headers.
{ lib, stdenv, devkit, msTpm20Ref }:

stdenv.mkDerivation {
  name = "ftpm-nv-host-test";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../test/check.h ../test/nv ../platform ../reference/include
    ];
  };
  buildPhase = ''
    runHook preBuild
    $CC -std=gnu11 -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter -Wno-comment \
      -fsanitize=address,undefined -fno-sanitize-recover=all \
      -DTRACE_LEVEL=1 -DFAIL_TRACE=NO -DCFG_FTPM_TA_TEE_STORAGE_ID=0 \
      -include reference/include/VendorString.h \
      -include platform/include/Platform.h \
      -Itest -Iplatform -Iplatform/include -Ireference/include \
      -I${msTpm20Ref}/TPMCmd/tpm/include \
      -I${msTpm20Ref}/TPMCmd/tpm/include/prototypes \
      -I${msTpm20Ref}/TPMCmd/Platform/include \
      -idirafter ${devkit}/include test/nv/test_nv.c -o nv-test
    runHook postBuild
  '';
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    ./nv-test | tee nv-test.log
    runHook postCheck
  '';
  installPhase = ''
    mkdir -p $out
    cp nv-test.log $out/
  '';
}
