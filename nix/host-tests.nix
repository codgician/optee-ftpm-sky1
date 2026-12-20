# Native host tests, built with ASan/UBSan against the devkit's GP headers
# so constants, TEE_Param and syscall prototypes are the ones the TA is
# built against.
{ lib, stdenv, devkit, msTpm20Ref }:

let
  hostTest = { name, files, sources, flags ? "" }:
    stdenv.mkDerivation {
      name = "ftpm-${name}-host-test";
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions ([ ../test/check.h ] ++ files);
      };
      buildPhase = ''
        runHook preBuild
        $CC -std=gnu11 -O1 -g -Wall -Wextra -Werror \
          -fsanitize=address,undefined -fno-sanitize-recover=all \
          -DTRACE_LEVEL=1 -Itest ${flags} -idirafter ${devkit}/include \
          ${lib.concatStringsSep " " sources} -o ${name}-test
        runHook postBuild
      '';
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        ./${name}-test | tee ${name}-test.log
        runHook postCheck
      '';
      installPhase = ''
        mkdir -p $out
        cp ${name}-test.log $out/
      '';
    };

  # The real fTPM.c entry points over the stubs of test/ta. PPI is built
  # enabled so its denial is checked on the real path.
  taTest = name: hostTest {
    inherit name;
    files = [
      ../fTPM.c
      ../include
      ../platform/CmdResponse.c
      ../platform/include
      ../reference/include
      ../test/ta
      ../test/${name}
    ];
    flags = ''
      -DCFG_FTPM_EMULATE_PPI=1 \
      -include reference/include/VendorString.h \
      -include platform/include/Platform.h \
      -include test/ta/host.h \
      -Iinclude -Iplatform/include -Ireference/include -Itest/ta \
      -I${msTpm20Ref}/TPMCmd/tpm/include \
      -I${msTpm20Ref}/TPMCmd/tpm/include/prototypes \
      -I${msTpm20Ref}/TPMCmd/Platform/include'';
    sources = [ "fTPM.c" "platform/CmdResponse.c" "test/ta/stubs.c"
                "test/${name}/test_${name}.c" ];
  };
in
{
  # platform/NvStore.c against a fake GP storage with fault injection.
  nv = hostTest {
    name = "nvstore";
    files = [ ../platform/NvStore.c ../platform/include/NvStore.h ../test/nv ];
    flags = "-DNVS_HOST_TEST -Iplatform/include -Itest/nv";
    sources = [ "platform/NvStore.c" "test/nv/fake_storage.c"
                "test/nv/test_nvstore.c" ];
  };
  # TPM response delivery through TA_InvokeCommandEntryPoint.
  response = taTest "response";
  # TA_FTPM_REVOKE.
  revoke = taTest "revoke";
}
