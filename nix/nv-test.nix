# Native host test of platform/NvStore.c against a fake GP storage API with
# fault injection (test/nv). Uses the devkit's GP headers so constants and
# syscall prototypes are the ones the TA is built against.
{ lib, stdenv, devkit }:

stdenv.mkDerivation {
  name = "ftpm-nvstore-host-test";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../platform/NvStore.c
      ../platform/include/NvStore.h
      ../test/nv
    ];
  };

  buildPhase = ''
    runHook preBuild
    $CC -std=gnu11 -O1 -g -Wall -Wextra -Werror \
      -fsanitize=address,undefined -fno-sanitize-recover=all \
      -DNVS_HOST_TEST -DTRACE_LEVEL=1 \
      -Iplatform/include -Itest/nv -idirafter ${devkit}/include \
      platform/NvStore.c test/nv/fake_storage.c test/nv/test_nvstore.c \
      -o nvstore-test
    runHook postBuild
  '';

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    ./nvstore-test | tee nvstore-test.log
    runHook postCheck
  '';

  installPhase = ''
    mkdir -p $out
    cp nvstore-test.log $out/
  '';
}
