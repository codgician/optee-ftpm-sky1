# Native host test of platform/CmdResponse.c (test/response): the TA's
# response delivery against the UEFI client's (FTPMDxe) acceptance rule.
# Uses the devkit's GP headers so constants and TEE_Param are the ones the
# TA is built against.
{ lib, stdenv, devkit }:

stdenv.mkDerivation {
  name = "ftpm-response-host-test";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../platform/CmdResponse.c
      ../platform/include/CmdResponse.h
      ../test/response
    ];
  };

  buildPhase = ''
    runHook preBuild
    $CC -std=gnu11 -O1 -g -Wall -Wextra -Werror \
      -fsanitize=address,undefined -fno-sanitize-recover=all \
      -Iplatform/include -idirafter ${devkit}/include \
      platform/CmdResponse.c test/response/test_response.c \
      -o response-test
    runHook postBuild
  '';

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    ./response-test | tee response-test.log
    runHook postCheck
  '';

  installPhase = ''
    mkdir -p $out
    cp response-test.log $out/
  '';
}
