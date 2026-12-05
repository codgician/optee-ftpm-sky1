# Binary evidence that the TA fits the deployed core (see scripts/compat-check.py).
{ lib, runCommand, ta, python, bootloader2, oemPublicKey, vendorTa }:

let
  uuid = "bc50d971-d4c9-42c4-82cb-343fb7f37896";
  scripts = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../scripts/compat-check.py ../scripts/inspect-ta.py ];
  };
in
runCommand "ftpm-ta-compat-check" { nativeBuildInputs = [ python ]; } ''
  mkdir -p $out
  python3 ${scripts}/scripts/inspect-ta.py --ta ${vendorTa} --pubkey ${oemPublicKey} \
    --uuid ${uuid} --expect-flags 0x14 --json $out/vendor-ta.json > /dev/null
  python3 ${scripts}/scripts/inspect-ta.py --ta ${ta}/${uuid}.ta --pubkey ${oemPublicKey} \
    --uuid ${uuid} --expect-flags 0x14 --elf ${ta}/${uuid}.elf --json $out/our-ta.json > /dev/null
  python3 ${scripts}/scripts/compat-check.py \
    --bootloader2 ${bootloader2} --vendor-ta ${vendorTa} \
    --ta ${ta}/${uuid}.ta --elf ${ta}/${uuid}.elf --pubkey ${oemPublicKey} \
    --syscall-numbers ${ta.devkit}/include/tee_syscall_numbers.h \
    --json $out/compat.json > /dev/null
''
