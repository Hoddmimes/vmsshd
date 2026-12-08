$! RUN_TESTS.COM - check the VMSSH cryptography on this system
$!
$!   $ @BUILD TEST           ! builds [.TEST]KAT.EXE and PK.EXE
$!   $ @[.TEST]RUN_TESTS
$!
$! KAT: known-answer tests; the output must equal KAT_EXPECTED.TXT
$!      (produced by upstream TinySSH, 64-bit).  Takes several minutes.
$! PK:  RSA and P-384 signature vectors from PKVEC.TXT.  Takes about
$!      10-20 minutes on a VAX.
$!
$ set noon
$ say = "write sys$output"
$ proc = f$environment("PROCEDURE")
$ tst = f$parse(proc,,,"DEVICE") + f$parse(proc,,,"DIRECTORY")
$ if f$search(tst + "KAT.EXE") .eqs. "" .or. f$search(tst + "PK.EXE") .eqs. ""
$ then
$   say "RUN_TESTS: KAT.EXE / PK.EXE missing - build them with @BUILD TEST"
$   exit 44
$ endif
$ result = 1
$ say "RUN_TESTS: KAT (known-answer tests)"
$ define/user sys$output 'tst'KAT.OUT
$ run 'tst'KAT
$ differences/output=nl: 'tst'KAT.OUT 'tst'KAT_EXPECTED.TXT
$ if $severity .eq. 1
$ then
$   say "RUN_TESTS: KAT identical to the expected output - OK"
$ else
$   say "RUN_TESTS: KAT DIFFERS from KAT_EXPECTED.TXT - FAILED"
$   say "           (DIFFERENCES ''tst'KAT.OUT ''tst'KAT_EXPECTED.TXT)"
$   result = 44
$ endif
$ say "RUN_TESTS: PK (RSA and P-384 vectors)"
$ pk = "$" + tst + "PK.EXE"
$ define/user sys$output 'tst'PK.OUT
$ pk 'tst'PKVEC.TXT
$ type 'tst'PK.OUT
$ search/nooutput 'tst'PK.OUT " 0 failed"
$ if $severity .eq. 1
$ then
$   say "RUN_TESTS: PK - OK"
$ else
$   say "RUN_TESTS: PK FAILED"
$   result = 44
$ endif
$ if result .eq. 1 then say "RUN_TESTS: all tests passed"
$ exit result
