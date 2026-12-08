$! VMSSHD_KEYS.COM - create the VMSSH host keys (once, at installation)
$!   Creates SYS$SYSDEVICE:[VMSSH.KEYS] (SYSTEM access only) and runs
$!   VMSSHD_MAKEKEY, which never overwrites existing keys.
$ set noon
$ keys = "sys$sysdevice:[vmssh.keys]"
$ if f$search("sys$sysdevice:[vmssh]keys.dir") .eqs. "" then -
    create/directory/owner=[system]/protection=(s:rwe,o:rwe,g,w) 'keys'
$ run sys$sysdevice:[vmssh]vmsshd_makekey
$ dir/prot/owner/size 'keys'
$ dir/prot sys$sysdevice:[vmssh]keys.dir
$ run_p := $sys$sysdevice:[vmssh]vmsshd_makekey
$ run_p "-p"
