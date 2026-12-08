$! VMSSHD_DIRS.COM - directories used by VMSSHD (run once at installation)
$!   [VMSSH.TMP]  command procedures for "ssh host command"; each is owned by
$!                the user and readable only by them; W:E lets the user's
$!                process open its own file by name without listing others.
$ set noon
$ if f$search("sys$sysdevice:[vmssh]tmp.dir") .eqs. "" then -
    create/directory/owner=[system] sys$sysdevice:[vmssh.tmp]
$ set file/protection=(s:rwe,o:rwe,g,w:e) sys$sysdevice:[vmssh]tmp.dir
$! [VMSSH] itself: W:E so users can run VMSSHD_SFTP.EXE by name (no listing;
$! every other file keeps its own protection)
$ set file/protection=(s:rwe,o:rwe,g,w:e) sys$sysdevice:[000000]vmssh.dir
$ dir/prot/owner sys$sysdevice:[vmssh]tmp.dir,sys$sysdevice:[000000]vmssh.dir
