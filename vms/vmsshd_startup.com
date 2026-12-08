$! VMSSHD_STARTUP.COM - control the VMSSH server
$!
$!   @VMSSHD_STARTUP START        start the daemon (detached process VMSSHD)
$!   @VMSSHD_STARTUP STOP         stop the daemon; open sessions carry on
$!   @VMSSHD_STARTUP STOP ALL     stop the daemon and end all SSH sessions
$!   @VMSSHD_STARTUP RESTART      stop and start (e.g. after changing PORT)
$!   @VMSSHD_STARTUP SHOW         daemon, connection workers and sessions
$!
$! For automatic start at boot, add to SYS$MANAGER:SYSTARTUP_VMS.COM, after
$! MultiNet has been started:
$!   $ @SYS$STARTUP:VMSSHD_STARTUP START
$!
$! Files: SYS$SYSDEVICE:[VMSSH]VMSSHD_SERVER.EXE (daemon), VMSSHD.EXE
$! (per-connection worker), VMSSHD.CONFIG, VMSSHD.LOG, [.KEYS], [.TMP].
$! Must be run by SYSTEM (or with equivalent privileges): the daemon and
$! its workers need CMKRNL, DETACH, SYSPRV, WORLD and BYPASS.
$!
$ set noon
$ dir = "SYS$SYSDEVICE:[VMSSH]"
$ action = f$edit(p1, "UPCASE,TRIM")
$ if action .eqs. "" then action = "SHOW"
$ if action .eqs. "START" then goto start
$ if action .eqs. "STOP" then goto stop
$ if action .eqs. "RESTART" then goto restart
$ if action .eqs. "SHOW" then goto show
$ write sys$output "VMSSHD_STARTUP: use START, STOP [ALL], RESTART or SHOW"
$ exit
$!
$ start:
$ gosub findserver
$ if serverpid .nes. ""
$ then
$   write sys$output "VMSSHD is already running, process ''serverpid'"
$   exit
$ endif
$ if f$search(dir + "VMSSHD_SERVER.EXE") .eqs. "" .or. f$search(dir + "VMSSHD.EXE") .eqs. ""
$ then
$   write sys$output "VMSSHD_STARTUP: VMSSHD_SERVER.EXE or VMSSHD.EXE missing in ''dir'"
$   exit
$ endif
$ if f$search("SYS$SYSDEVICE:[VMSSH.KEYS]ED25519.SK") .eqs. ""
$ then
$   write sys$output "VMSSHD_STARTUP: no host keys - run @''dir'VMSSHD_KEYS first"
$   exit
$ endif
$ run/detached/process_name=VMSSHD -
    /input=nl:/output='dir'VMSSHD_SERVER.OUT/error='dir'VMSSHD_SERVER.OUT -
    /ast_limit=100/buffer_limit=200000/io_buffered=100/io_direct=100 -
    /file_limit=100/queue_limit=50/enqueue_limit=300/subprocess_limit=20 -
    /page_file=60000/working_set=1024/maximum_working_set=4096/extent=8192 -
    'dir'VMSSHD_SERVER.EXE
$ wait 00:00:03
$ gosub findserver
$ if serverpid .eqs. ""
$ then
$   write sys$output "VMSSHD did not start - see ''dir'VMSSHD.LOG and VMSSHD_SERVER.OUT"
$ else
$   write sys$output "VMSSHD started, process ''serverpid'"
$ endif
$ exit
$!
$ stop:
$ gosub findserver
$ if serverpid .eqs. ""
$ then
$   write sys$output "VMSSHD is not running"
$ else
$   stop/identification='serverpid'
$   write sys$output "VMSSHD stopped (process ''serverpid')"
$ endif
$ if f$edit(p2, "UPCASE,TRIM") .nes. "ALL" then exit
$ n = 0
$ ctx = ""
$ sloop:
$   pid = f$pid(ctx)
$   if pid .eqs. "" then goto sdone
$   name = f$getjpi(pid, "PRCNAM")
$   if f$extract(0, 7, name) .eqs. "VMSSHD_" .or. f$extract(0, 4, name) .eqs. "SSH_"
$   then
$     stop/identification='pid'
$     n = n + 1
$   endif
$   goto sloop
$ sdone:
$ write sys$output "''n' SSH process(es) stopped"
$ exit
$!
$ restart:
$ @'f$environment("PROCEDURE")' STOP
$ wait 00:00:02
$ @'f$environment("PROCEDURE")' START
$ exit
$!
$ show:
$ gosub findserver
$ if serverpid .eqs. ""
$ then
$   write sys$output "VMSSHD daemon: not running"
$ else
$   write sys$output "VMSSHD daemon: process ''serverpid', since ", -
        f$getjpi(serverpid, "LOGINTIM")
$ endif
$ nw = 0
$ ns = 0
$ ctx = ""
$ wloop:
$   pid = f$pid(ctx)
$   if pid .eqs. "" then goto wdone
$   name = f$getjpi(pid, "PRCNAM")
$   if f$extract(0, 7, name) .eqs. "VMSSHD_"
$   then
$     if nw .eq. 0 then write sys$output "Connection workers:"
$     write sys$output "  ", pid, "  ", name
$     nw = nw + 1
$   endif
$   if f$extract(0, 4, name) .eqs. "SSH_"
$   then
$     if ns .eq. 0 then write sys$output "Session processes:"
$     write sys$output "  ", pid, "  ", f$fao("!12AS", f$getjpi(pid, "USERNAME")), -
          "  ", name, "  ", f$getjpi(pid, "TERMINAL")
$     ns = ns + 1
$   endif
$   goto wloop
$ wdone:
$ write sys$output "''nw' connection(s), ''ns' session process(es)"
$ exit
$!
$ findserver:
$ serverpid = ""
$ fctx = ""
$ floop:
$   fpid = f$pid(fctx)
$   if fpid .eqs. "" then return
$   if f$getjpi(fpid, "PRCNAM") .eqs. "VMSSHD"
$   then
$     serverpid = fpid
$     return
$   endif
$   goto floop
