$! BUILD.COM - build VMSSH from its sources (OpenVMS VAX, DEC/Compaq C,
$!             MultiNet or UCX / TCP/IP Services)
$!
$!   @BUILD                     incremental: compile sources newer than their objects
$!   @BUILD CLEAN               delete all objects and build everything
$!   @BUILD NOMACRO             portable C multiply instead of MACRO-32 (MULACC.MAR)
$!   @BUILD TEST                also build the test programs KAT.EXE and PK.EXE
$!                              (run them with @[.TEST]RUN_TESTS)
$!   @BUILD MULTINET | UCX      choose the TCP/IP stack (default: detected -
$!                              MultiNet if MULTINET is defined, else UCX)
$!   @BUILD "CLEAN,TEST" dir    keywords combine; images go to "dir"
$!                              (default: this directory)
$!
$! Expects the repository layout below the directory holding this file:
$!   [.SRC]  portable C89 sources (crypto, TinySSH protocol layer)
$!   [.VMS]  VMS platform layer, daemon, tools
$!   [.TEST] test programs and vectors (only for TEST)
$! and creates
$!   [.OBJ]                 objects and VMSSH.OLB (portable code)
$!   VMSSHD.EXE             per-connection worker
$!   VMSSHD_SERVER.EXE      daemon (MultiNet socket library or UCX C RTL sockets)
$!   VMSSHD_MAKEKEY.EXE     host key tool
$!   VMSSHD_SFTP.EXE        SFTP server, run as each user (protection W:RE)
$!
$! Note: the incremental mode does not track header files; use CLEAN after
$! changing a .H file.  Switching between MACRO-32 and NOMACRO rebuilds
$! everything automatically.
$!
$ on control_y then goto interrupted
$ set noon
$ say = "write sys$output"
$ proc = f$environment("PROCEDURE")
$ root = f$parse(proc,,,"DEVICE") + f$parse(proc,,,"DIRECTORY")
$ base = root - "]"
$ src = base + ".SRC]"
$ vms = base + ".VMS]"
$ obj = base + ".OBJ]"
$ tst = base + ".TEST]"
$ exe = root
$ opts = "," + f$edit(p1, "UPCASE,COLLAPSE") + ","
$ if f$locate(":", p1) .lt. f$length(p1) .or. f$locate("[", p1) .lt. f$length(p1)
$ then
$   exe = p1     ! old form: @BUILD dir
$   opts = ",,"
$ endif
$ if p2 .nes. "" then exe = p2
$ mode = ""
$ if f$locate(",CLEAN,", opts) .lt. f$length(opts) then mode = "CLEAN"
$ usemacro = (f$locate(",NOMACRO,", opts) .ge. f$length(opts))
$ buildtest = (f$locate(",TEST,", opts) .lt. f$length(opts))
$ if usemacro
$ then
$   kind = "MACRO"
$   cdef = "/define=VMSSH_MACRO"
$ else
$   kind = "C"
$   cdef = ""
$ endif
$! TCP/IP stack: only VMSNET.C and DAEMON_VMS.C depend on it
$ stack = ""
$ if f$locate(",MULTINET,", opts) .lt. f$length(opts) then stack = "MULTINET"
$ if f$locate(",UCX,", opts) .lt. f$length(opts) then stack = "UCX"
$ if stack .eqs. ""
$ then
$   if f$trnlnm("MULTINET") .nes. ""
$   then
$     stack = "MULTINET"
$   else
$     if f$search("SYS$SHARE:UCX$IPC_SHR.EXE") .nes. "" .or. -
         f$search("SYS$SHARE:TCPIP$IPC_SHR.EXE") .nes. "" then stack = "UCX"
$   endif
$ endif
$ if stack .eqs. ""
$ then
$   say "BUILD: no MultiNet or UCX found (use MULTINET or UCX to force one)"
$   exit 44
$ endif
$ ndef = ""
$ if stack .eqs. "UCX" then ndef = "/define=VMSSH_UCX"
$! VMS before V7.0: the C RTL lacks opendir/readdir/rmdir (SFTP server)
$ oldrtl = (f$extract(1, 1, f$getsyi("VERSION")) .lts. "7")
$ if oldrtl
$ then
$   if usemacro then cdef = "/define=(VMSSH_MACRO,VMSSH_OLDRTL)"
$   if .not. usemacro then cdef = "/define=VMSSH_OLDRTL"
$   if stack .eqs. "UCX" then ndef = "/define=(VMSSH_UCX,VMSSH_OLDRTL)"
$   if stack .nes. "UCX" then ndef = "/define=VMSSH_OLDRTL"
$   kind = kind + "_OLDRTL"
$ endif
$ kind = kind + "_" + stack
$ if f$search(root + "SRC.DIR") .eqs. ""
$ then
$   say "BUILD: no [.SRC] directory next to ''proc'"
$   exit 44
$ endif
$ if f$parse(obj) .eqs. "" then create/directory 'obj'
$! objects built for the other multiply variant must not be mixed in
$ if f$search(obj + "BUILT_FOR_" + kind + ".MARK") .eqs. "" .and. -
     f$search(obj + "BUILT_FOR_*.MARK") .nes. "" then mode = "CLEAN"
$ if mode .eqs. "CLEAN"
$ then
$   say "BUILD: removing old objects"
$   if f$search(obj + "*.*") .nes. "" then delete 'obj'*.*;*
$ endif
$ open/write mark 'obj'BUILT_FOR_'kind'.MARK
$ close mark
$ say "BUILD: multiply primitive and TCP/IP stack: ", kind
$ nerr = 0
$ ncc = 0
$!
$! ---- portable sources: every .C in [.SRC] goes into VMSSH.OLB
$ say "BUILD: portable sources (",src,")"
$ newlib = (f$search(obj + "VMSSH.OLB") .eqs. "")
$ if newlib then library/create/object 'obj'VMSSH.OLB
$ srcloop:
$   f = f$search(src + "*.C", 1)
$   if f .eqs. "" then goto srcdone
$   name = f$parse(f,,,"NAME")
$   o = obj + name + ".OBJ"
$   gosub stale
$   if newlib then isstale = 1   ! new library: every object must go in
$   if .not. isstale then goto srcloop
$   say "  CC ", name
$   cc/prefix=all/standard=ansi89/nolist'cdef'/object='o' 'f'
$   if .not. $status
$   then
$     nerr = nerr + 1
$     goto srcloop
$   endif
$   library/replace/object 'obj'VMSSH.OLB 'o'
$   ncc = ncc + 1
$   goto srcloop
$ srcdone:
$ if usemacro
$ then
$   f = vms + "MULACC.MAR"
$   o = obj + "MULACC_MAR.OBJ"
$   gosub stale
$   if newlib then isstale = 1
$   if isstale
$   then
$     say "  MACRO MULACC"
$     macro/nolist/object='o' 'f'
$     if .not. $status then nerr = nerr + 1
$     library/replace/object 'obj'VMSSH.OLB 'o'
$   endif
$ endif
$!
$! ---- VMS layer (relaxed mode: VMS extensions such as fopen options)
$ say "BUILD: VMS layer (",vms,")"
$ vmsfiles = "MAIN_VMS,IO_VMS,LOG_VMS,SUBPROCESS_AUTH_VMS,STUBS_VMS,CHANNEL_VMS," + -
             "VMSNET,RANDOMBYTES_VMS,AUTH_VMS,MAKEKEY,SFTP_IO_VMS"
$ i = 0
$ vmsloop:
$   name = f$element(i, ",", vmsfiles)
$   if name .eqs. "," then goto vmsdone
$   i = i + 1
$   f = vms + name + ".C"
$   o = obj + name + ".OBJ"
$   gosub stale
$   if .not. isstale then goto vmsloop
$   say "  CC ", name
$   cc/prefix=all/nolist'ndef'/include_directory=('src')/object='o' 'f'
$   if .not. $status then nerr = nerr + 1
$   ncc = ncc + 1
$   goto vmsloop
$ vmsdone:
$ f = vms + "SETUSER.MAR"
$ o = obj + "SETUSER.OBJ"
$ gosub stale
$ if isstale
$ then
$   say "  MACRO SETUSER"
$   macro/nolist/object='o' 'f'
$   if .not. $status then nerr = nerr + 1
$ endif
$!
$! ---- the daemon
$ havemn = (f$search("MULTINET:MULTINET_SOCKET_LIBRARY.EXE") .nes. "")
$ builddaemon = (stack .eqs. "UCX") .or. havemn
$ if builddaemon
$ then
$   f = vms + "DAEMON_VMS.C"
$   o = obj + "DAEMON_VMS.OBJ"
$   gosub stale
$   if isstale
$   then
$     say "  CC DAEMON_VMS"
$     if stack .eqs. "UCX"
$     then
$       ! UCX: the C RTL sockets
$       cc/nolist/prefix=all/define=VMSSH_UCX/include_directory=('src')/object='o' 'f'
$     else
$       ! MultiNet: socket calls from MultiNet's library, not the C RTL
$       cc/nolist/include_directory=('src')/object='o' -
          /prefix=(all,except=(socket,bind,listen,accept,setsockopt,getpeername, -
          inet_ntoa,htons,ntohs,htonl,ntohl,socket_write,socket_close,socket_read, -
          socket_perror)) 'f'
$     endif
$     if .not. $status then nerr = nerr + 1
$   endif
$ else
$   say "BUILD: MULTINET:MULTINET_SOCKET_LIBRARY.EXE not found - daemon not built"
$ endif
$ if nerr .gt. 0 then goto failed
$!
$! ---- link
$ say "BUILD: linking into ", exe
$ open/write opt 'obj'VMSSHD.OPT
$ write opt "SYS$LIBRARY:PTD$SERVICES_SHR/SHAREABLE"
$ close opt
$ link/notraceback/exe='exe'VMSSHD.EXE 'obj'MAIN_VMS,IO_VMS,LOG_VMS, -
    SUBPROCESS_AUTH_VMS,STUBS_VMS,CHANNEL_VMS,VMSNET,RANDOMBYTES_VMS,AUTH_VMS, -
    SETUSER,VMSSH.OLB/LIBRARY,VMSSHD.OPT/OPTIONS,SYS$SYSTEM:SYS.STB/SELECTIVE_SEARCH
$ if .not. $status then goto failed
$ say "  ", exe, "VMSSHD.EXE"
$ link/notraceback/exe='exe'VMSSHD_MAKEKEY.EXE 'obj'MAKEKEY,RANDOMBYTES_VMS, -
    VMSSH.OLB/LIBRARY
$ if .not. $status then goto failed
$ say "  ", exe, "VMSSHD_MAKEKEY.EXE"
$ link/notraceback/exe='exe'VMSSHD_SFTP.EXE 'obj'SFTP_IO_VMS,VMSSH.OLB/LIBRARY
$ if .not. $status then goto failed
$ set file/protection=(s:rwed,o:rwed,g:re,w:re) 'exe'VMSSHD_SFTP.EXE
$ say "  ", exe, "VMSSHD_SFTP.EXE"
$ if builddaemon
$ then
$   open/write opt 'obj'VMSSHD_SERVER.OPT
$   if stack .eqs. "MULTINET" then write opt "MULTINET:MULTINET_SOCKET_LIBRARY/SHAREABLE"
$   close opt
$   link/notraceback/exe='exe'VMSSHD_SERVER.EXE 'obj'DAEMON_VMS, -
      VMSSH.OLB/LIBRARY,VMSSHD_SERVER.OPT/OPTIONS
$   if .not. $status then goto failed
$   say "  ", exe, "VMSSHD_SERVER.EXE"
$ endif
$ if buildtest
$ then
$   say "BUILD: test programs (",tst,")"
$   cc/prefix=all/standard=ansi89/nolist'cdef'/include_directory=('src')/object='obj'KAT.OBJ 'tst'KAT.C
$   if .not. $status then goto failed
$   cc/prefix=all/standard=ansi89/nolist'cdef'/include_directory=('src')/object='obj'PK.OBJ 'tst'PK.C
$   if .not. $status then goto failed
$   link/notraceback/exe='tst'KAT.EXE 'obj'KAT,VMSSH.OLB/LIBRARY
$   if .not. $status then goto failed
$   link/notraceback/exe='tst'PK.EXE 'obj'PK,VMSSH.OLB/LIBRARY
$   if .not. $status then goto failed
$   say "  ", tst, "KAT.EXE, PK.EXE  (run in ", tst, ")"
$ endif
$! keep the two newest versions of each image (the previous one = quick rollback)
$ purge/keep=2/nolog 'exe'VMSSHD.EXE,VMSSHD_SERVER.EXE,VMSSHD_MAKEKEY.EXE,VMSSHD_SFTP.EXE
$ say "BUILD: OK (", ncc, " file(s) compiled, ", kind, ")"
$ exit 1
$!
$ failed:
$ say "BUILD: FAILED (", nerr, " compilation error(s))"
$ exit 44
$!
$ interrupted:
$ say "BUILD: interrupted"
$ exit 44
$!
$! isstale = 1 if object o is missing or older than source f
$ stale:
$ isstale = 1
$ if f$search(o) .eqs. "" then return
$ if f$search(f) .eqs. "" then return
$ if f$cvtime(f$file_attributes(f, "RDT")) .gts. f$cvtime(f$file_attributes(o, "RDT")) -
    then return
$ isstale = 0
$ return
