# VMSSHD - an SSH server for OpenVMS VAX

An SSH server for OpenVMS VAX, based on
[TinySSH](https://github.com/janmojzis/tinyssh) (server only).  The VAX C
compilers have no 64-bit integers, so the cryptography is rewritten for
32-bit arithmetic, with a MACRO-32 multiply for speed.

| | |
|---|---|
| Key exchange | curve25519-sha256 |
| Host keys | ssh-ed25519, ecdsa-sha2-nistp384 |
| User keys | ssh-ed25519, ecdsa-sha2-nistp384, rsa-sha2-256/512 (RSA 1024-4096 bit) |
| Passwords | checked against the UAF (`PASSWORD_AUTHENTICATION`) |
| Cipher | chacha20-poly1305@openssh.com |
| Sessions | interactive DCL (pseudo-terminal + LOGINOUT) and commands (`ssh host command`) |
| File transfer | sftp, and scp from OpenSSH 9.0 on (scp over SFTP) |
| Not supported | legacy scp protocol (`scp -O`), port forwarding, agent forwarding |

## Requirements

Tested with:

| VMS | TCP/IP | C compiler |
|---|---|---|
| OpenVMS VAX V7.1 | MultiNet 5.6 | Compaq C V6.4 |
| OpenVMS VAX V6.2 | DEC TCP/IP Services (UCX) V4.1 | DEC C V5.7 |

The MACRO-32 assembler (part of VMS) is used unless you build with `NOMACRO`.

## Contents

| | |
|---|---|
| `build.com` | builds everything (see below) |
| `src/` | portable C89 sources: cryptography, SSH protocol (TinySSH), SFTP server, configuration |
| `vms/` | VMS layer: worker, daemon, sessions, network, MACRO-32 routines, and the procedures `vmsshd_startup.com`, `vmsshd_dirs.com`, `vmsshd_keys.com`, plus `vmsshd.config_template` |
| `test/` | crypto tests: `kat.c`, `pk.c`, `pkvec.txt`, `kat_expected.txt`, `run_tests.com` |

## Files on the VMS system

| File | Purpose |
|---|---|
| `SYS$SYSDEVICE:[VMSSH]VMSSHD_SERVER.EXE` | the daemon (detached process `VMSSHD`) |
| `SYS$SYSDEVICE:[VMSSH]VMSSHD.EXE` | per-connection worker (`VMSSHD_<pid>`) |
| `SYS$SYSDEVICE:[VMSSH]VMSSHD_SFTP.EXE` | SFTP server, runs as each user (protection W:RE) |
| `SYS$SYSDEVICE:[VMSSH]VMSSHD_MAKEKEY.EXE` | host key tool |
| `SYS$SYSDEVICE:[VMSSH]VMSSHD.CONFIG` | configuration (template: `vms/vmsshd.config_template`) |
| `SYS$SYSDEVICE:[VMSSH]VMSSHD.LOG` | log of the daemon and all workers |
| `SYS$SYSDEVICE:[VMSSH]RANDOM.SEED` | random seed, SYSTEM access only |
| `SYS$SYSDEVICE:[VMSSH.KEYS]` | host keys (`*.SK` SYSTEM only) |
| `SYS$SYSDEVICE:[VMSSH.TMP]` | per-command procedures (W:E, files owned by the user) |
| `SYS$STARTUP:VMSSHD_STARTUP.COM` | START / STOP [ALL] / RESTART / SHOW |

## Installation (as SYSTEM)

1. **Copy the sources** to `SYS$SYSDEVICE:[VMSSH]`, keeping the directory
   structure: `build.com` in `[VMSSH]`, and the subdirectories `[.SRC]`,
   `[.VMS]` and `[.TEST]`.  All files are text; FTP in ASCII mode works.

2. **Build:**

       $ @SYS$SYSDEVICE:[VMSSH]BUILD          ! incremental
       $ @SYS$SYSDEVICE:[VMSSH]BUILD CLEAN    ! everything (after header changes)

   BUILD detects the TCP/IP stack (MultiNet if the MULTINET logical name is
   defined, otherwise UCX / TCP/IP Services) and the VMS version (before
   V7.0 the C RTL lacks directory functions, which VMSSHD then supplies).
   `@BUILD MULTINET` or `@BUILD UCX` forces the stack; `NOMACRO` uses the
   portable C multiply instead of MACRO-32.  The images go next to
   `BUILD.COM` (or to the directory given as the second parameter);
   objects go to `[.OBJ]`.  The two newest versions of each image are kept.

3. **Check the cryptography** (recommended on a new system or compiler):

       $ @SYS$SYSDEVICE:[VMSSH]BUILD TEST
       $ @SYS$SYSDEVICE:[VMSSH.TEST]RUN_TESTS

   This takes a while on a VAX (about 10-20 minutes) and must end with
   `RUN_TESTS: all tests passed`.

4. **Random seed:** copy 64 random bytes as 128 hex characters from a good
   source to `[VMSSH]RANDOM.SEED`, then
   `SET FILE/PROTECTION=(S:RWED,O,G,W) [VMSSH]RANDOM.SEED`.

5. **Directories and host keys:**

       $ @SYS$SYSDEVICE:[VMSSH.VMS]VMSSHD_DIRS
       $ @SYS$SYSDEVICE:[VMSSH.VMS]VMSSHD_KEYS     ! prints the host key fingerprints

6. **Configuration:** copy `[.VMS]VMSSHD.CONFIG_TEMPLATE` to
   `[VMSSH]VMSSHD.CONFIG` and
   `SET FILE/PROTECTION=(S:RWED,O:RWED,G,W) [VMSSH]VMSSHD.CONFIG`.

7. **System startup:** copy `[.VMS]VMSSHD_STARTUP.COM` to `SYS$STARTUP:`
   and add to `SYS$MANAGER:SYSTARTUP_VMS.COM`, after the TCP/IP stack has
   been started:

       $ IF F$SEARCH("SYS$STARTUP:VMSSHD_STARTUP.COM") .NES. "" THEN @SYS$STARTUP:VMSSHD_STARTUP START

8. **Port 22:** disable any other SSH server on the same port (for
   MultiNet: `MULTINET CONFIGURE/SERVERS`, `DISABLE SSH`).

9. **Privileges:** the daemon needs CMKRNL, DETACH, SYSPRV, WORLD and
   BYPASS (and, for a port below 1024 on UCX, the privilege UCX requires
   for that).  Run VMSSHD_STARTUP from SYSTEM, or from an account with
   these privileges enabled (`SET PROCESS/PRIVILEGE=...`).

## Operation

    $ @SYS$STARTUP:VMSSHD_STARTUP START       ! start the daemon
    $ @SYS$STARTUP:VMSSHD_STARTUP SHOW        ! daemon, connections, sessions
    $ @SYS$STARTUP:VMSSHD_STARTUP RESTART     ! after changing PORT or new images
    $ @SYS$STARTUP:VMSSHD_STARTUP STOP        ! open sessions carry on
    $ @SYS$STARTUP:VMSSHD_STARTUP STOP ALL    ! also ends all SSH sessions

All other configuration changes apply to the next connection without a
restart.  A configuration error is logged and new connections are refused
until it is fixed.

## Configuration (`VMSSHD.CONFIG`)

`KEYWORD = value`, one per line, `!` starts a comment.

| Keyword | Default | |
|---|---|---|
| `PORT` | 22 | TCP port (needs RESTART) |
| `AUTHORIZED_KEYS` | `SSH_AUTHORIZED_KEYS.TXT` | key file in each user's login directory |
| `PASSWORD_AUTHENTICATION` | YES | NO = only authorized keys |
| `DISABLE_USER` | SYSTEM | user refused (one line each, up to 50) |
| `MAX_SESSIONS` | 8 | concurrent connections (1-16) |
| `LOGIN_TIMEOUT` | `0 00:02:00` | delta time to complete the login, `0` = none |

## Users

- **Keys:** `SSH_AUTHORIZED_KEYS.TXT` in the login directory (UAF default
  device and directory), one `type base64 [comment]` line per key, as in
  OpenSSH.  Each key must be on a single line: an editor that wraps long
  lines breaks the key.  The file and the login directory must be owned by
  the user and not writable by GROUP or WORLD.
- Accounts that are DISUSERed or expired, or whose password has expired
  or is pre-expired, cannot log in.  Accounts with a secondary password
  cannot use password logins.
- Every login runs SYLOGIN.COM and the user's LOGIN.COM: mode INTERACTIVE
  for sessions, OTHER for commands.  For quiet commands end LOGIN.COM
  early:  `$ IF F$MODE() .NES. "INTERACTIVE" THEN EXIT`
- A command's exit status is 0 if its final `$STATUS` is a success, else 1.

## File transfer (sftp, scp)

`sftp user@host` and `scp` (OpenSSH 9.0 or later, which uses SFTP) work
as the logged-in user, so VMS file protection applies as for any login.
Paths are Unix style: the starting directory is the login directory, e.g.
`/dua0/smith`; other disks and directories as `/device/dir/sub/file`;
names are shown in lower case without version numbers.

- Downloads: text files of any record format arrive as normal lines;
  other files byte by byte.
- Uploads create STREAM_LF files (a new version if the file exists).
  Fine for text and data; VMS files that need a particular record format
  (executables, BACKUP savesets, FIX 512) must be converted afterwards,
  e.g. with SET FILE/ATTRIBUTE.
- File times and permissions sent by the client are not applied (new
  files get the user's default protection); files over 4 GB are refused.
- The legacy scp protocol (`scp -O`) is not supported.

## Logging

`[VMSSH]VMSSHD.LOG` (logical `VMSSHD_LOG` overrides): connections,
logins (accepted and refused, with the reason), sessions and their final
status.  `VMSSHD_DEBUG` = 0..4 sets the worker's verbosity (default 2).

## Origin

The SSH protocol code in `src/` is derived from TinySSH by Jan Mojzis,
<https://github.com/janmojzis/tinyssh>, commit
`57286003853100e94f398a85e602427995107cd4` (public domain, CC0).  The
cryptography, RSA and P-384 support, password authentication, SFTP server
and the VMS layer were written or rewritten for VMSSHD.
`test/kat_expected.txt` is the output of `test/kat.c` built against that
upstream commit.
