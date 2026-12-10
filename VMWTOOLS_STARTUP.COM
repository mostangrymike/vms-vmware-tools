$! VMWTOOLS_STARTUP.COM - start the VMWTOOLS daemon (detached)
$!
$! Run from a privileged account or after SET PROCESS/PRIVILEGES=ALL.
$! Time sync ($SETIME) requires OPER privilege; heartbeat, TCLO,
$! and guestinfo work without it.
$!
$! Configuration lives in settings files (SYS$LOGIN:VMWTOOLS.DAT
$! layered under this directory's VMWTOOLS.DAT); see README.MD.
$! Process logicals VMWTOOLS_* still override per session.
$ SET PROCESS/PRIVILEGES=ALL
$ SAVED_DEFAULT = F$ENVIRONMENT("DEFAULT")
$ PROCEDURE = F$ENVIRONMENT("PROCEDURE")
$ PROJECT_DIR = F$PARSE(PROCEDURE,,,"DEVICE") + -
                F$PARSE(PROCEDURE,,,"DIRECTORY")
$ SET DEFAULT 'PROJECT_DIR'
$ RUN/DETACH/PROCESS_NAME="VMWTOOLS"/OUTPUT=VMWTOOLS.LOG -
    [.BUILD]VMWTOOLS.EXE
$ WRITE SYS$OUTPUT "VMWTOOLS daemon started (process VMWTOOLS, VMWTOOLS.LOG)"
$ SET DEFAULT 'SAVED_DEFAULT'
$ EXIT 1
