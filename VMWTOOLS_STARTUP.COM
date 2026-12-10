$! VMWTOOLS_STARTUP.COM - start the VMWTOOLS daemon (detached)
$!
$! Run from a privileged account or after SET PROCESS/PRIVILEGES=ALL.
$! Time sync ($SETIME) requires OPER privilege; heartbeat, TCLO,
$! and guestinfo work without it.
$!
$! Optional logicals (define before running this procedure):
$!   VMWTOOLS_HEARTBEAT   TCLO ping interval seconds (default 5)
$!   VMWTOOLS_INFO        guestinfo interval seconds (default 300)
$!   VMWTOOLS_TIMESYNC    time-sync check interval seconds (default 60)
$!   VMWTOOLS_SHUTDOWN    DCL command on host shutdown message
$!   VMWTOOLS_DEBUG       1 = verbose backdoor tracing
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
