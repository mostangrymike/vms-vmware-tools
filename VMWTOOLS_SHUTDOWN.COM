$! VMWTOOLS_SHUTDOWN.COM - stop the VMWTOOLS daemon
$!
$! Finds every process named VMWTOOLS and stops it by PID.
$! Safe to run when the daemon is not running.
$ SET NOON
$ SET PROCESS/PRIVILEGES=ALL
$ CTX = ""
$ COUNT = 0
$ STOPPED = 0
$ LOOP:
$   COUNT = COUNT + 1
$   IF COUNT .GT. 1000 THEN GOTO DONE
$   PID = F$PID(CTX)
$   IF PID .EQS. "" THEN GOTO DONE
$   NAME = F$GETJPI(PID,"PRCNAM")
$   IF NAME .EQS. "VMWTOOLS"
$   THEN
$      WRITE SYS$OUTPUT "Stopping VMWTOOLS process ", PID
$      STOP/ID='PID'
$      STOPPED = STOPPED + 1
$   ENDIF
$   GOTO LOOP
$ DONE:
$ IF STOPPED .EQ. 0
$ THEN
$    WRITE SYS$OUTPUT "VMWTOOLS daemon not running"
$ ELSE
$    WRITE SYS$OUTPUT "VMWTOOLS stopped (", STOPPED, " process(es))"
$ ENDIF
$ EXIT 1
