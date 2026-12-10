# VMWTOOLS for OpenVMS (VMware Tools lite)

Minimal VMware Tools equivalent for OpenVMS x86-64 guests running on
VMware (ESXi, Workstation, Fusion). Talks to the hypervisor over the
VMware backdoor I/O ports (0x5658 low-bandwidth, 0x5659
high-bandwidth) using hand-encoded machine-code blobs executed from
`mmap`'d memory — no assembler module, no privileged image install.

Protocol constants and message framing follow VMware open-vm-tools
(`lib/backdoor`, `lib/message`, `lib/rpcin`, `lib/rpcout`,
`lib/include/backdoor_def.h`) under the LGPL; this is an independent
implementation of the subset below.

## Features

- Backdoor version check at startup (fails cleanly on non-VMware hosts).
- Host-to-guest polling (heartbeat): receives TCLO messages every
  `VMWTOOLS_HEARTBEAT` seconds (default 5) and replies to each
  (`reset` handshake acked with `1`, ping-like polls answered empty,
  like vmtoolsd RpcIn). Unsolicited empty sends make this host
  reply `reset` on every cycle, so the daemon stays receive-driven.
  A `shutdown...` message is answered and optionally runs the DCL
  command in logical `VMWTOOLS_SHUTDOWN` (unset = log only, default).
- Guest info via RPCI every `VMWTOOLS_INFO` seconds (default 300):
  `info-set guestinfo.ip`, legacy `SetGuestInfo` codes for DNS name
  (1), OS name full (5), OS name (6).
- Time sync every `VMWTOOLS_TIMESYNC` seconds (default 60, 0=off):
  GETTIMEFULL host time vs local clock; drift over 2s sets the VMS
  clock with `$SETIME` (requires OPER privilege).

Full message layer implemented: OPEN/SENDSIZE/SENDPAYLOAD (LB loop
and HB `rep outsb` paths), RECVSIZE/RECVPAYLOAD (LB and HB
`rep insb`), RECVSTATUS confirm, CLOSE, cookie channels with
fallback to cookie-less open, checkpoint (CPT) retry.

## Build

```text
$ @BUILD
```

Compiles `VMWTOOLS.C`, links `[.BUILD]VMWTOOLS.EXE`, and runs a
one-pass self-test (`VMWTOOLS_ONCE=1`, clock not set) checking for
`ONCE pass done` in the output.

## Run

Foreground (logging to terminal):

```text
$ DEFINE VMWTOOLS_ONCE 1
$ RUN [.BUILD]VMWTOOLS.EXE
```

Detached daemon (recommended):

```text
$ @VMWTOOLS_STARTUP.COM
```

Starts a detached process named `VMWTOOLS` logging to
`VMWTOOLS.LOG` (startup prints the created PID). Stop it with:

```text
$ @VMWTOOLS_SHUTDOWN.COM
```

The shutdown procedure finds every process named `VMWTOOLS` and
stops it by PID; it is safe to run when the daemon is not running.

Configuration lives in settings files, layered user then project
(project wins on conflict):

```text
SYS$LOGIN:VMWTOOLS.DAT   user settings
VMWTOOLS.DAT             project settings (current directory)
```

Keys are `key=value` lines (`#` comments allowed):

| Key | Meaning | Default |
| --- | --- | --- |
| `HEARTBEAT` | TCLO poll interval, seconds | 5 |
| `INFO` | guestinfo update interval, seconds | 300 |
| `TIMESYNC` | time-sync check interval, seconds (0=off) | 60 |
| `ONCE` | 1 = single pass then exit | 0 |
| `SETTIME` | 1 = allow clock set in ONCE mode | 0 |
| `SHUTDOWN` | DCL command on host shutdown message | (empty = log only) |
| `DEBUG` | 1 = verbose backdoor tracing to stderr | 0 |
| `HOSTNAME` | override guestinfo hostname (empty = node name) | (empty) |

Process logicals `VMWTOOLS_HEARTBEAT`, `VMWTOOLS_INFO`,
`VMWTOOLS_TIMESYNC`, `VMWTOOLS_ONCE`, `VMWTOOLS_SETTIME`,
`VMWTOOLS_SHUTDOWN`, `VMWTOOLS_DEBUG`, `VMWTOOLS_HOSTNAME` still
override both files for per-session experiments. Invalid lines are
ignored with a one-line `VMWTOOLS-W-CONFIG` diagnostic at startup.

## Limits

- No memory ballooning, SVGA graphics, VMXNET3 driver work,
  clipboard/drag-and-drop, or VMCI — backdoor I/O port only.
- Host shutdown handling is log-only unless `SHUTDOWN` in the
  settings file names an explicit DCL command.
- Time sync sets the system clock on drift >2s when OPER privilege
  is held; otherwise it only logs the delta.

## License

MIT (same as ovms-agent). Protocol reference code in open-vm-tools
is LGPL; this implementation is original code written against the
documented wire constants.
