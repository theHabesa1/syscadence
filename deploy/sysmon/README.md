# Sysmon

Two configurations: `syscadence-windows.xml` for Windows and `syscadence-linux.xml` for Sysmon for Linux 1.6.0. The decoder reads the event XML of both. It does not read the rendered text, which is translated on some systems.

## Windows

```powershell
sysmon64 -accepteula -i syscadence-windows.xml   # first install
sysmon64 -c syscadence-windows.xml               # Sysmon is already there
```

Loading replaces the active configuration. If you have one, copy the `RuleGroup` blocks into it.

Syscadence reads one event per line. This loop writes new events to a file. Run it in an elevated PowerShell, or as a scheduled task:

```powershell
$log = 'Microsoft-Windows-Sysmon/Operational'
$out = 'C:\ProgramData\Syscadence\sysmon.log'
New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
$last = 0
while ($true) {
  $new = @(Get-WinEvent -LogName $log -FilterXPath "*[System[EventRecordID > $last]]" -Oldest -ErrorAction SilentlyContinue)
  if ($new) {
    $new | ForEach-Object { $_.ToXml() -replace '\r?\n', '&#10;' } | Add-Content -Encoding utf8 $out
    $last = $new[-1].RecordId
  }
  Start-Sleep -Seconds 2
}
```

```powershell
syscadence run --input sysmon --file C:\ProgramData\Syscadence\sysmon.log
Get-Content -Wait C:\ProgramData\Syscadence\sysmon.log | syscadence run --input sysmon --file -
```

The first pass of the loop reads the whole log. The file holds command lines, and command lines can hold passwords, so limit who can read the folder. Nothing in the loop rotates the file.

## Linux

Install `sysmonforlinux` from packages.microsoft.com, then:

```sh
sudo sysmon -accepteula -i syscadence-linux.xml
```

Events go to syslog as XML. **Raise the message size limit first.** Most syslog servers cut messages between 1 and 8 KB, and the decoder rejects an event that was cut. With rsyslog, add this as the first line of `/etc/rsyslog.conf`:

```
global(maxMessageSize="64k")
```

and this as `/etc/rsyslog.d/10-sysmon.conf`, which gives Sysmon its own file:

```
if $programname == 'sysmon' then {
  action(type="omfile" file="/var/log/sysmon.log" fileCreateMode="0600")
  stop
}
```

```sh
sudo systemctl restart rsyslog
sudo syscadence run --input sysmon --file /var/log/sysmon.log
sudo tail -F /var/log/sysmon.log | syscadence run --input sysmon --file -
```

## Configuration file

```yaml
sources:
  - {type: sysmon, file: /var/log/sysmon.log}
```

Lines without a Sysmon event are skipped, so `/var/log/syslog` works as well.

## Known blind spots

Both systems:

- **Standard streams, terminals, containers.** Not in the events. `agent.captured_stdio`, `offense.socket_shell` and `agent.injected_exec` do not fire.
- **Exit codes.** Not in the events. Every exit looks like a success, so signals that need a failed command or a timeout do not see it.
- **Reads of files.** There is no such event. `offense.secret_sweep` works only from command lines.
- **Failed connections** may be missing.

Windows:

- Connections are recorded for a list of programs. A tool with another name is not on it.
- Lookups are recorded for model APIs only.

Linux:

- Arguments are joined with spaces. An argument that held a space is split. The text after the `-c` of a shell stays in one piece.
- There are no events for DNS, kill, setuid files, Landlock or `oom_score_adj`.
- Deleted files are not collected. Sysmon for Linux has an event for them, but we did not confirm whether it also keeps a copy of each file.
- The parent ID can be that of a thread. When it is, the process has no parent in the tree. Programs such as Node start children from threads.
- Each `execve` gives a process a new GUID. The decoder joins them by PID and start time.

## What was checked

Field names come from the Sysmon manifest and the Linux source. The decoder is tested with synthetic events. A test checks that both configurations are valid XML and use field names, folders and domains that Syscadence knows. Neither configuration was loaded into Sysmon, and the rsyslog lines were not run.
