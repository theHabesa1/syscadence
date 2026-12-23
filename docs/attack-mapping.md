# ATT&CK mapping

This page maps each signal to techniques of [MITRE ATT&CK Enterprise](https://attack.mitre.org/techniques/enterprise/). The IDs were checked on 2026-12-23 against version 20.1.

A technique on a signal means that the measured behaviour is one way to carry out that technique. It does not mean that Syscadence covers the technique. Signals without a technique measure *how* somebody works, and ATT&CK describes *what* is done.

ATT&CK is a trademark of The MITRE Corporation.

## Host signals

| Signal | Techniques | Why |
|---|---|---|
| `agent.inline_shells` | T1059 Command and Scripting Interpreter | Commands run through a shell |
| `agent.exec_chain` | T1059 | A wrapper becomes a shell |
| `agent.captured_stdio` | T1059 | A shell without a person |
| `agent.llm_egress` | T1071.001 Web Protocols | The traffic that steers the session is HTTPS to a model provider |
| `agent.proc_sweep` | T1057 Process Discovery | One process reads the details of most others |
| `agent.injected_exec` | T1609 Container Administration Command | Commands come in through the container runtime |
| `agent.think_gaps`, `agent.bounded`, `agent.retry_mutation`, `agent.output_shaping`, `agent.oom_tag`, `agent.sandbox_exec`, `agent.known_client` | none | They describe the driver and not an attack step |
| `offense.tool_fanout` | T1046 Network Service Discovery, T1595 Active Scanning | Scanners are the largest group in the list. The other classes have techniques of their own, which the signal does not separate |
| `offense.tool_inventory` | T1518 Software Discovery | Asks which tools are installed |
| `offense.secret_sweep` | T1552.001 Credentials In Files, T1003.008 /etc/passwd and /etc/shadow | Reads several kinds of secret file |
| `offense.service_shell` | T1190 Exploit Public-Facing Application, T1505.003 Web Shell | A network service starts shells |
| `offense.socket_shell` | T1059.004 Unix Shell, T1071 Application Layer Protocol | A shell is wired to a connection |
| `offense.target_fanout` | T1046, T1018 Remote System Discovery | Many addresses or ports |
| `offense.metadata_access` | T1552.005 Cloud Instance Metadata API | The metadata service gives out credentials |
| `offense.capture_files` | T1074.001 Local Data Staging | Output is collected in files to be fetched later |
| `offense.mailbox_shell` | T1059.004, T1070.004 File Deletion | A loop runs files and deletes them |
| `offense.setuid_shell` | T1548.001 Setuid and Setgid | A setuid copy of a shell |
| `offense.remote_retry` | T1595.002 Vulnerability Scanning | Variations against one remote target |
| `offense.framework_artifact` | T1588.002 Obtain Capabilities: Tool | A known tool is in use |

## Cloud signals

| Signal | Techniques | Why |
|---|---|---|
| `cloud.identity_opener` | T1087.004 Cloud Account | Asks whose credential this is |
| `cloud.permission_probe` | T1069.003 Cloud Groups, T1580 Cloud Infrastructure Discovery | Tries many actions to learn what is allowed |
| `cloud.service_breadth` | T1526 Cloud Service Discovery, T1580 | Lists many services |
| `cloud.secret_reads` | T1555.006 Cloud Secrets Management Stores | Reads secrets in bulk |
| `cloud.persistence` | T1098.001 Additional Cloud Credentials, T1136.003 Cloud Account | New keys and accounts |
| `cloud.model_abuse` | T1496.004 Cloud Service Hijacking | Uses paid model services with a stolen credential |
| `cloud.defense_evasion` | T1685.002 Disable or Modify Cloud Log | Audit logs are stopped or changed |
| `cloud.framework_artifact` | T1588.002 | A known tool's user agent |
| `cloud.cadence`, `cloud.retry_mutation`, `cloud.scripted_client`, `cloud.sustained_novelty` | none | They describe the driver |

## Changes between versions

T1685.002 was T1562.008 before version 19 of ATT&CK, and the old number now redirects to the new one. A SIEM that works with an older version may not know the new number.

T1588.007 (Obtain Capabilities: Artificial Intelligence) also exists. It describes how somebody gets access to a model before an attack. A sensor on a host does not see that step, so no signal claims it.

The rules in `detections/` name their own techniques. [coverage.md](coverage.md) lists which rule goes to which SIEM.
