# Privacy

Syscadence watches what people and programs do on a computer. That can be personal data. This page says what is collected, what leaves the machine, and what to settle before you use it. It is not legal advice.

## What the sensor sees

| Data | Kept where | Leaves the host? |
|---|---|---|
| Program starts with their command line, user, parent and container | Memory, for the length of the session window (45 minutes by default) | Only as evidence in a verdict |
| Paths of opened files on a watch list of secrets, and of new files in temporary and web directories | Memory | Only as evidence |
| Outgoing TCP connections: address and port | Memory | Only as evidence, and as a count |
| Names of model providers, matched by address | Memory | The provider's name, in a verdict |
| Environment: a short list of fixed marker names, such as `CLAUDECODE` | Memory | As a label |
| Cloud audit records: action, credential ID, address, user agent, result | Memory | Only as evidence |

It does **not** collect:

- the content of files or of network traffic, or what is typed or printed,
- prompts to an AI assistant or its answers,
- whole environments, request bodies or web pages that somebody visits.

Events themselves are not sent. One record is sent for each session that reaches a verdict. Ordinary sessions produce nothing. There is no telemetry to the authors of this project.

The kernel sensor looks up the addresses of the model providers in `internal/catalog/catalog.yaml` through the DNS server of the host. Your DNS logs will show these lookups.

If you use Tetragon, Falco, auditd or Sysmon as the source, **their** log files hold every command line in the clear. Protect them and delete them early. The redaction below does not apply to them.

## What a verdict contains

Host name, host ID, user name, the first process of the session, up to five short samples of evidence for each signal (which can hold addresses and file paths), and for cloud sessions the account, principal and credential ID. The credential ID is a name and not the secret.

User names, host names and addresses are usually personal data. In the European Union that means that the GDPR applies.

## Redaction and its limits

Command lines often hold passwords. Every text in a verdict goes through `internal/redact` first. It masks private keys, tokens with a known form, authorization headers, passwords in URLs, values next to names such as `password` or `token`, and the password options of common tools. It also removes control characters and shortens the text.

It is a safety net and not a guarantee:

- a password without a hint next to it looks like any other word,
- encoded text is not decoded,
- names, e-mail addresses and customer numbers in a command line are **not** masked.

Treat verdicts as confidential, and give access only to people who handle incidents.

## How long to keep it

- The engine forgets a session after its window.
- A spill file holds verdicts until the SIEM accepts them.
- The example for log rotation keeps verdicts for 14 days on the host. Change it to fit your rules.
- In the SIEM your own retention applies. Inventory records (`ai-agent-active`) rarely need to live as long as alerts. Consider a shorter time for them.

## Monitoring developers

A verdict of the class `ai-agent-active` says that an AI assistant runs commands on a computer. On a workstation this shows how a person works. That is sensitive, even when nobody plans to use it that way.

Before you use it on workstations:

1. **Say what it is for** and write it down: to detect attacks. Not to measure work, and not to find out who uses which assistant.
2. **Talk to the people concerned**, and to the works council or staff representatives if there are any. In many countries they have a say before such a system starts. In Germany, for example, technical systems that can monitor behaviour are subject to co-determination (§ 87 of the Betriebsverfassungsgesetz).
3. **Check whether an impact assessment is needed.** Systematic monitoring of employees is a common reason for one under Article 35 of the GDPR.
4. **Tell people** what is recorded, for how long, and who can see it.

Settings that reduce what you collect:

- `engine.report_agent_activity: false` turns the inventory records off. Alerts still work, because the agent score is still used inside them. On workstations this is a good default.
- `min_severity: medium` on a sink keeps inventory records on the host.
- Leave workstations out and use the sensor only on servers. An assistant on a production server is a different question from one on a developer's laptop.

Do not use the scores to judge a person. A high agent score means that the pattern looks like a machine. It says nothing about somebody's work.

## Imported indicators

The list from ThreatDefence contains addresses that were reported in attacks. An address can belong to a private person and can change hands. For this reason addresses expire, and a match alone never raises an alert.

## Issues and traces

Issues on GitHub are public. Replace names, addresses and account numbers before you paste a verdict or a trace. The issue forms remind you.
