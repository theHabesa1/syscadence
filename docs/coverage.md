| Source | Rule | Severity | rapid7 | sentinel | secops | gcp | sigma |
|---|---|---|---|---|---|---|---|
| cloud_aws | AWS audit or threat detection switched off | high | yes | yes | yes | no | yes |
| cloud_aws | One AWS credential lists eight kinds of resource | medium | yes | yes | yes | no | yes |
| cloud_aws | One AWS credential explores and uses Bedrock models | medium | yes | yes | yes | no | yes |
| cloud_aws | One AWS credential is refused for eight different actions | medium | yes | yes | yes | no | yes |
| cloud_aws | One AWS credential reads secrets in a burst | medium | yes | yes | yes | no | yes |
| cloud_aws | New long-lived service credential for an IAM user | medium | yes | yes | yes | no | yes |
| cloud_aws | One AWS credential creates several ways to log in | high | yes | yes | yes | no | yes |
| cloud_gcp | One Google Cloud identity maps access and secrets | medium | yes | yes | yes | yes | yes |
| cloud_gcp | Service account creates a service account key | medium | yes | yes | yes | yes | yes |
| cloud_gcp | Google Cloud log routing or storage removed | medium | yes | yes | yes | yes | yes |
| cloud_gcp | One Google Cloud identity is refused for eight different methods | medium | yes | yes | yes | yes | yes |
| cloud_gcp | One Google Cloud identity reads secrets in a burst | medium | yes | yes | yes | yes | yes |
| cloud_gcp | One Google Cloud identity mints many tokens | low | yes | yes | yes | yes | yes |
| dns | Interactsh label below any domain | medium | yes | yes | yes | no | yes |
| process | Strix agent id in front of a shell | medium | yes | yes | yes | no | yes |
| process | Each shell command writes to its own random file | medium | yes | yes | yes | no | yes |
| process | Landlock wrapper starts a one-shot shell | medium | yes | yes | yes | no | yes |
| process | Service runs ten different shell commands | high | yes | yes | yes | no | yes |
| process | Service starts a shell that shapes its output for a reader | high | yes | yes | yes | no | yes |
| process | Shell copied or changed to run as its owner | high | yes | yes | yes | no | yes |
| process | Shell tags itself through oom_score_adj and runs another shell | medium | yes | yes | yes | no | yes |
| process | Shell runs a series of text files | high | yes | yes | yes | no | yes |
| process | Five different attack tools on one host | medium | yes | yes | yes | no | yes |
| process | One command checks for many attack tools | medium | yes | yes | yes | no | yes |
| process | Burst of program lookups with which | medium | yes | yes | yes | no | yes |
| process | Attack tools run in one-shot shells with shortened output | medium | yes | yes | yes | no | yes |
| process | Watchdog restarts a shell script with setsid | medium | yes | yes | yes | no | yes |
| verdict | AI agent drives a shell on a server | medium | yes | yes | yes | yes | yes |
| verdict | Agentic attack verdict | high | yes | yes | yes | yes | yes |
| verdict | Agentic attack verdict, critical | critical | yes | yes | yes | yes | yes |
| verdict | Offensive activity verdict without agent evidence | medium | yes | yes | yes | yes | yes |
| web | HEAD probes for login, signup, app and docs | low | yes | yes | yes | no | yes |
| web | Callback token of an attack agent in a web request | medium | yes | yes | yes | no | yes |
| web | One client fetches many text files with random names | high | yes | yes | yes | no | yes |

Rules that a target does not get:

- AWS audit or threat detection switched off, gcp: Cloud Logging has no common format for cloud_aws logs; send Syscadence verdicts there instead
- One AWS credential lists eight kinds of resource, gcp: Cloud Logging has no common format for cloud_aws logs; send Syscadence verdicts there instead
- One AWS credential explores and uses Bedrock models, gcp: Cloud Logging has no common format for cloud_aws logs; send Syscadence verdicts there instead
- One AWS credential is refused for eight different actions, gcp: Cloud Logging has no common format for cloud_aws logs; send Syscadence verdicts there instead
- One AWS credential reads secrets in a burst, gcp: Cloud Logging has no common format for cloud_aws logs; send Syscadence verdicts there instead
- New long-lived service credential for an IAM user, gcp: Cloud Logging has no common format for cloud_aws logs; send Syscadence verdicts there instead
- One AWS credential creates several ways to log in, gcp: Cloud Logging has no common format for cloud_aws logs; send Syscadence verdicts there instead
- Interactsh label below any domain, gcp: Cloud Logging has no common format for dns logs; send Syscadence verdicts there instead
- Strix agent id in front of a shell, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Each shell command writes to its own random file, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Landlock wrapper starts a one-shot shell, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Service runs ten different shell commands, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Service starts a shell that shapes its output for a reader, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Shell copied or changed to run as its owner, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Shell tags itself through oom_score_adj and runs another shell, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Shell runs a series of text files, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Five different attack tools on one host, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- One command checks for many attack tools, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Burst of program lookups with which, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Attack tools run in one-shot shells with shortened output, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- Watchdog restarts a shell script with setsid, gcp: Cloud Logging has no common format for process logs; send Syscadence verdicts there instead
- HEAD probes for login, signup, app and docs, gcp: Cloud Logging has no common format for web logs; send Syscadence verdicts there instead
- Callback token of an attack agent in a web request, gcp: Cloud Logging has no common format for web logs; send Syscadence verdicts there instead
- One client fetches many text files with random names, gcp: Cloud Logging has no common format for web logs; send Syscadence verdicts there instead
