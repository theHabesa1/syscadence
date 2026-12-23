# Syscadence on AWS

This folder finds sessions on stolen cloud credentials that an AI agent drives.
It reads CloudTrail events. It needs no agent on any host.

Nothing here has been deployed to a real account yet. The function was tested
against a small imitation of the AWS services. The templates were checked for
syntax, references and permissions. Try them in a test account first.

| Path | Content |
|---|---|
| `template.yaml` | The stack: EventBridge, SQS, Lambda, DynamoDB, SNS, alarms |
| `forwarder.yaml` | Sends events from other Regions to the stack |
| `correlator/` | Source of the Lambda function |
| `logs-insights/` | Hunting queries that need no stack |

Rules for single events are in `detections/cloud_aws`. Their generated forms are
in `compiled/`.

## How it works

1. A trail records management calls. EventBridge gets them on the default bus.
2. A rule sends every call that no AWS service made to an SQS queue.
3. The function writes each call to DynamoDB. The item key is the credential, the
   time and the event id, so a message that arrives twice is stored once.
4. The function reads the last 30 minutes of the credential and runs the same
   engine as the `syscadence` program.
5. A new or worse verdict goes to Security Hub and to an SNS topic.

The rule does not select single calls. The engine measures pauses between calls and
the share of refused calls. An earlier version sent only listings, refused calls
and sensitive calls. In the tests it reported slow posture scanners as attacks.

## Before you start

You need a trail with these settings:

- It is logging.
- It records **management events**, both **read and write**.
- It is a multi-Region trail, or there is one trail in each Region that you use.
- "Exclude AWS KMS events" is off if you want to see calls to KMS.

Model calls through `bedrock-mantle.amazonaws.com` are data events. The trail must
select them, or the engine does not see them. `InvokeModel` and `Converse` are
management events and need no extra setting.

You also need:

- Go 1.25 to build the function.
- An S3 bucket in the Region of the stack.
- Security Hub in that Region, or the parameter `SecurityHub=false`. If Security Hub
  is off and the parameter is on, verdicts wait and messages fail.

## Deploy

Build the function. The program must be named `bootstrap`.

```sh
cd deploy/aws/correlator
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bootstrap .
zip correlator.zip bootstrap
```

On Windows, use the `build-lambda-zip` tool of AWS to make the archive. Other tools
can lose the permission to execute the file.

Upload it and create the stack:

```sh
aws s3 cp correlator.zip s3://YOUR-BUCKET/syscadence/correlator-1.zip
aws cloudformation deploy \
  --stack-name syscadence \
  --template-file ../template.yaml \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
    CodeBucket=YOUR-BUCKET \
    CodeKey=syscadence/correlator-1.zip \
    AlertEmail=security@example.com
```

Confirm the two subscriptions in the mailbox. Without that, no message arrives.

For an update, upload the archive under a new key and change `CodeKey`.
CloudFormation does not notice new content under an old key.

### Check that it works

1. Run `aws sts get-caller-identity`.
2. Wait some minutes. CloudTrail does not deliver at once.
3. Count the stored items:

```sh
aws dynamodb scan --select COUNT --table-name "$(aws cloudformation describe-stack-resource \
  --stack-name syscadence --logical-resource-id Sessions \
  --query StackResourceDetail.PhysicalResourceId --output text)"
```

If the count stays at zero, look at the trail settings first, then at the metric
`TriggeredRules` of the rule, then at the function log.

## Parameters

| Name | Default | Meaning |
|---|---|---|
| `CodeBucket`, `CodeKey` | | Where the archive is |
| `AlertEmail` | none | Gets verdicts and health messages |
| `NotifyFrom` | `medium` | Least severity for the SNS topic. Security Hub gets all verdicts |
| `SecurityHub` | `true` | Send findings to Security Hub |
| `CloudConfig` | none | Settings of the engine as YAML on one line |
| `ExcludeRoles` | none | Role ARNs whose calls are not sent at all. Separate them with commas, without spaces |
| `TopicKeyArn` | none | KMS key for the findings topic |

If you set `TopicKeyArn`, use a customer managed key. The key policy must allow the
function role to use it.

### Known scanners

A posture scanner lists many services and is often refused. Exempt it from these two
signals only:

```yaml
{allow_principals: [{pattern: 'arn:aws:sts::111122223333:assumed-role/Posture/.*', reason: posture scanner, signals: [cloud.service_breadth, cloud.permission_probe]}]}
```

The pattern must match the whole principal. Without `signals` the principal raises no
verdict at all. Then you also miss the theft of its credential.

`ExcludeRoles` has the same blind spot. Use it only to save cost for a role that makes
very many calls. The list counts towards the limit of 2,048 characters for an event
pattern.

## More than one Region

CloudTrail events reach EventBridge in the Region of the call. Calls to IAM and to the
global STS endpoint appear in `us-east-1`. An intruder often uses several Regions.

Choose one home Region for `template.yaml`. Deploy `forwarder.yaml` in every other
Region where the account can be used. Include `us-east-1` if it is not the home Region:

```sh
aws cloudformation deploy --region us-east-1 \
  --stack-name syscadence-forwarder --template-file forwarder.yaml \
  --capabilities CAPABILITY_IAM --parameter-overrides HomeRegion=eu-west-1
```

A forwarder in the home Region would send events in a loop. The template creates
nothing there, and the deployment fails.

Regions without a forwarder are not watched. Block unused Regions with a service
control policy.

## More than one account

Deploy the stack in each account. With the default product, Security Hub accepts
findings only for the account that sends them. Use the Security Hub administrator
account to see all of them together.

## Delivery

- A verdict is stored before it is sent. If a receiver is down, the verdict waits and
  is sent with the next message of the same credential.
- One function at a time sends for a credential. A message that arrives twice causes
  no second finding.
- A verdict can arrive twice at SNS if the function is stopped after sending and before
  it has noted that. The id and the revision are then equal.
- A later revision updates the same finding in Security Hub.
- After five failed tries a message goes to the dead-letter queue, and an alarm fires.
  Move the messages back when the cause is repaired. This is safe to repeat.

## What is stored

DynamoDB holds the time, principal, access key id, source address, user agent, service,
action, error code, event id and one resource name of each call. It does not hold other
request parameters or answers. Items expire after the window plus one hour. DynamoDB may
take some days to delete them. The function reads only the window before the newest call
of a message, whatever is still in the table.

The function log holds verdict ids, classes and scores. It holds no principals.

## Who watches the detector

An intruder with administrator rights can switch this off. The stack sends a message to
the health topic when somebody

- stops, deletes or changes a trail,
- changes or deletes the rule or its targets,
- changes or deletes the function.

Alarms cover the dead-letter queue, the age of the queue, function errors and events that
EventBridge cannot deliver. Deleting the health topic itself is not covered. Send the
CloudTrail logs to another account as well.

## Cost

No cost was measured. These parts grow with the number of management calls:

- **SQS and Lambda**: one message per call, up to 100 messages per run.
- **DynamoDB writes**: one per call.
- **DynamoDB reads**: each run reads the whole window of every credential in the batch.
  A credential with many calls is the expensive case. At most the newest 2,000 calls are
  read. The setting `max_events` in `CloudConfig` lowers this.
- **EventBridge**: check the current price for CloudTrail events, and for events that
  cross Regions.
- **CloudWatch**: five alarms, one custom metric and the log.

The first copy of management events in a trail and further copies are priced differently.
Do not create a second trail for this stack if one exists.

A full exemption in `allow_principals` saves DynamoDB and engine time. `ExcludeRoles`
saves the rest too.

## Hunting without the stack

The files in `logs-insights/` run in CloudWatch Logs Insights. They need a trail that
writes to CloudWatch Logs. Select its log group, paste a file and choose a time range.
They were written from the documentation and have not been run.

They group calls into fixed time slots. A session that crosses a slot border counts as
two. They cannot see pauses, so they do not tell an agent from a script.

## Limits

- The thresholds were set with synthetic sessions. Expect to tune them.
- CloudTrail times have a resolution of one second. Fast sessions show little rhythm.
- A person who types AWS CLI commands can look like an agent.
- `AssumeRole` gives a new credential, and with it a new session.
- The user agent is chosen by the client. It is only a weak signal here.
- Data events, for example S3 object reads, are seen only if the trail selects them.

## Remove

```sh
aws cloudformation delete-stack --region us-east-1 --stack-name syscadence-forwarder
aws cloudformation delete-stack --stack-name syscadence
aws s3 rm s3://YOUR-BUCKET/syscadence/correlator-1.zip
```

This deletes the queues, the table, the topics and the log. You may get a last health
message, because the stack deletes its own rule. Findings in Security Hub stay until
Security Hub removes them. The trail is not touched.
