package cloud

import (
	"strings"

	"github.com/theHabesa1/syscadence/internal/event"
)

// trait is what one API action tells about the caller's goal.
type trait uint16

const (
	isIdentity      trait = 1 << iota // asks who or where the credential is
	isListing                         // lists resources
	isSecretList                      // lists secrets
	isSecretRead                      // reads a secret value
	isBulkRead                        // reads several secrets with one call
	isCredential                      // creates a key, password or login
	isGrant                           // creates a person's account or gives it rights
	isRoleGrant                       // creates a role or gives it rights
	isModelDiscover                   // finds out which models can be used
	isModelInvoke                     // runs a model
	isBlinding                        // removes an audit source or a detector
	isDimming                         // changes one; often routine
)

// actionTraits holds the actions that matter by name. The key is
// "service:Action" in the normalised form that normalise returns.
//
// AWS names follow the service API references. Google names follow the audit
// logging page of each product; the comments name what those pages leave open.
var actionTraits = map[string]trait{
	// Identity.
	"sts:GetCallerIdentity": isIdentity,
	// Google has no direct equivalent in its audit logs. Looking up the
	// projects a credential can see answers the same question.
	"cloudresourcemanager:projects.list":   isIdentity | isListing,
	"cloudresourcemanager:projects.search": isIdentity | isListing,
	"iam:TestIAMPermissions":               isIdentity,

	// Secrets.
	"secretsmanager:ListSecrets":         isSecretList | isListing,
	"secretsmanager:GetSecretValue":      isSecretRead,
	"secretsmanager:BatchGetSecretValue": isSecretRead | isBulkRead,
	"ssm:DescribeParameters":             isSecretList | isListing,
	"ssm:GetParameter":                   isSecretRead,
	"ssm:GetParameters":                  isSecretRead | isBulkRead,
	"ssm:GetParametersByPath":            isSecretRead | isBulkRead,
	"ssm:GetParameterHistory":            isSecretRead,
	"secretmanager:ListSecrets":          isSecretList | isListing,
	"secretmanager:AccessSecretVersion":  isSecretRead,

	// Persistence.
	"iam:CreateAccessKey":                        isCredential,
	"iam:CreateLoginProfile":                     isCredential,
	"iam:UpdateLoginProfile":                     isCredential,
	"iam:CreateServiceSpecificCredential":        isCredential,
	"iam:CreateServiceAccountKey":                isCredential,
	"iam:UploadServiceAccountKey":                isCredential,
	"iam:CreateUser":                             isGrant,
	"iam:AttachUserPolicy":                       isGrant,
	"iam:PutUserPolicy":                          isGrant,
	"iam:AttachGroupPolicy":                      isGrant,
	"iam:PutGroupPolicy":                         isGrant,
	"iam:AddUserToGroup":                         isGrant,
	"iam:CreateServiceAccount":                   isGrant,
	"iam:CreateRole":                             isRoleGrant,
	"iam:AttachRolePolicy":                       isRoleGrant,
	"iam:PutRolePolicy":                          isRoleGrant,
	"iam:UpdateAssumeRolePolicy":                 isRoleGrant,
	"iam:CreatePolicyVersion":                    isRoleGrant,
	"iam:SetIAMPolicy":                           isRoleGrant,
	"cloudresourcemanager:projects.setIamPolicy": isRoleGrant,

	// Models. The Bedrock names are the same on the bedrock and bedrock-mantle
	// endpoints; CreateInference exists on bedrock-mantle only.
	"bedrock:ListFoundationModels":               isModelDiscover | isListing,
	"bedrock:GetFoundationModel":                 isModelDiscover,
	"bedrock:GetFoundationModelAvailability":     isModelDiscover,
	"bedrock:ListInferenceProfiles":              isModelDiscover | isListing,
	"bedrock:ListCustomModels":                   isModelDiscover | isListing,
	"bedrock:ListModels":                         isModelDiscover | isListing,
	"bedrock:GetModel":                           isModelDiscover,
	"bedrock:PutFoundationModelEntitlement":      isModelDiscover,
	"bedrock:PutUseCaseForModelAccess":           isModelDiscover,
	"bedrock:CreateFoundationModelAgreement":     isModelDiscover,
	"bedrock:InvokeModel":                        isModelInvoke,
	"bedrock:InvokeModelWithResponseStream":      isModelInvoke,
	"bedrock:InvokeModelWithBidirectionalStream": isModelInvoke,
	"bedrock:Converse":                           isModelInvoke,
	"bedrock:ConverseStream":                     isModelInvoke,
	"bedrock:CreateInference":                    isModelInvoke,
	"aiplatform:endpoints.list":                  isModelDiscover | isListing,
	"aiplatform:models.list":                     isModelDiscover | isListing,

	// Audit sources and detectors.
	"cloudtrail:StopLogging":                            isBlinding,
	"cloudtrail:DeleteTrail":                            isBlinding,
	"cloudtrail:UpdateTrail":                            isDimming,
	"cloudtrail:PutEventSelectors":                      isDimming,
	"cloudtrail:DeleteEventDataStore":                   isBlinding,
	"guardduty:DeleteDetector":                          isBlinding,
	"guardduty:UpdateDetector":                          isDimming,
	"guardduty:CreateFilter":                            isDimming,
	"guardduty:DisassociateFromMasterAccount":           isBlinding,
	"guardduty:DisassociateFromAdministratorAccount":    isBlinding,
	"guardduty:DisassociateMembers":                     isBlinding,
	"guardduty:DeleteMembers":                           isBlinding,
	"guardduty:StopMonitoringMembers":                   isBlinding,
	"config:StopConfigurationRecorder":                  isBlinding,
	"config:DeleteConfigurationRecorder":                isBlinding,
	"config:DeleteDeliveryChannel":                      isBlinding,
	"securityhub:DisableSecurityHub":                    isBlinding,
	"macie2:DisableMacie":                               isBlinding,
	"access-analyzer:DeleteAnalyzer":                    isBlinding,
	"ec2:DeleteFlowLogs":                                isBlinding,
	"bedrock:DeleteModelInvocationLoggingConfiguration": isBlinding,
	"logs:DeleteLogGroup":                               isDimming,
	"logs:DeleteLogStream":                              isDimming,
	"events:DisableRule":                                isDimming,
	"events:DeleteRule":                                 isDimming,
	"monitoring:DeleteAlarms":                           isDimming,
	"monitoring:DisableAlarmActions":                    isDimming,
	"logging:DeleteSink":                                isBlinding,
	"logging:UpdateSink":                                isDimming,
	"logging:CreateExclusion":                           isDimming,
	"logging:UpdateExclusion":                           isDimming,
	"logging:DeleteBucket":                              isBlinding,
	"logging:UpdateBucket":                              isDimming,
	"logging:DeleteLog":                                 isBlinding,
}

// listingGets are the AWS "Get" actions that return a whole collection.
var listingGets = map[string]bool{
	"apigateway:GetRestApis":             true,
	"apigateway:GetApiKeys":              true,
	"apigatewayv2:GetApis":               true,
	"iam:GetAccountAuthorizationDetails": true,
	"tagging:GetResources":               true,
}

// normalise returns the short service name, the short action name and the
// traits of a call.
func normalise(c *event.Cloud) (service, action string, tr trait) {
	service = strings.ToLower(c.Service)
	if c.Provider == "gcp" {
		service = strings.TrimSuffix(service, ".googleapis.com")
		action = gcpAction(service, c.Action)
	} else {
		service, _, _ = strings.Cut(service, ".")
		if service == "bedrock-mantle" || service == "bedrock-runtime" {
			service = "bedrock"
		}
		action = awsAction(c.Action)
	}
	key := service + ":" + action
	tr = actionTraits[key]
	if isListingVerb(c.Provider, action) || listingGets[key] {
		tr |= isListing
	}
	if c.Provider == "gcp" && service == "aiplatform" && gcpInvokes(action) {
		tr |= isModelInvoke
	}
	return service, action, tr
}

// awsAction removes the API version that some services append, as in
// ListFunctions20150331 or GetFunction20150331v2.
func awsAction(name string) string {
	base := name
	if i := strings.LastIndexByte(base, 'v'); i > 0 && i < len(base)-1 && digits(base[i+1:]) {
		if j := len(strings.TrimRight(base[:i], "0123456789")); i-j == 8 {
			return base[:j]
		}
	}
	if j := len(strings.TrimRight(base, "0123456789")); j > 0 && len(base)-j == 8 {
		return base[:j]
	}
	return name
}

func digits(s string) bool { return strings.Trim(s, "0123456789") == "" }

// gcpAction shortens a method name. Products write either
// "google.iam.admin.v1.CreateServiceAccountKey" or "storage.buckets.list". The
// second form keeps its resource, since "list" alone says nothing.
func gcpAction(service, name string) string {
	parts := strings.Split(name, ".")
	last := parts[len(parts)-1]
	if last == "" {
		return name
	}
	if last[0] >= 'A' && last[0] <= 'Z' {
		// IAM spells the same words GetIAMPolicy and other products SetIamPolicy.
		if service == "iam" {
			last = strings.Replace(last, "IamPolicy", "IAMPolicy", 1)
		}
		return strings.TrimSuffix(last, "Async")
	}
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "." + last
	}
	return last
}

func isListingVerb(provider, action string) bool {
	if provider == "gcp" {
		_, verb, dotted := strings.Cut(action, ".")
		if dotted {
			return verb == "list" || verb == "aggregatedList" || verb == "search"
		}
		return strings.HasPrefix(action, "List") || strings.HasPrefix(action, "Search")
	}
	return strings.HasPrefix(action, "List") || strings.HasPrefix(action, "Describe")
}

// gcpInvokes matches the prediction methods of Vertex AI, for example
// publishers.models.streamGenerateContent. The documentation gives the short
// form; whether the log holds a longer one was not confirmed, so the class name
// form is accepted too.
func gcpInvokes(action string) bool {
	_, verb, dotted := strings.Cut(action, ".")
	if !dotted {
		verb = action
	}
	verb = strings.ToLower(verb)
	return strings.HasSuffix(verb, "generatecontent") || strings.HasSuffix(verb, "predict") ||
		strings.HasSuffix(verb, "chatcompletions") || verb == "predictlongrunning"
}

// outcome is how the provider answered.
type outcome uint8

const (
	succeeded outcome = iota
	failed            // any other error
	denied            // no permission
	dryRun            // permission exists, nothing was done
)

// judgeError reads an error code. Services add prefixes ("Client.") and
// suffixes ("Exception"), so the code is searched for the words that matter.
func judgeError(code string) outcome {
	if code == "" {
		return succeeded
	}
	c := strings.ToLower(strings.ReplaceAll(code, "_", ""))
	switch {
	case strings.Contains(c, "dryrunoperation"):
		return dryRun
	case strings.Contains(c, "accessdenied"), strings.Contains(c, "permissiondenied"),
		strings.Contains(c, "unauthorized"), strings.Contains(c, "notauthorized"),
		strings.Contains(c, "authorizationerror"), strings.Contains(c, "forbidden"):
		return denied
	}
	return failed
}
