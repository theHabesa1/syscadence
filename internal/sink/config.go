package sink

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Config describes one receiver. Type decides which of the other fields apply;
// a field that the type does not use is an error, because a setting that has no
// effect is usually a mistake.
//
// Secrets are given as the name of an environment variable, never as the value.
// The one exception is URL for rapid7 and webhook, which is a secret itself and
// can be given either way.
type Config struct {
	// Type is jsonl, rapid7, webhook, sentinel, secops, gcplogging, securityhub
	// or ocsf.
	Type string `yaml:"type"`
	// Name appears in logs and counters. The default is Type.
	Name string `yaml:"name"`

	// Delivery options, for every type. Zero means the default.

	// MinSeverity leaves out less severe verdicts. The default is informational
	// for jsonl and ocsf, and medium for everything that is paid by volume.
	MinSeverity verdict.Severity `yaml:"min_severity"`
	// SpillFile keeps verdicts on disk while the receiver is unavailable. It must
	// not be shared between sinks. Without it, waiting verdicts are in memory
	// only and are lost when the sensor stops.
	SpillFile     string        `yaml:"spill_file"`
	MaxSpillMB    int           `yaml:"max_spill_mb"`
	MaxPending    int           `yaml:"max_pending"`
	BatchSize     int           `yaml:"batch_size"`
	FlushInterval time.Duration `yaml:"flush_interval"`

	// File is where jsonl and ocsf write. Empty or "-" means standard output.
	File string `yaml:"file"`

	// URL or URLEnv is the address for rapid7 and webhook.
	URL    string `yaml:"url"`
	URLEnv string `yaml:"url_env"`
	// TokenEnv names the variable with the bearer token for webhook.
	TokenEnv string `yaml:"token_env"`

	// Endpoint is the logs ingestion endpoint of the data collection rule for
	// sentinel. For secops, gcplogging and securityhub it replaces the public
	// address, for example with a private endpoint.
	Endpoint string `yaml:"endpoint"`

	// Sentinel.
	DCRImmutableID string `yaml:"dcr_immutable_id"`
	Stream         string `yaml:"stream"`
	TenantID       string `yaml:"tenant_id"`
	// ClientID is the application for client credentials, or selects one of
	// several user-assigned identities together with ManagedIdentity.
	ClientID        string `yaml:"client_id"`
	ClientSecretEnv string `yaml:"client_secret_env"`
	ManagedIdentity bool   `yaml:"managed_identity"`
	// AuthorityURL and Audience are for clouds other than the public one.
	AuthorityURL string `yaml:"authority_url"`
	Audience     string `yaml:"audience"`

	// Google Cloud, for secops and gcplogging.
	Project  string `yaml:"project"`
	Location string `yaml:"location"` // secops: us, eu, europe-west2 ...
	Instance string `yaml:"instance"` // secops: the customer ID, a UUID
	// CredentialsFile is a service-account key file. Without it, the token comes
	// from the metadata server.
	CredentialsFile string `yaml:"credentials_file"`

	// AWS, for securityhub. Credentials come from the environment, the container
	// endpoint or instance metadata.
	Region  string `yaml:"region"`
	Account string `yaml:"account"`
}

// String names the sink only. The URL can be a secret, so a Config must not show
// it when it is printed.
func (c Config) String() string { return "sink " + c.label() }

// GoString does the same for %#v.
func (c Config) GoString() string { return c.String() }

// commonFields apply to every type.
var commonFields = []string{"type", "name", "min_severity", "spill_file", "max_spill_mb", "max_pending", "batch_size", "flush_interval"}

type sinkType struct {
	fields []string
	// paid receivers charge by volume and get no informational records unless
	// asked to.
	paid  bool
	build func(Config, environment) (Sink, error)
}

var sinkTypes = map[string]sinkType{
	"jsonl": {[]string{"file"}, false, func(c Config, _ environment) (Sink, error) {
		return fileSink(c, nativeRecord)
	}},
	"ocsf": {[]string{"file"}, false, func(c Config, _ environment) (Sink, error) {
		return fileSink(c, ocsfRecord)
	}},
	"rapid7":      {[]string{"url", "url_env"}, true, buildRapid7},
	"webhook":     {[]string{"url", "url_env", "token_env"}, true, buildWebhook},
	"sentinel":    {[]string{"endpoint", "dcr_immutable_id", "stream", "tenant_id", "client_id", "client_secret_env", "managed_identity", "authority_url", "audience"}, true, buildSentinel},
	"secops":      {[]string{"endpoint", "project", "location", "instance", "credentials_file"}, true, buildSecOps},
	"gcplogging":  {[]string{"endpoint", "project", "credentials_file"}, true, buildGCPLogging},
	"securityhub": {[]string{"endpoint", "region", "account"}, true, buildSecurityHub},
}

// environment is what a sink takes from outside its configuration. Tests
// replace it.
type environment struct {
	getenv   func(string) string
	client   *client
	metadata func(also ...int) *client
}

func systemEnvironment() environment {
	return environment{getenv: os.Getenv, client: newClient(), metadata: newMetadataClient}
}

// FromConfig checks c and returns its sink. It does not contact the receiver.
func FromConfig(c Config) (Sink, error) {
	return fromConfig(c, systemEnvironment())
}

func fromConfig(c Config, env environment) (Sink, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	s, err := sinkTypes[c.Type].build(c, env)
	if err != nil {
		return nil, fmt.Errorf("sink %s: %w", c.label(), err)
	}
	return s, nil
}

// CheckConfigs finds mistakes that only show when all sinks are compared, such
// as two sinks with the same spill file.
func CheckConfigs(cs []Config) error {
	spills, files, names := map[string]string{}, map[string]string{}, map[string]bool{}
	for i, c := range cs {
		if err := c.validate(); err != nil {
			return fmt.Errorf("sinks[%d]: %w", i, err)
		}
		if names[c.label()] {
			return fmt.Errorf("sinks[%d]: the name %q is used twice; set name to tell them apart", i, c.label())
		}
		names[c.label()] = true
		if c.File != "" && c.File != "-" {
			if other, ok := files[cleanPath(c.File)]; ok {
				return fmt.Errorf("sinks[%d]: %s and %s write to the same file", i, other, c.label())
			}
			files[cleanPath(c.File)] = c.label()
		}
		if c.SpillFile != "" {
			if other, ok := spills[cleanPath(c.SpillFile)]; ok {
				return fmt.Errorf("sinks[%d]: %s and %s use the same spill_file", i, other, c.label())
			}
			spills[cleanPath(c.SpillFile)] = c.label()
		}
	}
	for path, sink := range spills {
		if other, ok := files[path]; ok {
			return fmt.Errorf("the spill_file of %s is the output file of %s", sink, other)
		}
	}
	return nil
}

func cleanPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}

func (c Config) label() string {
	if c.Name != "" {
		return c.Name
	}
	return c.Type
}

var sinkNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`)

func (c Config) validate() error {
	names := make([]string, 0, len(sinkTypes))
	for n := range sinkTypes {
		names = append(names, n)
	}
	slices.Sort(names)
	t, ok := sinkTypes[c.Type]
	if !ok {
		if c.Type == "" {
			return fmt.Errorf("sink: type is missing; use one of %s", strings.Join(names, ", "))
		}
		return fmt.Errorf("sink: unknown type %q; use one of %s", clip(c.Type, 40), strings.Join(names, ", "))
	}
	if c.Name != "" && !sinkNameRE.MatchString(c.Name) {
		return errors.New("sink: name may hold letters, digits, dots, dashes and underscores, at most 64")
	}
	if err := c.unusedFields(t.fields); err != nil {
		return fmt.Errorf("sink %s: %w", c.label(), err)
	}
	if err := c.checkDelivery(); err != nil {
		return fmt.Errorf("sink %s: %w", c.label(), err)
	}
	return nil
}

// unusedFields reports fields that are set but mean nothing for the type.
func (c Config) unusedFields(own []string) error {
	v := reflect.ValueOf(c)
	for i := range v.NumField() {
		tag := v.Type().Field(i).Tag.Get("yaml")
		if !v.Field(i).IsZero() && !slices.Contains(commonFields, tag) && !slices.Contains(own, tag) {
			// The value is left out: it may be a secret in the wrong place.
			return fmt.Errorf("%s has no meaning for type %s, which takes %s", tag, c.Type, strings.Join(own, ", "))
		}
	}
	return nil
}

func (c Config) checkDelivery() error {
	if c.MinSeverity != "" && c.MinSeverity.Rank() == 0 {
		return fmt.Errorf("min_severity %q is not one of informational, low, medium, high, critical", clip(string(c.MinSeverity), 40))
	}
	for _, f := range []struct {
		name     string
		value    int
		min, max int
	}{
		{"max_spill_mb", c.MaxSpillMB, 1, 10_000},
		{"max_pending", c.MaxPending, 10, 1_000_000},
		{"batch_size", c.BatchSize, 1, 1000},
	} {
		if f.value != 0 && (f.value < f.min || f.value > f.max) {
			return fmt.Errorf("%s must be between %d and %d", f.name, f.min, f.max)
		}
	}
	if c.MaxSpillMB != 0 && c.SpillFile == "" {
		return errors.New("max_spill_mb needs spill_file")
	}
	if c.FlushInterval < 0 || c.FlushInterval > time.Hour {
		return errors.New("flush_interval must be between 0 and 1h")
	}
	return nil
}

// QueueOptions returns the delivery options of c with its defaults.
func (c Config) QueueOptions() QueueOptions {
	o := QueueOptions{
		MinSeverity:   c.MinSeverity,
		BatchSize:     c.BatchSize,
		MaxPending:    c.MaxPending,
		FlushInterval: c.FlushInterval,
		SpillFile:     c.SpillFile,
		MaxSpillBytes: int64(c.MaxSpillMB) << 20,
	}
	if o.MinSeverity == "" {
		o.MinSeverity = verdict.Informational
		if sinkTypes[c.Type].paid {
			o.MinSeverity = verdict.Medium
		}
	}
	return o
}

func fileSink(c Config, encode func(verdict.Verdict) any) (Sink, error) {
	s, err := newLineSink(c.label(), c.File, encode)
	if err != nil {
		return nil, fmt.Errorf("file: %w", err)
	}
	return s, nil
}

// address returns the configured URL. Its errors never show the address.
func (c Config) address(env environment) (*url.URL, error) {
	raw, field := c.URL, "url"
	switch {
	case c.URL != "" && c.URLEnv != "":
		return nil, errors.New("set url or url_env, not both")
	case c.URL == "" && c.URLEnv == "":
		return nil, errors.New("url_env is missing: the name of the environment variable that holds the address")
	case c.URLEnv != "":
		var err error
		if raw, err = fromEnv(env, "url_env", c.URLEnv); err != nil {
			return nil, err
		}
		field = "the address in " + c.URLEnv
	}
	u, err := parseURL(raw, receiver)
	if err != nil {
		return nil, fmt.Errorf("%s %w", field, err)
	}
	return u, nil
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// fromEnv reads a secret from the variable that a configuration field names.
func fromEnv(env environment, field, name string) (string, error) {
	if !envNameRE.MatchString(name) {
		// Someone may have put the secret itself here, so it is not repeated.
		return "", fmt.Errorf("%s must be the name of an environment variable, not the value", field)
	}
	value := strings.TrimSpace(env.getenv(name))
	if value == "" {
		return "", fmt.Errorf("%s: the environment variable %s is not set", field, name)
	}
	if !headerSafe(value) {
		return "", fmt.Errorf("%s: the environment variable %s holds characters that are not allowed", field, name)
	}
	return value, nil
}

func buildRapid7(c Config, env environment) (Sink, error) {
	u, err := c.address(env)
	if err != nil {
		return nil, err
	}
	return newRapid7(c.label(), env.client, u), nil
}

func buildWebhook(c Config, env environment) (Sink, error) {
	u, err := c.address(env)
	if err != nil {
		return nil, err
	}
	token := ""
	if c.TokenEnv != "" {
		if token, err = fromEnv(env, "token_env", c.TokenEnv); err != nil {
			return nil, err
		}
	}
	return newWebhook(c.label(), env.client, u, secret(token)), nil
}

var (
	dcrRE    = regexp.MustCompile(`^dcr-[0-9a-f]{8,64}$`)
	streamRE = regexp.MustCompile(`^Custom-[A-Za-z0-9_]{1,100}$`)
	// A tenant is a UUID or a domain name.
	tenantRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-]{0,253}$`)
	uuidRE    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	projectRE = regexp.MustCompile(`^([a-z0-9.\-]+:)?[a-z0-9][a-z0-9\-]{4,29}$`)
	regionRE  = regexp.MustCompile(`^[a-z]{2,20}(-[a-z0-9]{1,20}){0,4}$`)
	awsZoneRE = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	accountRE = regexp.MustCompile(`^[0-9]{12}$`)
)

func buildSentinel(c Config, env environment) (Sink, error) {
	if c.Endpoint == "" {
		return nil, errors.New("endpoint is missing: the logs ingestion endpoint of the data collection rule")
	}
	endpoint, err := parseURL(c.Endpoint, receiver)
	if err != nil {
		return nil, fmt.Errorf("endpoint %w", err)
	}
	if !dcrRE.MatchString(c.DCRImmutableID) {
		return nil, errors.New("dcr_immutable_id must look like dcr-0123456789abcdef...; it is the immutableId property, not the resource ID")
	}
	if c.Stream == "" {
		c.Stream = SentinelStream
	}
	if !streamRE.MatchString(c.Stream) {
		return nil, fmt.Errorf("stream must start with Custom-, for example %s", SentinelStream)
	}
	if c.Audience == "" {
		c.Audience = monitorAPI
	}
	audience, err := parseURL(c.Audience, receiver)
	if err != nil {
		return nil, fmt.Errorf("audience %w", err)
	}
	tokens, err := sentinelTokens(c, env, strings.TrimSuffix(audience.String(), "/"))
	if err != nil {
		return nil, err
	}
	return newSentinel(c.label(), env.client, endpoint, c.DCRImmutableID, c.Stream, tokens), nil
}

func sentinelTokens(c Config, env environment, audience string) (*cache[secret], error) {
	if c.ClientID != "" && !uuidRE.MatchString(c.ClientID) {
		return nil, errors.New("client_id must be the UUID of the application or managed identity")
	}
	if c.ManagedIdentity {
		if c.TenantID != "" || c.ClientSecretEnv != "" || c.AuthorityURL != "" {
			return nil, errors.New("managed_identity does not go together with tenant_id, client_secret_env or authority_url")
		}
		// The service answers 404 and 410 while it is being updated.
		return managedIdentityToken(env.metadata(404, 410), mustURL(instanceMetadata), c.ClientID, audience), nil
	}
	if c.TenantID == "" || c.ClientID == "" || c.ClientSecretEnv == "" {
		return nil, errors.New("set managed_identity: true, or tenant_id, client_id and client_secret_env")
	}
	if !tenantRE.MatchString(c.TenantID) {
		return nil, errors.New("tenant_id must be a UUID or a domain name")
	}
	if c.AuthorityURL == "" {
		c.AuthorityURL = entraAuthority
	}
	authority, err := parseURL(c.AuthorityURL, receiver)
	if err != nil {
		return nil, fmt.Errorf("authority_url %w", err)
	}
	clientSecret, err := fromEnv(env, "client_secret_env", c.ClientSecretEnv)
	if err != nil {
		return nil, err
	}
	return entraToken(env.client, authority, c.TenantID, c.ClientID, secret(clientSecret), audience), nil
}

// googleTokens returns the token source for the two Google sinks.
func googleTokens(c Config, env environment, scope string) (*cache[secret], error) {
	if c.CredentialsFile == "" {
		return googleMetadataToken(env.metadata(), mustURL(instanceMetadata)), nil
	}
	sa, err := loadServiceAccount(c.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("credentials_file: %w", err)
	}
	return serviceAccountToken(env.client, sa, scope), nil
}

// apiURL returns the configured endpoint or the public one.
func (c Config) apiURL(public string) (*url.URL, error) {
	if c.Endpoint == "" {
		return url.Parse(public)
	}
	u, err := parseURL(c.Endpoint, receiver)
	if err != nil {
		return nil, fmt.Errorf("endpoint %w", err)
	}
	return u, nil
}

func buildSecOps(c Config, env environment) (Sink, error) {
	if !projectRE.MatchString(c.Project) {
		return nil, errors.New("project must be the Google Cloud project ID or number that SecOps is linked to")
	}
	if !regionRE.MatchString(c.Location) {
		return nil, errors.New("location must be the region of the SecOps instance, for example us, eu or europe-west2")
	}
	if !uuidRE.MatchString(c.Instance) {
		return nil, errors.New("instance must be the SecOps customer ID, a UUID")
	}
	api, err := c.apiURL("https://" + c.Location + "-chronicle.googleapis.com")
	if err != nil {
		return nil, err
	}
	tokens, err := googleTokens(c, env, scopeChronicle)
	if err != nil {
		return nil, err
	}
	return newSecOps(c.label(), env.client, api, c.Project, c.Location, c.Instance, tokens), nil
}

func buildGCPLogging(c Config, env environment) (Sink, error) {
	if !projectRE.MatchString(c.Project) {
		return nil, errors.New("project must be the Google Cloud project ID that receives the log")
	}
	api, err := c.apiURL(loggingAPI)
	if err != nil {
		return nil, err
	}
	tokens, err := googleTokens(c, env, scopeLogging)
	if err != nil {
		return nil, err
	}
	return newGCPLogging(c.label(), env.client, api, c.Project, tokens), nil
}

func buildSecurityHub(c Config, env environment) (Sink, error) {
	if !awsZoneRE.MatchString(c.Region) {
		return nil, errors.New("region must be an AWS region, for example eu-west-1")
	}
	if !accountRE.MatchString(c.Account) {
		return nil, errors.New("account must be the 12-digit AWS account ID; the credentials must belong to it")
	}
	_, suffix := awsPartition(c.Region)
	api, err := c.apiURL("https://securityhub." + c.Region + "." + suffix)
	if err != nil {
		return nil, err
	}
	source := newAWSSource(env.metadata())
	source.getenv = env.getenv
	return newSecurityHub(c.label(), env.client, api, c.Account, c.Region, source.cache(env.client.now)), nil
}
