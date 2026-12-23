// Command correlator is the AWS Lambda function of Syscadence. It reads
// CloudTrail events from SQS, keeps them in DynamoDB, judges each credential with
// the same engine as the stand-alone program, and sends verdicts to Security Hub
// and SNS.
//
// It needs no AWS SDK: the few API calls it makes are signed in sigv4.go.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/cloud"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	host := os.Getenv("AWS_LAMBDA_RUNTIME_API")
	if host == "" {
		log.Error("AWS_LAMBDA_RUNTIME_API is not set: this program runs in AWS Lambda only")
		os.Exit(2)
	}
	ctx := context.Background()
	api := newRuntime(host)
	c, err := configure(os.Getenv, log)
	if err != nil {
		log.Error("configuration", "error", err)
		_ = api.initError(ctx, err)
		os.Exit(1)
	}
	log.Error("runtime stopped", "error", api.run(ctx, c.handle))
	os.Exit(1)
}

// configure reads the environment. Lambda provides the AWS_ variables, the
// template the others.
func configure(getenv func(string) string, log *slog.Logger) (*correlator, error) {
	need := func(name string) (string, error) {
		v := getenv(name)
		if v == "" {
			return "", fmt.Errorf("%s is not set", name)
		}
		return v, nil
	}
	var (
		values = map[string]string{}
		errs   []error
	)
	for _, name := range []string{"AWS_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "TABLE", "ACCOUNT_ID", "PARTITION", "URL_SUFFIX"} {
		v, err := need(name)
		values[name] = v
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	cfg := cloud.DefaultConfig()
	if text := getenv("CLOUD_CONFIG"); strings.TrimSpace(text) != "" {
		dec := yaml.NewDecoder(strings.NewReader(text))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("CLOUD_CONFIG: %w", err)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("CLOUD_CONFIG: %w", err)
	}
	notify := verdict.Severity(getenv("NOTIFY_FROM"))
	if notify == "" {
		notify = verdict.Medium
	}
	if notify.Rank() == 0 {
		return nil, errors.New("NOTIFY_FROM is not a severity")
	}

	creds := credentials{values["AWS_ACCESS_KEY_ID"], values["AWS_SECRET_ACCESS_KEY"], getenv("AWS_SESSION_TOKEN")}
	client := newClient(creds, values["AWS_REGION"], values["URL_SUFFIX"])
	limit := cfg.MaxEvents
	if limit <= 0 {
		limit = cloud.DefaultConfig().MaxEvents
	}
	window := cfg.Window
	if window <= 0 {
		window = cloud.DefaultConfig().Window
	}
	return &correlator{
		cfg: cfg, filter: cloud.New(cfg), log: log, now: time.Now, pause: pause,
		store: &store{client: client, table: values["TABLE"], window: window, limit: limit},
		deliver: &deliverer{
			client: client, account: values["ACCOUNT_ID"], partition: values["PARTITION"],
			topic: getenv("TOPIC"), securityHub: getenv("SECURITY_HUB") == "true", notifyFrom: notify,
		},
	}, nil
}
