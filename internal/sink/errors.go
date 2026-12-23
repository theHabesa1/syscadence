package sink

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/theHabesa1/syscadence/internal/redact"
)

// ErrRejected marks a verdict that the receiver will never accept, such as one
// that breaks its schema. Sending it again is pointless. An outage, a refused
// credential or a wrong resource name is not a rejection: those can be repaired
// while the verdicts wait.
var ErrRejected = errors.New("rejected by the receiver")

// ErrClosed is returned when a verdict is given to a sink that was closed.
var ErrClosed = errors.New("sink is closed")

// StatusError is an unwanted HTTP answer. It never holds the URL or any part of
// the credentials.
type StatusError struct {
	Service string
	Code    int
	// Detail is a cleaned and shortened excerpt of the answer. It is empty when
	// the receiver might repeat a secret.
	Detail string
	// RetryAfter is the pause the server asked for, or zero.
	RetryAfter time.Duration
	// Auth is set when the answer came from a token or credential endpoint. The
	// verdicts themselves were not judged.
	Auth bool
	// transient marks an answer that is temporary although its code does not say
	// so. AWS reports throttling as 400 in places.
	transient bool
	// config marks a refusal of the request rather than of its content, for
	// example an expired credential reported as 400.
	config bool
}

// Error implements error.
func (e *StatusError) Error() string {
	what := e.Service
	if e.Auth {
		what += " credentials"
	}
	s := fmt.Sprintf("%s: HTTP %d %s", what, e.Code, http.StatusText(e.Code))
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

// Is reports a refusal of the payload as ErrRejected.
func (e *StatusError) Is(target error) bool {
	if target != ErrRejected || e.Auth || e.transient || e.config {
		return false
	}
	switch e.Code {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// errItem marks a temporary failure of one verdict in a request whose other
// verdicts were taken. The receiver is up, so waiting is not enough reason to
// keep trying for ever.
var errItem = errors.New("refused by the receiver for now")

// ItemError says why one verdict of a batch was not delivered.
type ItemError struct {
	Index int // position in the batch given to Send
	Err   error
}

// PartialError lists the verdicts of a batch that were not delivered. All
// others were. Callers that retry should send only the listed ones again.
type PartialError struct {
	Total int
	Items []ItemError
}

// Error implements error.
func (e *PartialError) Error() string {
	if len(e.Items) == 0 {
		return "no verdict failed"
	}
	return fmt.Sprintf("%d of %d verdicts not delivered: %v", len(e.Items), e.Total, e.Items[0].Err)
}

// Unwrap returns the distinct causes.
func (e *PartialError) Unwrap() []error {
	var causes []error
	seen := map[error]bool{}
	for _, it := range e.Items {
		if it.Err != nil && !seen[it.Err] {
			seen[it.Err] = true
			causes = append(causes, it.Err)
		}
	}
	return causes
}

// partial returns nil when nothing failed.
func partial(total int, items []ItemError) error {
	if len(items) == 0 {
		return nil
	}
	return &PartialError{Total: total, Items: items}
}

// retryAfter returns the pause a server asked for, or zero.
func retryAfter(err error) time.Duration {
	var se *StatusError
	if errors.As(err, &se) {
		return se.RetryAfter
	}
	return 0
}

// withoutURL removes the URL that net/http puts into its errors. For a webhook
// the URL is the credential.
func withoutURL(err error) error {
	var ue *url.Error
	for errors.As(err, &ue) {
		err = ue.Err
	}
	return err
}

// netError is a failure to get an answer at all. Its text is cleaned: a proxy
// address can hold a password, and a broken server can answer with anything.
type netError struct {
	service string
	err     error
}

func (e *netError) Error() string {
	return e.service + ": " + redact.Evidence(e.err.Error(), 300)
}

func (e *netError) Unwrap() error { return e.err }

// secret is a string that does not show up in formatted output by accident.
// Convert it explicitly where the value is needed.
type secret string

const hidden = "[REDACTED]"

func (secret) String() string               { return hidden }
func (secret) GoString() string             { return hidden }
func (secret) MarshalText() ([]byte, error) { return []byte(hidden), nil }
