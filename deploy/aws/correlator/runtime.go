package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// maxPayload is more than the largest event Lambda delivers.
const maxPayload = 16 << 20

// runtimeAPI speaks the Lambda runtime interface, version 2018-06-01:
// https://docs.aws.amazon.com/lambda/latest/dg/runtimes-api.html
type runtimeAPI struct {
	base string // http://host/2018-06-01/runtime
	http *http.Client
}

func newRuntime(host string) *runtimeAPI {
	// No timeout: the process is frozen while it waits for the next event.
	return &runtimeAPI{base: "http://" + host + "/2018-06-01/runtime", http: &http.Client{}}
}

type handler func(ctx context.Context, payload []byte) (any, error)

// run handles invocations until the runtime interface fails.
func (r *runtimeAPI) run(ctx context.Context, handle handler) error {
	for {
		if err := r.once(ctx, handle); err != nil {
			return err
		}
	}
}

func (r *runtimeAPI) once(ctx context.Context, handle handler) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+"/invocation/next", nil)
	if err != nil {
		return err
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return fmt.Errorf("next invocation: %w", err)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxPayload+1))
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("next invocation: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("next invocation: HTTP %d", resp.StatusCode)
	}
	id := resp.Header.Get("Lambda-Runtime-Aws-Request-Id")
	if id == "" {
		return fmt.Errorf("next invocation: no request id")
	}
	attempt := resp.Header.Get("Lambda-Runtime-Invocation-Id")

	callCtx := ctx
	if ms, err := strconv.ParseInt(resp.Header.Get("Lambda-Runtime-Deadline-Ms"), 10, 64); err == nil {
		// Leave time to report a failure before the process is stopped.
		var cancel context.CancelFunc
		callCtx, cancel = context.WithDeadline(ctx, time.UnixMilli(ms).Add(-time.Second))
		defer cancel()
	}
	var out any
	if len(payload) > maxPayload {
		err = fmt.Errorf("the event is larger than %d bytes", maxPayload)
	} else {
		out, err = guard(callCtx, handle, payload)
	}
	if err != nil {
		return r.post(ctx, "/invocation/"+id+"/error", attempt, failure("Function.Failed", err))
	}
	return r.post(ctx, "/invocation/"+id+"/response", attempt, out)
}

// guard turns a panic into an error, so that one event cannot stop the process.
// The value of the panic can hold input, so it is not repeated.
func guard(ctx context.Context, handle handler, payload []byte) (out any, err error) {
	defer func() {
		if recover() != nil {
			out, err = nil, fmt.Errorf("the handler panicked")
		}
	}()
	return handle(ctx, payload)
}

func failure(kind string, err error) map[string]any {
	return map[string]any{"errorType": kind, "errorMessage": err.Error(), "stackTrace": []string{}}
}

// initError reports that the function cannot start.
func (r *runtimeAPI) initError(ctx context.Context, err error) error {
	return r.post(ctx, "/init/error", "", failure("Runtime.ConfigInvalid", err))
}

func (r *runtimeAPI) post(ctx context.Context, path, attempt string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.base+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if attempt != "" {
		req.Header.Set("Lambda-Runtime-Invocation-Id", attempt)
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return fmt.Errorf("answer: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("answer: HTTP %d", resp.StatusCode)
	}
	return nil
}
