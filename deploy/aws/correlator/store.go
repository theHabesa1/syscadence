package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/theHabesa1/syscadence/internal/cloud"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// store keeps two kinds of items in one table. The partition key pk is the
// credential, as returned by cloud.Key.
//
//	sk = event#<time>#<event id>   one normalised API call
//	sk = state                     what was reported, and what waits for delivery
//
// Event items are written without a condition: the same event always has the
// same key, so a repeated delivery overwrites it with itself. The state item
// carries a version, and every write names the version it replaces. Of two
// functions that find the same attack, one wins and the other starts again and
// finds nothing new.
type store struct {
	client *awsClient
	table  string
	window time.Duration
	limit  int // most events read for one credential
}

const (
	stateKey    = "state"
	eventPrefix = "event#"
	// keepEvents and keepState are how long items stay after their time. DynamoDB
	// deletes expired items late, so every read is also bounded by time.
	keepEvents = time.Hour
	keepState  = 48 * time.Hour
)

// errConflict means that another function changed the state first.
var errConflict = errors.New("the session changed at the same time")

// attr is a DynamoDB attribute value. Only strings and numbers are used.
type attr struct {
	S string `json:"S,omitempty"`
	N string `json:"N,omitempty"`
}

func num(n int64) attr { return attr{N: strconv.FormatInt(n, 10)} }

type item map[string]attr

// pending is a verdict on its way to the receivers named in To.
type pending struct {
	Verdict verdict.Verdict `json:"verdict"`
	To      []string        `json:"to"`
}

// record is the content of a state item.
type record struct {
	version int64 // zero when the item does not exist
	state   cloud.State
	outbox  []pending
	// lease is until when one function has the right to deliver the outbox.
	lease time.Time
}

func (s *store) call(ctx context.Context, operation string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	data, err := s.client.do(ctx, request{
		service: "dynamodb", path: "/", contentType: "application/x-amz-json-1.0",
		target: "DynamoDB_20120810." + operation, body: body,
	})
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("dynamodb: %s: unexpected answer: %w", operation, err)
	}
	return nil
}

type putInput struct {
	TableName                 string            `json:"TableName"`
	Item                      item              `json:"Item"`
	ConditionExpression       string            `json:"ConditionExpression,omitempty"`
	ExpressionAttributeNames  map[string]string `json:"ExpressionAttributeNames,omitempty"`
	ExpressionAttributeValues item              `json:"ExpressionAttributeValues,omitempty"`
}

// putEvent stores one call. The event holds no request parameters: the decoder
// has already dropped them.
func (s *store) putEvent(ctx context.Context, key string, ev event.Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	id := ev.Cloud.EventID
	if id == "" || len(id) > 128 {
		id = hexHash(data)
	}
	return s.call(ctx, "PutItem", putInput{TableName: s.table, Item: item{
		"pk": {S: key}, "sk": {S: eventPrefix + stamp(ev.Time) + "#" + id},
		"ev": {S: string(data)}, "expires_at": num(ev.Time.Add(s.window + keepEvents).Unix()),
	}}, nil)
}

// stamp formats a time so that text order is time order.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

type queryInput struct {
	TableName                 string `json:"TableName"`
	KeyConditionExpression    string `json:"KeyConditionExpression"`
	ExpressionAttributeValues item   `json:"ExpressionAttributeValues"`
	ConsistentRead            bool   `json:"ConsistentRead"`
	ScanIndexForward          bool   `json:"ScanIndexForward"`
	Limit                     int    `json:"Limit,omitempty"`
	ExclusiveStartKey         item   `json:"ExclusiveStartKey,omitempty"`
}

type queryOutput struct {
	Items            []item `json:"Items"`
	LastEvaluatedKey item   `json:"LastEvaluatedKey"`
}

// events returns the calls of a credential since the given time, at most the
// newest limit ones. The read is consistent: it sees what this function has just
// written.
func (s *store) events(ctx context.Context, key string, since time.Time) ([]event.Event, error) {
	in := queryInput{
		TableName: s.table, KeyConditionExpression: "pk = :p AND sk BETWEEN :a AND :b",
		// '~' sorts after every character of a time stamp.
		ExpressionAttributeValues: item{":p": {S: key}, ":a": {S: eventPrefix + stamp(since)}, ":b": {S: eventPrefix + "~"}},
		ConsistentRead:            true, ScanIndexForward: false,
	}
	var out []event.Event
	for {
		in.Limit = s.limit - len(out)
		var page queryOutput
		if err := s.call(ctx, "Query", in, &page); err != nil {
			return nil, err
		}
		for _, it := range page.Items {
			var ev event.Event
			if err := json.Unmarshal([]byte(it["ev"].S), &ev); err != nil {
				return nil, errors.New("dynamodb: a stored event cannot be read")
			}
			if ev.Validate() == nil {
				out = append(out, ev)
			}
		}
		if len(page.LastEvaluatedKey) == 0 || len(page.Items) == 0 || len(out) >= s.limit {
			return out, nil
		}
		in.ExclusiveStartKey = page.LastEvaluatedKey
	}
}

func (s *store) load(ctx context.Context, key string) (record, error) {
	var (
		rec  record
		page queryOutput
	)
	err := s.call(ctx, "Query", queryInput{
		TableName: s.table, KeyConditionExpression: "pk = :p AND sk = :s",
		ExpressionAttributeValues: item{":p": {S: key}, ":s": {S: stateKey}}, ConsistentRead: true,
	}, &page)
	if err != nil || len(page.Items) == 0 {
		return rec, err
	}
	it := page.Items[0]
	if rec.version, err = strconv.ParseInt(it["version"].N, 10, 64); err != nil {
		return rec, errors.New("dynamodb: the state has no version")
	}
	if err := json.Unmarshal([]byte(it["report"].S), &rec.state); err != nil {
		return rec, errors.New("dynamodb: the state cannot be read")
	}
	if err := json.Unmarshal([]byte(it["outbox"].S), &rec.outbox); err != nil {
		return rec, errors.New("dynamodb: the outbox cannot be read")
	}
	if ms, err := strconv.ParseInt(it["lease"].N, 10, 64); err == nil {
		rec.lease = time.UnixMilli(ms)
	}
	return rec, nil
}

// save replaces the state if nobody else did so since it was loaded, and moves
// rec on to the new version.
func (s *store) save(ctx context.Context, key string, rec *record, now time.Time) error {
	state, err := json.Marshal(rec.state)
	if err != nil {
		return err
	}
	outbox, err := json.Marshal(rec.outbox)
	if err != nil {
		return err
	}
	in := putInput{TableName: s.table, Item: item{
		"pk": {S: key}, "sk": {S: stateKey}, "version": num(rec.version + 1),
		"report": {S: string(state)}, "outbox": {S: string(outbox)},
		"lease": num(max(rec.lease.UnixMilli(), 0)), "expires_at": num(now.Add(keepState).Unix()),
	}}
	if rec.version == 0 {
		in.ConditionExpression = "attribute_not_exists(pk)"
	} else {
		in.ConditionExpression = "#v = :v"
		in.ExpressionAttributeNames = map[string]string{"#v": "version"}
		in.ExpressionAttributeValues = item{":v": num(rec.version)}
	}
	err = s.call(ctx, "PutItem", in, nil)
	var api *apiError
	if errors.As(err, &api) && api.code == "ConditionalCheckFailedException" {
		return errConflict
	}
	if err != nil {
		return err
	}
	rec.version++
	return nil
}
