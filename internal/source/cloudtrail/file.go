package cloudtrail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/theHabesa1/syscadence/internal/event"
)

// maxRecord is the most input one record may use. CloudTrail events are at most
// 256 KB, or 1 MB in an event data store.
const maxRecord = 4 << 20

// ReadFile streams a CloudTrail log file: one object with a Records array,
// usually on a single line that can be longer than source.MaxLine. The input
// must already be decompressed. Memory use is bounded by the size of one record.
//
// Records that cannot be decoded are reported through onError with their
// position and skipped. Broken JSON ends the file with an error, because the
// start of the next record is then unknown.
func ReadFile(ctx context.Context, r io.Reader, emit func(event.Event), onError func(index int, err error)) error {
	budget := &budgetReader{r: r, left: maxRecord}
	dec := json.NewDecoder(budget)
	if err := seekRecords(dec); err != nil {
		return err
	}
	for i := 0; dec.More(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		budget.left = maxRecord
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("cloudtrail: file: record %d: %w", i, err)
		}
		ev, err := decodeRecord(raw)
		if err != nil {
			if onError != nil {
				onError(i, err)
			}
			continue
		}
		if ev != nil {
			emit(*ev)
		}
	}
	// More also returns false when the input ends early. The closing bracket
	// proves that the whole array was read.
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("cloudtrail: file ends inside Records: %w", err)
	}
	return nil
}

// seekRecords moves the decoder to the first element of the Records array.
func seekRecords(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("cloudtrail: file: %w", err)
	}
	if tok != json.Delim('{') {
		return errors.New("cloudtrail: file does not start with an object")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return fmt.Errorf("cloudtrail: file: %w", err)
		}
		if key == "Records" {
			if tok, err = dec.Token(); err != nil {
				return fmt.Errorf("cloudtrail: file: %w", err)
			}
			if tok != json.Delim('[') {
				return errors.New("cloudtrail: Records is not an array")
			}
			return nil
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return fmt.Errorf("cloudtrail: file: %w", err)
		}
	}
	return errors.New("cloudtrail: file has no Records")
}

var errRecordTooLong = fmt.Errorf("a record is longer than %d bytes", maxRecord)

// budgetReader fails when more than left bytes are read without a refill, so
// that one endless record cannot fill the memory.
type budgetReader struct {
	r    io.Reader
	left int
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errRecordTooLong
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= n
	return n, err
}
