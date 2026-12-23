package sentinel

import (
	"testing"

	"github.com/theHabesa1/syscadence/internal/sink"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// TestSinkFillsEveryColumn compares the table with what the sensor sends. Azure
// drops a column that the data collection rule does not declare without an
// error, so a difference would go unnoticed.
func TestSinkFillsEveryColumn(t *testing.T) {
	if sink.SentinelStream != InputStream {
		t.Errorf("the sink sends to %s and the rule declares %s", sink.SentinelStream, InputStream)
	}
	record := sink.SentinelRecord(verdict.Verdict{})
	for _, c := range Columns() {
		if _, ok := record[c.Name]; !ok {
			t.Errorf("the sink does not send %s", c.Name)
		}
		delete(record, c.Name)
	}
	for name := range record {
		t.Errorf("the table has no column %s", name)
	}
}
