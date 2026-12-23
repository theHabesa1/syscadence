package sentinel

// Names shared by the receiver (deploy/sentinel), the sink that sends verdicts
// and the rules that read them.
const (
	// Table is the custom Log Analytics table that holds verdicts.
	Table = "SyscadenceVerdicts_CL"
	// InputStream is the stream declared by the data collection rule. The sink
	// posts to it.
	InputStream = "Custom-SyscadenceVerdicts"
	// OutputStream is the stream that writes to Table.
	OutputStream = "Custom-" + Table
)

// Column is one column of the verdict table.
type Column struct {
	Name string
	// Type is the spelling a data collection rule uses: datetime, string, int
	// or dynamic. Log Analytics tables spell the first one dateTime.
	Type string
	// Field is the path in the JSON form of verdict.Verdict that the column is
	// filled from. It is documentation: deploy/sentinel/README.md prints it.
	Field string
}

// Columns returns the columns of the verdict table in order. The ARM template,
// the Bicep file and the Sentinel sink use the same names; tests keep the two
// templates in step with this list.
func Columns() []Column {
	return []Column{
		{"TimeGenerated", "datetime", "emitted_at"},
		{"VerdictId", "string", "id"},
		{"Revision", "int", "revision"},
		{"SessionId", "string", "session_id"},
		{"Class", "string", "class"},
		{"VerdictSeverity", "string", "severity"},
		{"Score", "int", "score"},
		{"AgentScore", "int", "agent_score"},
		{"OffensiveScore", "int", "offensive_score"},
		{"Title", "string", "title"},
		{"Summary", "string", "summary"},
		{"FirstSeen", "datetime", "first_seen"},
		{"LastSeen", "datetime", "last_seen"},
		{"HostName", "string", "host.name"},
		{"HostId", "string", "host.id"},
		{"HostIp", "string", "host.ip"},
		{"HostRole", "string", "host_role"},
		{"RootProcess", "string", "root.exe"},
		{"RootCommandLine", "string", "root.argv, joined with spaces"},
		{"RootPid", "string", "root.pid"},
		{"ContainerId", "string", "container.id"},
		{"ContainerImage", "string", "container.image"},
		{"CloudProvider", "string", "cloud.provider"},
		{"CloudAccount", "string", "cloud.account"},
		{"CloudPrincipal", "string", "cloud.principal"},
		{"CloudCredential", "string", "cloud.credential"},
		{"CloudSourceIp", "string", "cloud.source_ip"},
		{"Framework", "string", "framework.name"},
		{"FrameworkConfidence", "string", "framework.confidence"},
		{"Signals", "dynamic", "signals"},
		{"Techniques", "dynamic", "attack"},
		{"Metrics", "dynamic", "metrics"},
		{"SensorVersion", "string", "sensor_version"},
		{"Raw", "dynamic", "the whole verdict"},
	}
}
