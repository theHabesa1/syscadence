package engine

import (
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/lineage"
	"github.com/theHabesa1/syscadence/internal/redact"
	"github.com/theHabesa1/syscadence/internal/shellscan"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

type node = lineage.Node[procData]

// procData is what the engine remembers about one process.
type procData struct {
	sess *session
	cmd  *command // the decision this process belongs to
	// inherited is true until the process execs: after a fork it still carries
	// its parent's image.
	inherited bool

	sandboxedAt time.Time // Landlock was applied, no exec since
	oomRaisedAt time.Time // it raised its own oom_score_adj, no exec since
	sweptAt     time.Time // it read /proc files of many processes
	connectedAt time.Time // last remote connection that was not a model API

	scripts map[string]int // script files from a drop directory that this shell ran
}

// command is one decision: the text one controller handed to a fresh shell.
type command struct {
	owner      *node // the shell process
	controller *node // the program that decided; nil for injected commands
	stream     string
	start, end time.Time
	text       string
	norm       string
	shape      string
	cmds       []shellscan.Command
	target     string
	inline     bool // text passed to a one-shot shell
	decision   bool // chosen by something that is not a person at a terminal
	script     bool // a dropped script file; its programs are added to text
	injected   bool
	shaped     bool
	bounded    bool
	done       bool
	failed     bool
	timedOut   bool
	stdio      []string
	tty        *bool
}

// stamp is an observation with a time, kept while it is inside the window.
type stamp struct {
	at   time.Time
	text string // evidence
}

// tally counts distinct keys seen inside the window, with one sample each. It
// holds a bounded number of keys.
type tally struct {
	seen map[string]stamp
}

const maxTally = 512

func (t *tally) add(key string, at time.Time, text string) {
	if t.seen == nil {
		t.seen = map[string]stamp{}
	}
	if old, ok := t.seen[key]; ok {
		if at.After(old.at) {
			old.at = at
			t.seen[key] = old
		}
		return
	}
	if len(t.seen) < maxTally {
		t.seen[key] = stamp{at, text}
	}
}

func (t *tally) prune(before time.Time) {
	for k, s := range t.seen {
		if s.at.Before(before) {
			delete(t.seen, k)
		}
	}
}

func (t *tally) len() int { return len(t.seen) }

const maxCommandsPerSession = 1500

// session is everything known about one process tree.
type session struct {
	id        string
	host      event.Host
	root      *node
	rootProc  event.Process
	container *event.Container
	isCtr     bool // keyed by container
	first     time.Time
	last      time.Time
	evaluated time.Time
	dirty     bool
	sensors   map[string]bool

	commands []*command

	tools     tally // tool name; text is the command line
	lookups   tally // offensive tools that were looked for
	secrets   tally // kind + path
	targets   tally // remote ip:port
	services  tally // shapes of shells started by a service
	chains    tally // re-exec chains, by pid and time
	oomTags   tally
	sandboxes tally
	sweeps    tally // procfs sweep followed by a kill
	captures  tally // per-command output files
	metadata  tally // "tool" or "sdk"
	mailbox   tally // script files that a loop ran and removed
	setuid    tally
	sockShell tally
	llm       tally // endpoint; text is the program
	llmLocal  tally
	clients   tally // known coding agents

	framework     *verdict.Framework
	frameworkRank int

	strictService bool
	reported      map[verdict.Class]*report
}

type report struct {
	revision int
	severity verdict.Severity
	score    int
	at       time.Time
}

func (s *session) tallies() []*tally {
	return []*tally{&s.tools, &s.lookups, &s.secrets, &s.targets, &s.services, &s.chains, &s.oomTags,
		&s.sandboxes, &s.sweeps, &s.captures, &s.metadata, &s.mailbox, &s.setuid, &s.sockShell,
		&s.llm, &s.llmLocal, &s.clients}
}

// prune drops everything older than the window.
func (s *session) prune(before time.Time) {
	i := 0
	for i < len(s.commands) && s.commands[i].start.Before(before) {
		i++
	}
	if over := len(s.commands) - maxCommandsPerSession; over > i {
		i = over
	}
	if i > 0 {
		s.commands = append([]*command(nil), s.commands[i:]...)
	}
	for _, t := range s.tallies() {
		t.prune(before)
	}
}

func (s *session) addCommand(c *command) {
	s.commands = append(s.commands, c)
	if len(s.commands) > maxCommandsPerSession+200 {
		s.commands = append([]*command(nil), s.commands[len(s.commands)-maxCommandsPerSession:]...)
	}
}

// name labels the session with a framework; the most certain label wins.
func (s *session) name(framework, confidence, evidence string) {
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}[confidence]
	if rank > s.frameworkRank {
		s.frameworkRank = rank
		s.framework = &verdict.Framework{Name: framework, Confidence: confidence, Evidence: redact.Evidence(evidence, 160)}
	}
}
