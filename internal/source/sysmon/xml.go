package sysmon

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxDepth  = 16
	maxFields = 64
)

// Errors name the problem and never the content: a command line can hold a
// password.
var (
	errCut  = errors.New("sysmon: the event has no end; a syslog size limit may have cut it")
	errXML  = errors.New("sysmon: the event is not valid XML")
	errDeep = errors.New("sysmon: the event is nested too deeply or has too many fields")
	errDTD  = errors.New("sysmon: the event has a document type, which Sysmon never writes")
)

// rawEvent is the part of an event that the decoder uses.
type rawEvent struct {
	provider string
	id       string
	system   string // SystemTime of TimeCreated
	computer string
	data     map[string]string
}

// parseEvent finds the XML event in a line. ok is false when there is none.
func parseEvent(line []byte) (ev rawEvent, ok bool, err error) {
	start := bytes.Index(line, []byte("<Event"))
	if start < 0 || start+6 >= len(line) || !bytes.ContainsAny(line[start+6:start+7], "> \t\r\n/") {
		return ev, false, nil
	}
	const closing = "</Event>"
	end := bytes.LastIndex(line, []byte(closing))
	if end < start {
		return ev, false, errCut
	}
	ev, err = parseXML(clean(line[start : end+len(closing)]))
	return ev, err == nil, err
}

// parseXML walks the tokens instead of filling a struct, so that depth and the
// number of fields stay bounded. encoding/xml resolves only the five entities of
// XML itself and never loads anything.
func parseXML(b []byte) (rawEvent, error) {
	ev := rawEvent{data: map[string]string{}}
	d := xml.NewDecoder(bytes.NewReader(b))
	var open []string
	var name string // of the current Data element
	var text strings.Builder
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return ev, nil
		}
		if err != nil {
			return ev, errXML
		}
		switch t := tok.(type) {
		case xml.Directive:
			return ev, errDTD
		case xml.StartElement:
			if len(open) >= maxDepth {
				return ev, errDeep
			}
			open = append(open, t.Name.Local)
			text.Reset()
			switch strings.Join(open, "/") {
			case "Event/System/Provider":
				ev.provider = attr(t, "Name")
			case "Event/System/TimeCreated":
				ev.system = attr(t, "SystemTime")
			case "Event/EventData/Data":
				name = attr(t, "Name")
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			switch strings.Join(open, "/") {
			case "Event/System/EventID":
				ev.id = strings.TrimSpace(text.String())
			case "Event/System/Computer":
				ev.computer = strings.TrimSpace(text.String())
			case "Event/EventData/Data":
				if len(ev.data) >= maxFields {
					return ev, errDeep
				}
				if _, dup := ev.data[name]; !dup && name != "" {
					ev.data[name] = text.String()
				}
			}
			open = open[:len(open)-1] // the parser has checked that tags match
			text.Reset()
		}
	}
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// clean replaces what XML 1.0 forbids: control characters, also when written as
// &#27;, and bytes that are not UTF-8. Sysmon for Linux writes such references
// for control characters in a command line. A strict parser rejects the whole
// event, and one escape character would hide a process.
func clean(b []byte) []byte {
	const bad = "\uFFFD"
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] == '&' && i+1 < len(b) && b[i+1] == '#' {
			if n, legal := charRef(b[i:]); n > 0 {
				if legal {
					out = append(out, b[i:i+n]...)
				} else {
					out = append(out, bad...)
				}
				i += n
				continue
			}
		}
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n == 1 || !legalChar(r) {
			out = append(out, bad...)
		} else {
			out = append(out, b[i:i+n]...)
		}
		i += n
	}
	return out
}

// charRef returns the length of a reference such as &#27; or &#x1B; and whether
// XML allows the character.
func charRef(b []byte) (length int, legal bool) {
	end := bytes.IndexByte(b[:min(len(b), 16)], ';')
	if end < 0 {
		return 0, false
	}
	digits, base := string(b[2:end]), 10
	if strings.HasPrefix(digits, "x") {
		digits, base = digits[1:], 16
	}
	n, err := strconv.ParseUint(digits, base, 32)
	if errors.Is(err, strconv.ErrRange) {
		return end + 1, false
	}
	if err != nil {
		return 0, false // not a number; the parser rejects it
	}
	return end + 1, n <= utf8.MaxRune && legalChar(rune(n))
}

func legalChar(r rune) bool {
	return r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xD7FF ||
		r >= 0xE000 && r <= 0xFFFD || r >= 0x10000 && r <= utf8.MaxRune
}
