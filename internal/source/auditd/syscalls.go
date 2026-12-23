package auditd

// Values of the arch field (include/uapi/linux/audit.h).
const (
	archAMD64 = "c000003e"
	archARM64 = "c00000b7"
	archI386  = "40000003"
)

// System call numbers per architecture, from the tables of Linux 7.0. Calls with
// a number above 423 have the same one everywhere.
var syscalls = map[string]map[string]string{
	archAMD64: {
		"2": "open", "42": "connect", "59": "execve", "62": "kill", "85": "creat", "87": "unlink",
		"90": "chmod", "91": "fchmod", "200": "tkill", "231": "exit_group", "234": "tgkill",
		"257": "openat", "263": "unlinkat", "268": "fchmodat", "322": "execveat",
		"437": "openat2", "446": "landlock_restrict_self", "452": "fchmodat2",
		// The x32 interface sets bit 30 of the number.
		"1073742344": "execve", "1073742369": "execveat",
	},
	archARM64: {
		"35": "unlinkat", "52": "fchmod", "53": "fchmodat", "56": "openat", "94": "exit_group",
		"129": "kill", "130": "tkill", "131": "tgkill", "203": "connect", "221": "execve", "281": "execveat",
		"437": "openat2", "446": "landlock_restrict_self", "452": "fchmodat2",
	},
	archI386: {
		"11": "execve", "252": "exit_group", "358": "execveat", "362": "connect",
		"437": "openat2", "446": "landlock_restrict_self", "452": "fchmodat2",
	},
}

// syscallName translates a number. For another architecture it needs the name
// that auditd adds with log_format = ENRICHED.
func syscallName(arch, number, enriched string) string {
	if table, ok := syscalls[arch]; ok {
		return table[number]
	}
	return enriched
}
