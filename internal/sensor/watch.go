package sensor

import "strings"

// The kernel program compares path components with the hashes below and sends
// only paths that match one of them. That filter is coarse on purpose: the
// decoder checks each path against the catalog afterwards.
//
// The list has to cover every pattern in the catalog's "secrets" section.
// TestWatchListCoversCatalog fails when a pattern is added there and not here.

// Flags of the kernel's "watched" map. Keep them in step with WATCH_* in
// bpf/syscadence.bpf.c.
const (
	watchName = 0x1 // matches a whole path component
	watchStem = 0x2 // matches the part of a component before a dot
)

// watchedNames are complete file or directory names.
var watchedNames = []string{
	// cloud
	".aws", ".azure", "gcloud", ".boto", "application_default_credentials.json",
	// ssh
	".ssh", "ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key", "ssh_host_dsa_key",
	// kube
	".kube", "kubernetes.io", "admin.conf", "kubelet.conf", "k3s.yaml",
	// system; the upper-case names are Windows files on a mounted disk
	"shadow", "shadow-", "gshadow", "gshadow-", "sudoers", "sudoers.d", "sam", "SAM",
	"ntds.dit", "NTDS.dit", "NTDS.DIT", "krb5.keytab",
	// app
	".env", "wp-config.php", "web.config", "Web.config", "appsettings.json", "database.yml",
	"settings.py", ".pgpass", ".my.cnf", "tomcat-users.xml",
	// token
	".git-credentials", ".netrc", ".npmrc", ".pypirc", ".docker", ".vault-token", "hosts.yml",
	// history
	".bash_history", ".zsh_history", ".python_history", ".mysql_history", ".psql_history",
}

// watchedStems also match with a suffix: ".env.production",
// "appsettings.Development.json".
var watchedStems = []string{".env", "appsettings"}

// sweepFiles are the /proc/<pid>/ files whose reads the kernel counts instead of
// reporting them one by one. The index is enum sc_sweep in bpf/records.h.
var sweepFiles = [...]string{1: "environ", 2: "cmdline", 3: "status", 4: "oom_score_adj"}

// watchTable builds the contents of the kernel's "watched" map.
func watchTable() map[uint64]uint32 {
	t := make(map[uint64]uint32, len(watchedNames)+len(sweepFiles))
	for _, n := range watchedNames {
		t[hashName(n)] |= watchName
	}
	for _, n := range watchedStems {
		t[hashName(n)] |= watchStem
	}
	for i, n := range sweepFiles {
		if n != "" {
			t[hashName(n)] |= uint32(i) << 8
		}
	}
	return t
}

// hashName is FNV-1a with 64 bits, as in the kernel program.
func hashName(s string) uint64 {
	h := uint64(0xcbf29ce484222325)
	for i := range len(s) {
		h = (h ^ uint64(s[i])) * 0x100000001b3
	}
	return h
}

// dropDirs are the directories in which new files are reported. The kernel
// program has the same list in in_drop_dir.
var dropDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/var/www/", "/srv/", "/usr/share/nginx/"}

func inDropDir(path string) bool {
	for _, d := range dropDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}
