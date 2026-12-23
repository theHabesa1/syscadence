package sensor

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

// kernelWatches is is_watched from bpf/syscadence.bpf.c in Go. It lets the tests
// check the watch list without a kernel.
func kernelWatches(table map[uint64]uint32, path string) bool {
	component := func(s string, flag uint32) bool { return table[hashName(s)]&flag != 0 }
	for _, c := range strings.Split(path, "/") {
		if component(c, watchName) {
			return true
		}
		for i := range len(c) {
			if c[i] == '.' && component(c[:i], watchStem) {
				return true
			}
		}
	}
	return false
}

// samples has at least one path for each pattern under "secrets" in the catalog.
var samples = []string{
	"/root/.aws/credentials", "/home/dev/.aws/config", "/home/dev/.azure/msal_token_cache.json",
	"/home/dev/.config/gcloud/credentials.db", "/root/.boto", "/opt/app/application_default_credentials.json",
	"/root/.ssh/id_rsa", "/root/.ssh/id_ed25519", "/home/dev/.ssh/authorized_keys", "/home/dev/.ssh/config",
	"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_dsa_key",
	"/root/.kube/config", "/var/run/secrets/kubernetes.io/serviceaccount/token",
	"/etc/kubernetes/admin.conf", "/etc/kubernetes/kubelet.conf", "/etc/rancher/k3s/k3s.yaml",
	"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/sudoers", "/etc/sudoers.d/90-cloud",
	"/mnt/c/Windows/System32/config/SAM", "/mnt/c/Windows/NTDS/ntds.dit", "/etc/krb5.keytab",
	"/srv/app/.env", "/srv/app/.env.production", "/var/www/html/wp-config.php", "/srv/site/web.config",
	"/srv/app/appsettings.json", "/srv/app/appsettings.Development.json", "/srv/app/config/database.yml",
	"/srv/app/settings.py", "/root/.pgpass", "/root/.my.cnf", "/opt/tomcat/conf/tomcat-users.xml",
	"/root/.git-credentials", "/root/.netrc", "/root/.npmrc", "/root/.pypirc", "/root/.docker/config.json",
	"/root/.vault-token", "/home/dev/.config/gh/hosts.yml",
	"/root/.bash_history", "/root/.zsh_history", "/root/.python_history", "/root/.mysql_history", "/root/.psql_history",
}

func TestWatchListCoversCatalog(t *testing.T) {
	cat, table := catalog.Default(), watchTable()
	for _, p := range samples {
		if cat.SecretKind(p) == "" {
			t.Errorf("sample %s is not a secret in the catalog", p)
		}
		if !kernelWatches(table, p) {
			t.Errorf("the kernel filter would not report %s", p)
		}
	}
	for kind, patterns := range cat.Secrets {
		if kind == "proc_env" {
			continue // counted as a sweep, see sweepFiles
		}
		for _, p := range patterns {
			re, matched := regexp.MustCompile("(?i)"+p), false
			for _, s := range samples {
				matched = matched || re.MatchString(s)
			}
			if !matched {
				t.Errorf("catalog pattern %s/%s has no sample: add one, and the name to watchedNames", kind, p)
			}
		}
	}
}

func TestWatchListSkipsEverydayFiles(t *testing.T) {
	table := watchTable()
	for _, p := range []string{
		"/etc/passwd", "/etc/ld.so.cache", "/usr/lib/x86_64-linux-gnu/libc.so.6", "/proc/self/status", "/proc/123/environ",
		"/usr/share/zoneinfo/Etc/UTC", "/home/dev/src/environ", "/tmp/x_0011aabb.txt", "/etc/shadowsocks", "/home/dev/.envrc", "", "/", "...",
	} {
		if kernelWatches(table, p) {
			t.Errorf("%q would be sent for nothing", p)
		}
	}
}

// The kernel program has its own copy of the directory list and of the flags.
func TestKernelSourceAgrees(t *testing.T) {
	b, err := os.ReadFile("../../bpf/syscadence.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	body := src[strings.Index(src, "in_drop_dir(const char *path)"):]
	body = body[:strings.Index(body, "\n}")]
	var dirs []string
	for _, m := range regexp.MustCompile(`HAS_PREFIX\(path, "([^"]+)"\)`).FindAllStringSubmatch(body, -1) {
		dirs = append(dirs, m[1])
	}
	if strings.Join(dirs, " ") != strings.Join(dropDirs, " ") {
		t.Errorf("kernel has %q, Go has %q", dirs, dropDirs)
	}
	for _, want := range []string{
		"#define WATCH_NAME       0x1 ", "#define WATCH_STEM       0x2 ", "(((v) >> 8) & 0xff)",
		"#define FNV_OFFSET       0xcbf29ce484222325ULL", "#define FNV_PRIME        0x100000001b3ULL",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the kernel source has no %q", want)
		}
	}
	// Every section must have a hook in the loader, and the other way round.
	hooks := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?s)SEC\("([^"]+)"\)\nint (?:BPF_PROG\()?(\w+)`).FindAllStringSubmatch(src, -1) {
		hooks[m[2]+" "+strings.TrimPrefix(m[1], "tracepoint/syscalls/sys_enter_")] = true
	}
	loader, err := os.ReadFile("run_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range regexp.MustCompile(`\{program: "(\w+)"(?:, syscall: "(\w+)")?`).FindAllStringSubmatch(string(loader), -1) {
		n++
		found := false
		for h := range hooks {
			name, section, _ := strings.Cut(h, " ")
			found = found || name == m[1] && (section == m[2] || m[2] == "" && strings.HasPrefix(section, "tp_btf/"))
		}
		if !found {
			t.Errorf("the loader's hook %s (%s) is not in the kernel source", m[1], m[2])
		}
	}
	if n == 0 || n != len(hooks) {
		t.Errorf("the loader has %d hooks, the kernel source has %d", n, len(hooks))
	}
}
