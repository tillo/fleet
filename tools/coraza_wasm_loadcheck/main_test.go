package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeCRS lays out a release tarball the way coreruleset ships it: rules/,
// plugins/ and the setup example, plus files the image does NOT copy.
func fakeCRS(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	files := map[string]string{
		"crs-setup.conf.example":                   `SecAction "id:900990,phase:1,pass,nolog,setvar:tx.crs_setup_version=431"`,
		"rules/REQUEST-901-INITIALIZATION.conf":    `SecAction "id:901001,phase:1,pass,nolog,setvar:tx.init=1"`,
		"rules/REQUEST-930-LFI.conf":               `SecRule ARGS "@pmFromFile lfi-os-files.data" "id:930120,phase:2,deny,status:403"`,
		"rules/lfi-os-files.data":                  "etc/passwd\n",
		"rules/REQUEST-900-EXCLUSION.conf.example": "this is not a directive\n",
		"plugins/empty-config.conf":                `SecAction "id:9500001,phase:1,pass,nolog"`,
		"plugins/empty-before.conf":                `SecAction "id:9500002,phase:1,pass,nolog"`,
		"plugins/empty-after.conf":                 `SecAction "id:9500003,phase:1,pass,nolog"`,
		"plugins/README.md":                        "not copied",
		"tests/regression/x.yaml":                  "not copied",
	}
	for p, body := range files {
		full := filepath.Join(d, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func extraPlugin(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nextcloud-rule-exclusions-before.conf")
	if err := os.WriteFile(p, []byte(`SecAction "id:9508001,phase:1,pass,nolog"`), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestImageLayoutHoldsExactlyWhatTheDockerfileCopies(t *testing.T) {
	root, err := imageLayout(fakeCRS(t), []string{extraPlugin(t)})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	_ = fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			got = append(got, p)
		}
		return err
	})
	want := []string{
		"crs/REQUEST-901-INITIALIZATION.conf",
		"crs/REQUEST-930-LFI.conf",
		"crs/lfi-os-files.data",
		"crs/plugins/empty-after.conf",
		"crs/plugins/empty-before.conf",
		"crs/plugins/empty-config.conf",
		"crs/plugins/nextcloud-rule-exclusions-before.conf",
		"crs-setup.conf.example",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("layout:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestImageLayoutRefusesADirectoryThatIsNotACRSRelease(t *testing.T) {
	if _, err := imageLayout(t.TempDir(), nil); err == nil {
		t.Fatal("an empty directory must not pass as a CRS tree")
	}
}

func TestAliasesResolveLikeTheWasmModule(t *testing.T) {
	layout, err := imageLayout(fakeCRS(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	root := wasmRoot(layout)
	for alias, want := range map[string]string{
		"@crs-setup-conf":                     "tx.crs_setup_version",
		"@owasp_crs/REQUEST-930-LFI.conf":     "930120",
		"@owasp_crs/plugins/empty-after.conf": "9500003",
	} {
		b, err := fs.ReadFile(root, alias)
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s: %q %v", alias, b, err)
		}
	}
	ents, err := fs.ReadDir(root, "@owasp_crs/plugins")
	if err != nil || len(ents) != 3 {
		t.Errorf("ReadDir @owasp_crs/plugins = %d entries, %v", len(ents), err)
	}
	m, err := fs.Glob(root, "@owasp_crs/*-before.conf")
	if err != nil || len(m) != 0 {
		t.Errorf("crs/ holds no *-before.conf, glob gave %v %v", m, err)
	}
}

const policy = `apiVersion: v1
kind: ConfigMap
metadata: {name: decoy}
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyExtensionPolicy
metadata: {name: waf, namespace: eg-edge}
spec:
  wasm:
  - name: coraza
    config:
      directives_map:
        other: [SecRuleEngine Off]
        default:
        - SecRuleEngine On
        - |-
          SecRule ARGS "@rx x"
            "id:1,phase:1,pass"
      default_directives: default
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyExtensionPolicy
metadata: {name: wafoff, namespace: eg-edge}
spec: {}
`

func TestPolicyDirectivesAreTheDefaultListOfTheCorazaFilter(t *testing.T) {
	got, err := policyDirectives([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "SecRuleEngine On" || !strings.HasPrefix(got[1], "SecRule ARGS") {
		t.Fatalf("got %q", got)
	}
}

func TestPolicyWithoutACorazaFilterIsAnError(t *testing.T) {
	for _, p := range []string{
		"kind: EnvoyExtensionPolicy\nspec: {}\n",
		"kind: EnvoyExtensionPolicy\nspec:\n  wasm:\n  - name: coraza\n    config:\n      default_directives: missing\n      directives_map: {default: [a]}\n",
		"kind: EnvoyExtensionPolicy\nspec:\n  wasm:\n  - name: coraza\n    config:\n      default_directives: default\n      directives_map: {default: []}\n",
		"kind: [unclosed\n",
	} {
		if _, err := policyDirectives([]byte(p)); err == nil {
			t.Errorf("no error for %q", p)
		}
	}
}

func TestTwoCorazaPoliciesAreAmbiguous(t *testing.T) {
	one := "kind: EnvoyExtensionPolicy\nspec:\n  wasm:\n  - name: coraza\n    config:\n      default_directives: d\n      directives_map: {d: [SecRuleEngine On]}\n"
	if _, err := policyDirectives([]byte(one + "---\n" + one)); err == nil {
		t.Fatal("two Coraza filters in one file must be refused")
	}
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func livePolicy(directives ...string) string {
	var b strings.Builder
	b.WriteString("kind: EnvoyExtensionPolicy\nspec:\n  wasm:\n  - name: coraza\n    config:\n      default_directives: default\n      directives_map:\n        default:\n")
	for _, d := range directives {
		// block scalars: a list entry may hold several directives, one per line
		b.WriteString("        - |-\n          " + strings.ReplaceAll(d, "\n", "\n          ") + "\n")
	}
	return b.String()
}

func runWith(t *testing.T, pol, cases string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := run([]string{
		"-crs", fakeCRS(t), "-plugin", extraPlugin(t),
		writeFile(t, "waf.yml", pol), writeFile(t, "cases.tsv", cases),
	}, &out)
	return code, out.String()
}

const crsTail = "Include @crs-setup-conf\nInclude @owasp_crs/plugins/*-config.conf\nInclude @owasp_crs/plugins/*-before.conf\nInclude @owasp_crs/*.conf\nInclude @owasp_crs/plugins/*-after.conf"

func TestTheLivePolicyLoadsAndEveryCaseMatches(t *testing.T) {
	pol := livePolicy("SecRuleEngine On", "SecRequestBodyAccess On",
		`SecRule REQUEST_HEADERS:Host "@rx ^31\.3\.128\.50$" "id:1899,phase:1,deny,status:403"`, crsTail)
	code, out := runWith(t, pol,
		"# comment\n\nok.mdapi.ch\t/?q=hello\t-\tallow\n"+
			"ok.mdapi.ch\t/?f=etc/passwd\t-\tblock\n"+
			"31.3.128.50\t/\t-\tblock\n"+
			"ok.mdapi.ch\t/\tf=etc/passwd\tblock\n")
	if code != 0 || !strings.Contains(out, "rule set loaded") || !strings.Contains(out, "4/4 cases as expected") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestALookaroundStopsTheWholeRuleSet(t *testing.T) {
	// The 2026-11-24 outage shape: one Perl-only regex, the engine refuses
	// everything, and with failOpen: false every request is a 500.
	pol := livePolicy("SecRuleEngine On", `SecAuditLogRelevantStatus "^(?:5|4(?!04))"`, crsTail)
	code, out := runWith(t, pol, "ok.mdapi.ch\t/\t-\tallow\n")
	if code != 1 || !strings.Contains(out, "LOAD FAILED") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestAnIncludeThatMatchesNothingFails(t *testing.T) {
	// A glob with no match loads silently in Coraza: the rules it was meant
	// to bring in are simply absent. The loader refuses it.
	pol := livePolicy("SecRuleEngine On", "Include @owasp_crs/*-before.conf", crsTail)
	code, out := runWith(t, pol, "ok.mdapi.ch\t/\t-\tallow\n")
	if code != 1 || !strings.Contains(out, "@owasp_crs/*-before.conf matches no file") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestAWrongVerdictFails(t *testing.T) {
	pol := livePolicy("SecRuleEngine On", crsTail)
	code, out := runWith(t, pol, "ok.mdapi.ch\t/?f=etc/passwd\t-\tallow\n")
	if code != 1 || !strings.Contains(out, "FAIL block") || !strings.Contains(out, "0/1 cases") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestHeadersColumnReachesTheRules(t *testing.T) {
	pol := livePolicy("SecRuleEngine On",
		`SecRule REQUEST_HEADERS:X-Probe "@streq evil" "id:2,phase:1,deny,status:403"`, crsTail)
	// base64 of {"x-probe":"evil"}
	code, out := runWith(t, pol, "ok.mdapi.ch\t/\t-\tblock\teyJ4LXByb2JlIjoiZXZpbCJ9\n")
	if code != 0 {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestBadInputsAreUsageErrors(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"only-one"}, &out); code != 2 {
		t.Errorf("missing args: %d", code)
	}
	good := writeFile(t, "ok.yml", livePolicy("SecRuleEngine On"))
	okCases := writeFile(t, "ok.tsv", "h\t/\t-\tallow\n")
	if code := run([]string{"-crs", fakeCRS(t), "-nope", good, okCases}, &out); code != 2 {
		t.Errorf("an unknown flag must stop the run even with two args left: %d", code)
	}
	if code := run([]string{"-crs", t.TempDir(), "a", "b"}, &out); code != 2 {
		t.Errorf("bad CRS dir: %d", code)
	}
	if code := run([]string{"-crs", fakeCRS(t), "/nonexistent/waf.yml", "b"}, &out); code != 2 {
		t.Errorf("missing policy: %d", code)
	}
	pol := writeFile(t, "w.yml", livePolicy("SecRuleEngine On"))
	if code := run([]string{"-crs", fakeCRS(t), "-plugin", "/nonexistent.conf", pol, "b"}, &out); code != 2 {
		t.Errorf("missing plugin: %d", code)
	}
	for _, bad := range []string{"h\t/\t-\tmaybe\n", "h\t/\n", "h\t/\t-\tallow\t!!notbase64\n", "h\t/\t-\tallow\tWzFd\n"} {
		if code := run([]string{"-crs", fakeCRS(t), pol, writeFile(t, "c.tsv", bad)}, &out); code != 2 {
			t.Errorf("bad case %q: %d", bad, code)
		}
	}
	if code := run([]string{"-crs", fakeCRS(t), pol, "/nonexistent.tsv"}, &out); code != 2 {
		t.Errorf("missing cases: %d", code)
	}
	if code := run([]string{"-crs", fakeCRS(t), pol, writeFile(t, "e.tsv", "# only a comment\n")}, &out); code != 2 {
		t.Errorf("no cases: %d", code)
	}
}

func TestABodyIsSentAsAPost(t *testing.T) {
	pol := livePolicy("SecRuleEngine On",
		`SecRule REQUEST_METHOD "@streq POST" "id:3,phase:1,deny,status:403"`, crsTail)
	code, out := runWith(t, pol, "ok.mdapi.ch\t/\t-\tallow\nok.mdapi.ch\t/\tq=1\tblock\n")
	if code != 0 {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestABodyLimitRejectInterrupts(t *testing.T) {
	pol := livePolicy("SecRuleEngine On", "SecRequestBodyAccess On", "SecRequestBodyLimit 8",
		"SecRequestBodyLimitAction Reject", crsTail)
	code, out := runWith(t, pol, "ok.mdapi.ch\t/\tq=0123456789abcdef\tblock\n")
	if code != 0 {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestAMethodBeforeTheURIIsSentAsThatMethod(t *testing.T) {
	// "SEARCH /x" in the uri column: the method reaches the rules, so a
	// tx.allowed_methods list can be tested for WebDAV/CalDAV verbs.
	pol := livePolicy("SecRuleEngine On",
		`SecRule REQUEST_METHOD "@streq SEARCH" "id:4,phase:1,deny,status:403"`,
		`SecRule REQUEST_URI "!@streq /x" "id:5,phase:1,deny,status:403"`, crsTail)
	code, out := runWith(t, pol,
		"ok.mdapi.ch\tSEARCH /x\t-\tblock\n"+
			"ok.mdapi.ch\tPROPFIND /x\t-\tallow\n"+
			"ok.mdapi.ch\t/x\t-\tallow\n")
	if code != 0 || !strings.Contains(out, "SEARCH /x") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestABadMethodIsAUsageError(t *testing.T) {
	var out bytes.Buffer
	pol := writeFile(t, "w.yml", livePolicy("SecRuleEngine On"))
	for _, bad := range []string{"h\tget /\t-\tallow\n", "h\tGET  /\t-\tallow\n", "h\tGET\t-\tallow\n"} {
		if code := run([]string{"-crs", fakeCRS(t), pol, writeFile(t, "c.tsv", bad)}, &out); code != 2 {
			t.Errorf("bad case %q: %d", bad, code)
		}
	}
}
