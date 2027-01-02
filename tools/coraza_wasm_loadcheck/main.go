// coraza_wasm_loadcheck loads the production edge's WAF policy
// (eg-edge/waf.yml) the way the coraza-wasm module does, and runs a fixed set
// of requests through it (infra-qwet.19).
//
// The edge policy is failOpen: false, so one directive Coraza rejects makes
// the whole rule set fail to load and every request through eg-edge a 500.
// Static checks cannot see that; only loading the list in the same engine can.
//
// "The same engine" is pinned here, not borrowed: Coraza v3.3.3 and
// coraza-wasilibs v0.2.0 are what mdapi/coraza-wasm builds into the module
// (TinyGo cannot build a newer Coraza, see its README). coraza-extproc's
// loadcheck runs Coraza 3.8.1 and would accept a 3.8-only construct. The wasm
// build registers the wasilibs operators (@rx on RE2, @pm, @detectSQLi,
// @detectXSS); so does this loader. The rule tree is assembled with the same
// layout the image embeds, and the aliases (@crs-setup-conf, @owasp_crs/) are
// resolved by a copy of upstream's wasmplugin/fs.go, so the policy's directive
// list loads verbatim.
//
//	coraza_wasm_loadcheck -crs <CRS release dir> [-plugin <file>]... <waf.yml> <cases.tsv>
//
// cases.tsv: host <TAB> uri <TAB> body(or -) <TAB> expect(allow|block)
// [<TAB> base64(JSON object of request headers)] — coraza-extproc's format.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	wasilibs "github.com/corazawaf/coraza-wasilibs"
	"github.com/corazawaf/coraza/v3"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

type pluginList []string

func (p *pluginList) String() string     { return strings.Join(*p, ",") }
func (p *pluginList) Set(v string) error { *p = append(*p, v); return nil }

// errUsage marks bad input (exit 2) apart from a WAF that misbehaves (exit 1).
type errUsage struct{ error }

// run holds the whole program so its exit paths can be tested.
func run(args []string, out io.Writer) int {
	err := check(args, out)
	var u errUsage
	switch {
	case err == nil:
		return 0
	case errors.As(err, &u):
		fmt.Fprintln(out, "usage error:", err)
		return 2
	default:
		fmt.Fprintln(out, err)
		return 1
	}
}

func check(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("coraza_wasm_loadcheck", flag.ContinueOnError)
	fl.SetOutput(out)
	crs := fl.String("crs", "", "extracted OWASP CRS release (rules/, plugins/, crs-setup.conf.example)")
	var plugins pluginList
	fl.Var(&plugins, "plugin", "extra plugin file the image copies into crs/plugins/ (repeatable)")
	if err := fl.Parse(args); err != nil || fl.NArg() != 2 {
		return errUsage{fmt.Errorf("want -crs <dir> [-plugin <file>]... <waf.yml> <cases.tsv>")}
	}
	layout, err := imageLayout(*crs, plugins)
	if err != nil {
		return errUsage{err}
	}
	raw, err := os.ReadFile(fl.Arg(0))
	if err != nil {
		return errUsage{err}
	}
	directives, err := policyDirectives(raw)
	if err != nil {
		return errUsage{err}
	}
	cases, err := readCases(fl.Arg(1))
	if err != nil {
		return errUsage{err}
	}
	waf, err := load(wasmRoot(layout), directives)
	if err != nil {
		return fmt.Errorf("LOAD FAILED: %w", err)
	}
	fmt.Fprintf(out, "rule set loaded (%d directives)\n", len(directives))
	return report(waf, cases, out)
}

// load builds the WAF exactly as wasmplugin/plugin.go does: the directives
// joined by newlines, on the aliased root FS. Before that, every top-level
// Include must match at least one file: Coraza accepts a glob that matches
// nothing, and the rules it was meant to bring in are then silently absent.
func load(root fs.FS, directives []string) (coraza.WAF, error) {
	text := strings.Join(directives, "\n")
	for _, line := range strings.Split(text, "\n") {
		pat, ok := strings.CutPrefix(strings.TrimSpace(line), "Include ")
		if !ok {
			continue
		}
		pat = strings.TrimSpace(pat)
		if m, err := fs.Glob(root, pat); err != nil || len(m) == 0 {
			return nil, fmt.Errorf("Include %s matches no file in the image layout", pat)
		}
	}
	return coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(text))
}

func init() {
	// Same registration as coraza-proxy-wasm internal/operators (tinygo build).
	wasilibs.RegisterRX()
	wasilibs.RegisterPM()
	wasilibs.RegisterSQLi()
	wasilibs.RegisterXSS()
}
