package main

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing/fstest"
)

// imageLayout reproduces the rule tree mdapi/coraza-wasm embeds as
// wasmplugin/rules (its Dockerfile, "CRS, hash-checked, replacing the copy"):
//
//	crs/*.conf crs/*.data             <- CRS rules/
//	crs/plugins/*-{config,before,after}.conf <- CRS plugins/, then extra plugins
//	crs-setup.conf.example            <- CRS crs-setup.conf.example
//
// Upstream's other embedded files (coraza.conf-recommended, ftw-config) are
// left out: the edge policy does not include them, and a policy that starts
// to will fail here instead of passing on a file this tree lacks.
func imageLayout(crsDir string, extraPlugins []string) (fs.FS, error) {
	m := fstest.MapFS{}
	add := func(dst, src string) error {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		m[dst] = &fstest.MapFile{Data: b, Mode: 0o444}
		return nil
	}
	if err := add("crs-setup.conf.example", filepath.Join(crsDir, "crs-setup.conf.example")); err != nil {
		return nil, fmt.Errorf("not a CRS release: %w", err)
	}
	copies := []struct{ glob, dst string }{
		{"rules/*.conf", "crs"}, {"rules/*.data", "crs"},
		{"plugins/*-config.conf", "crs/plugins"},
		{"plugins/*-before.conf", "crs/plugins"},
		{"plugins/*-after.conf", "crs/plugins"},
	}
	for _, c := range copies {
		srcs, _ := filepath.Glob(filepath.Join(crsDir, c.glob)) // pattern is constant: no ErrBadPattern
		for _, s := range srcs {
			if err := add(path.Join(c.dst, filepath.Base(s)), s); err != nil {
				return nil, err
			}
		}
	}
	for _, p := range extraPlugins {
		if err := add(path.Join("crs/plugins", filepath.Base(p)), p); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// wasmRoot is coraza-proxy-wasm wasmplugin/fs.go (Apache-2.0, OWASP Coraza
// contributors) at the commit mdapi/coraza-wasm pins: the same file and
// directory aliases over the embedded tree.
func wasmRoot(rules fs.FS) fs.FS {
	return &rulesFS{
		rules,
		map[string]string{
			"@recommended-conf":    "coraza.conf-recommended.conf",
			"@demo-conf":           "coraza-demo.conf",
			"@crs-setup-demo-conf": "crs-setup.conf.example",
			"@ftw-conf":            "ftw-config.conf",
			"@crs-setup-conf":      "crs-setup.conf.example",
		},
		map[string]string{
			"@owasp_crs": "crs",
		},
	}
}

type rulesFS struct {
	fs           fs.FS
	filesMapping map[string]string
	dirsMapping  map[string]string
}

func (r rulesFS) Open(name string) (fs.File, error) {
	return r.fs.Open(r.mapPath(name))
}

func (r rulesFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if dst, ok := r.dirAlias(name); ok {
		return fs.ReadDir(r.fs, dst)
	}
	return fs.ReadDir(r.fs, name)
}

func (r rulesFS) ReadFile(name string) ([]byte, error) {
	return fs.ReadFile(r.fs, r.mapPath(name))
}

// dirAlias resolves "@owasp_crs" and "@owasp_crs/<rest>". Upstream's mapPath
// first skips names without a "/"; that guard changes no result (a dir alias
// match on a file path needs the "/" anyway) and is left out here.
func (r rulesFS) dirAlias(name string) (string, bool) {
	for a, dst := range r.dirsMapping {
		if name == a {
			return dst, true
		}
		if rest, ok := strings.CutPrefix(name, a+"/"); ok {
			return dst + "/" + rest, true
		}
	}
	return "", false
}

func (r rulesFS) mapPath(p string) string {
	if dst, ok := r.dirAlias(p); ok {
		return dst
	}
	if dst, ok := r.filesMapping[p]; ok {
		return dst
	}
	return p
}
