package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

type extensionPolicy struct {
	Kind string `yaml:"kind"`
	Spec struct {
		Wasm []struct {
			Name   string `yaml:"name"`
			Config struct {
				DirectivesMap     map[string][]string `yaml:"directives_map"`
				DefaultDirectives string              `yaml:"default_directives"`
			} `yaml:"config"`
		} `yaml:"wasm"`
	} `yaml:"spec"`
}

// policyDirectives returns the directive list the module loads for its
// default WAF: directives_map[default_directives] of the one wasm filter named
// coraza in the file. Anything else in the file is ignored.
func policyDirectives(raw []byte) ([]string, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var found [][]string
	for {
		var p extensionPolicy
		err := dec.Decode(&p)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("policy YAML: %w", err)
		}
		if p.Kind != "EnvoyExtensionPolicy" {
			continue
		}
		for _, w := range p.Spec.Wasm {
			if w.Name != "coraza" {
				continue
			}
			ds := w.Config.DirectivesMap[w.Config.DefaultDirectives]
			if len(ds) == 0 {
				return nil, fmt.Errorf("coraza filter: directives_map has no list %q", w.Config.DefaultDirectives)
			}
			found = append(found, ds)
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("want exactly one coraza wasm filter, found %d", len(found))
	}
	return found[0], nil
}
