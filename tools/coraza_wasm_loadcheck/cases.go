package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/textproto"
	"os"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3"
)

type verdict string

const (
	allow verdict = "allow"
	block verdict = "block"
)

type tcase struct {
	host, method, uri, body string
	expect                  verdict
	headers                 map[string]string
}

func readCases(path string) ([]tcase, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []tcase
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		c, err := parseCase(line)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no case", path)
	}
	return out, nil
}

func parseCase(line string) (tcase, error) {
	p := strings.Split(line, "\t")
	if (len(p) != 4 && len(p) != 5) || (p[3] != string(allow) && p[3] != string(block)) {
		return tcase{}, fmt.Errorf("bad case line: %q", line)
	}
	method, uri, err := parseTarget(p[1], p[2])
	if err != nil {
		return tcase{}, fmt.Errorf("bad uri column in %q: %w", line, err)
	}
	c := tcase{host: p[0], method: method, uri: uri, body: p[2], expect: verdict(p[3])}
	if len(p) == 5 {
		raw, err := base64.StdEncoding.DecodeString(p[4])
		if err == nil {
			err = json.Unmarshal(raw, &c.headers)
		}
		if err != nil {
			return tcase{}, fmt.Errorf("bad header column in %q: %w", line, err)
		}
	}
	return c, nil
}

// target is the uri column: "/path" or "METHOD /path". With no method a
// case is a GET, or a POST when it carries a body.
var target = regexp.MustCompile(`^(?:([A-Z]+) )?(/\S*)$`)

func parseTarget(col, body string) (method, uri string, err error) {
	m := target.FindStringSubmatch(col)
	if m == nil {
		return "", "", fmt.Errorf("want /path or METHOD /path, got %q", col)
	}
	method, uri = m[1], m[2]
	if method == "" {
		method = "GET"
		if body != "-" {
			method = "POST"
		}
	}
	return method, uri, nil
}

func report(waf coraza.WAF, cases []tcase, out io.Writer) error {
	failed := 0
	for _, c := range cases {
		got := judge(waf, c)
		mark := "ok  "
		if got != c.expect {
			mark = "FAIL"
			failed++
		}
		fmt.Fprintf(out, "%s %-5s %-24s %s %s\n", mark, got, c.host, c.method, c.uri)
	}
	fmt.Fprintf(out, "%d/%d cases as expected\n", len(cases)-failed, len(cases))
	if failed > 0 {
		return fmt.Errorf("%d case(s) disagree", failed)
	}
	return nil
}

func requestHeaders(c tcase) map[string]string {
	h := map[string]string{"Host": c.host, "User-Agent": "coraza_wasm_loadcheck", "Accept": "*/*"}
	if c.body != "-" {
		h["Content-Type"] = "application/x-www-form-urlencoded"
	}
	for k, v := range c.headers {
		h[textproto.CanonicalMIMEHeaderKey(k)] = v
	}
	return h
}

func judge(waf coraza.WAF, c tcase) verdict {
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("10.52.0.1", 40000, "192.168.1.68", 443)
	tx.ProcessURI(c.uri, c.method, "HTTP/1.1")
	for k, v := range requestHeaders(c) {
		tx.AddRequestHeader(k, v)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return block
	}
	if c.body != "-" {
		// An interruption here is kept by the transaction and returned by
		// ProcessRequestBody (coraza v3.3.3 transaction.go: "preexisting
		// interruption"), so one check covers both.
		_, _, _ = tx.WriteRequestBody([]byte(c.body))
	}
	if it, _ := tx.ProcessRequestBody(); it != nil {
		return block
	}
	return allow
}
