package main

import (
	"fmt"
	"io"
	"sort"

	"github.com/miekg/dns"
)

func (e *qminEngine) recordPattern(code, severity, message string) {
	rec, ok := e.patterns[code]
	if !ok {
		rec = &qminPatternRecord{Code: code, Severity: severity, Messages: make(map[string]int)}
		e.patterns[code] = rec
	}
	if qminSeverityRank(severity) > qminSeverityRank(rec.Severity) {
		rec.Severity = severity
	}
	rec.Count++
	rec.Messages[message]++
}

func (e *qminEngine) recordLeaf(kind string, addresses []string, detail string) {
	e.leaves = append(e.leaves, qminLeaf{Kind: kind, Addresses: addresses, Detail: detail})
}

func qminSeverityRank(s string) int {
	switch s {
	case "OK":
		return 1
	case "WARN":
		return 2
	case "FAIL":
		return 3
	default:
		return 0
	}
}

func (e *qminEngine) PrintSummary(w io.Writer, target string) {
	codes := make([]string, 0, len(e.patterns))
	for code := range e.patterns {
		codes = append(codes, code)
	}
	sort.Slice(codes, func(i, j int) bool {
		ri := qminSeverityRank(e.patterns[codes[i]].Severity)
		rj := qminSeverityRank(e.patterns[codes[j]].Severity)
		if ri == rj {
			return codes[i] < codes[j]
		}
		return ri > rj
	})

	fmt.Fprintln(w, "Result patterns:")
	if len(codes) == 0 {
		fmt.Fprintln(w, "  (none)")
	}
	for _, code := range codes {
		rec := e.patterns[code]
		fmt.Fprintf(w, "  [%s] %s (%d)\n", rec.Severity, rec.Code, rec.Count)
		messages := make([]string, 0, len(rec.Messages))
		for msg := range rec.Messages {
			messages = append(messages, msg)
		}
		sort.Strings(messages)
		for _, msg := range messages {
			count := rec.Messages[msg]
			if count > 1 {
				fmt.Fprintf(w, "         - %s (x%d)\n", msg, count)
			} else {
				fmt.Fprintf(w, "         - %s\n", msg)
			}
		}
	}

	successLeaves := 0
	failureLeaves := 0
	for _, leaf := range e.leaves {
		if leaf.Kind == qminActSuccess {
			successLeaves++
		} else {
			failureLeaves++
		}
	}
	hasFail := false
	hasWarn := false
	for _, rec := range e.patterns {
		if rec.Severity == "FAIL" {
			hasFail = true
		}
		if rec.Severity == "WARN" {
			hasWarn = true
		}
	}

	fmt.Fprintln(w)
	switch {
	case successLeaves > 0 && failureLeaves > 0:
		fmt.Fprintf(w, "Overall: FAIL - mixed success/failure paths (%d success, %d failure); this name can fail depending on NS server responses\n", successLeaves, failureLeaves)
	case successLeaves > 0 && hasFail:
		fmt.Fprintln(w, "Overall: FAIL - inconsistent NS responses; resolution can depend on which NS server answers")
	case hasFail || failureLeaves > 0:
		fmt.Fprintf(w, "Overall: FAIL - qname minimisation did not produce a usable answer for %s\n", dns.Fqdn(target))
	case hasWarn:
		fmt.Fprintln(w, "Overall: WARNING - resolved, but suspicious or inconsistent NS responses were observed")
	case successLeaves > 0:
		fmt.Fprintln(w, "Overall: OK - resolved successfully")
	default:
		fmt.Fprintln(w, "Overall: FAIL - no result")
	}
}
