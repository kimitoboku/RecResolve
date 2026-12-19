package main

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

type fakeNS struct {
	name string
	ip   string
}

type fakeDNSCall struct {
	server string
	name   string
	qtype  uint16
}

type fakeDNS struct {
	mu        sync.Mutex
	responses map[string]*dns.Msg
	errors    map[string]error
	calls     []fakeDNSCall
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{
		responses: make(map[string]*dns.Msg),
		errors:    make(map[string]error),
	}
}

func fakeKey(server, name string, qtype uint16) string {
	return fmt.Sprintf("%s|%s|%d", server, strings.ToLower(dns.Fqdn(name)), qtype)
}

func (f *fakeDNS) set(server, name string, qtype uint16, msg *dns.Msg) {
	f.responses[fakeKey(server, name, qtype)] = msg
}

func (f *fakeDNS) setErr(server, name string, qtype uint16, err error) {
	f.errors[fakeKey(server, name, qtype)] = err
}

func (f *fakeDNS) query(server, name string, qtype uint16) (*dns.Msg, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeDNSCall{server: server, name: dns.Fqdn(name), qtype: qtype})
	f.mu.Unlock()

	key := fakeKey(server, name, qtype)
	if err, ok := f.errors[key]; ok {
		return nil, err
	}
	if msg, ok := f.responses[key]; ok {
		return msg, nil
	}
	return nil, fmt.Errorf("unexpected query: %s %s @ %s", name, qminTypeName(qtype), server)
}

func (f *fakeDNS) called(server, name string, qtype uint16) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, call := range f.calls {
		if call.server == server && strings.EqualFold(call.name, dns.Fqdn(name)) && call.qtype == qtype {
			return true
		}
	}
	return false
}

func newTestMsg(name string, qtype uint16, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	m.Rcode = rcode
	return m
}

func appendTestRR(t *testing.T, section *[]dns.RR, text string) {
	t.Helper()
	rr, err := dns.NewRR(text)
	if err != nil {
		t.Fatalf("cannot parse RR %q: %v", text, err)
	}
	*section = append(*section, rr)
}

func referralMsg(t *testing.T, qname string, qtype uint16, zone string, nss ...fakeNS) *dns.Msg {
	t.Helper()
	m := newTestMsg(qname, qtype, dns.RcodeSuccess)
	for _, ns := range nss {
		appendTestRR(t, &m.Ns, fmt.Sprintf("%s 300 IN NS %s", dns.Fqdn(zone), dns.Fqdn(ns.name)))
		if ns.ip != "" {
			appendTestRR(t, &m.Extra, fmt.Sprintf("%s 300 IN A %s", dns.Fqdn(ns.name), ns.ip))
		}
	}
	return m
}

func nsAnswerMsg(t *testing.T, qname string, nss ...fakeNS) *dns.Msg {
	t.Helper()
	m := newTestMsg(qname, dns.TypeNS, dns.RcodeSuccess)
	m.Authoritative = true
	for _, ns := range nss {
		appendTestRR(t, &m.Answer, fmt.Sprintf("%s 300 IN NS %s", dns.Fqdn(qname), dns.Fqdn(ns.name)))
		if ns.ip != "" {
			appendTestRR(t, &m.Extra, fmt.Sprintf("%s 300 IN A %s", dns.Fqdn(ns.name), ns.ip))
		}
	}
	return m
}

func addressAnswerMsg(t *testing.T, qname string, ips ...string) *dns.Msg {
	t.Helper()
	m := newTestMsg(qname, dns.TypeA, dns.RcodeSuccess)
	for _, ip := range ips {
		appendTestRR(t, &m.Answer, fmt.Sprintf("%s 300 IN A %s", dns.Fqdn(qname), ip))
	}
	return m
}

func cnameAnswerMsg(t *testing.T, qname, target string) *dns.Msg {
	t.Helper()
	m := newTestMsg(qname, dns.TypeA, dns.RcodeSuccess)
	appendTestRR(t, &m.Answer, fmt.Sprintf("%s 300 IN CNAME %s", dns.Fqdn(qname), dns.Fqdn(target)))
	return m
}

func nodataMsg(t *testing.T, qname string, qtype uint16, zone string) *dns.Msg {
	t.Helper()
	m := newTestMsg(qname, qtype, dns.RcodeSuccess)
	m.Authoritative = true
	appendTestRR(t, &m.Ns, fmt.Sprintf("%s 300 IN SOA ns.%s hostmaster.%s 1 60 60 3600 60", dns.Fqdn(zone), dns.Fqdn(zone), dns.Fqdn(zone)))
	return m
}

func nxdomainMsg(qname string, qtype uint16) *dns.Msg {
	return newTestMsg(qname, qtype, dns.RcodeNameError)
}

func timeoutErr() error {
	return &net.DNSError{Err: "i/o timeout", IsTimeout: true}
}

func renderTreeAndSummary(engine *qminEngine, tree *qminTreeNode, target string) string {
	var buf bytes.Buffer
	printQminTree(&buf, tree)
	buf.WriteString("\n")
	engine.PrintSummary(&buf, target)
	return buf.String()
}

func TestQminNormalResolutionQueriesAllNS(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "my.", dns.TypeNS, referralMsg(t, "my.", dns.TypeNS, "my.", fakeNS{"ns.my.", "10.0.0.2"}))
	f.set("10.0.0.2", "com.my.", dns.TypeNS, referralMsg(t, "com.my.", dns.TypeNS, "com.my.", fakeNS{"ns.com.my.", "10.0.0.3"}))
	f.set("10.0.0.3", "example.com.my.", dns.TypeNS, referralMsg(t, "example.com.my.", dns.TypeNS, "example.com.my.", fakeNS{"ns.example.com.my.", "10.0.0.4"}))
	f.set("10.0.0.4", "www.example.com.my.", dns.TypeA, addressAnswerMsg(t, "www.example.com.my.", "192.0.2.1"))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com.my")
	out := renderTreeAndSummary(engine, tree, "www.example.com.my")

	for _, want := range []struct {
		server string
		name   string
		qtype  uint16
	}{
		{rootIP, "my.", dns.TypeNS},
		{"10.0.0.2", "com.my.", dns.TypeNS},
		{"10.0.0.3", "example.com.my.", dns.TypeNS},
		{"10.0.0.4", "www.example.com.my.", dns.TypeA},
	} {
		if !f.called(want.server, want.name, want.qtype) {
			t.Errorf("expected query %s %s @ %s", want.name, qminTypeName(want.qtype), want.server)
		}
	}
	if rec := engine.patterns["RESOLVED"]; rec == nil {
		t.Fatalf("expected RESOLVED pattern, output:\n%s", out)
	}
	if rec := engine.patterns["INCONSISTENT_NS_RESPONSES"]; rec != nil {
		t.Fatalf("unexpected INCONSISTENT_NS_RESPONSES pattern: %+v", rec)
	}
	if !strings.Contains(out, "Overall: OK") {
		t.Fatalf("expected OK summary, got:\n%s", out)
	}
}

func TestQminDetectsInconsistentCNAMEAndDanglingNS(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"

	// Shared path: . -> my. -> com.my. -> hlb.com.my.
	f.set(rootIP, "my.", dns.TypeNS, referralMsg(t, "my.", dns.TypeNS, "my.", fakeNS{"ns.my.", "10.0.0.2"}))
	f.set("10.0.0.2", "com.my.", dns.TypeNS, referralMsg(t, "com.my.", dns.TypeNS, "com.my.", fakeNS{"ns.com.my.", "10.0.0.3"}))
	f.set("10.0.0.3", "hlb.com.my.", dns.TypeNS, referralMsg(t, "hlb.com.my.", dns.TypeNS, "hlb.com.my.",
		fakeNS{"good.hlb.com.my.", "10.0.0.4"},
		fakeNS{"bad.hlb.com.my.", "10.0.0.5"},
	))

	// One NS returns the new target, another returns the stale www.lb target.
	f.set("10.0.0.4", "www.hlb.com.my.", dns.TypeA, cnameAnswerMsg(t, "www.hlb.com.my.", "www.good.test."))
	f.set("10.0.0.5", "www.hlb.com.my.", dns.TypeA, cnameAnswerMsg(t, "www.hlb.com.my.", "www.lb.hlb.com.my."))

	// Resolution of the good CNAME target.
	f.set(rootIP, "test.", dns.TypeNS, referralMsg(t, "test.", dns.TypeNS, "test.", fakeNS{"ns.test.", "10.0.0.10"}))
	f.set("10.0.0.10", "good.test.", dns.TypeNS, referralMsg(t, "good.test.", dns.TypeNS, "good.test.", fakeNS{"ns.good.test.", "10.0.0.11"}))
	f.set("10.0.0.11", "www.good.test.", dns.TypeA, addressAnswerMsg(t, "www.good.test.", "192.0.2.10"))

	// qname minimisation reaches lb.hlb.com.my NS. The zone answers in the
	// ANSWER section (AA) with a dangling NS name.
	f.set("10.0.0.4", "lb.hlb.com.my.", dns.TypeNS, nsAnswerMsg(t, "lb.hlb.com.my.", fakeNS{"lc1.hlb.com.my.", ""}))
	f.set("10.0.0.5", "lb.hlb.com.my.", dns.TypeNS, nsAnswerMsg(t, "lb.hlb.com.my.", fakeNS{"lc1.hlb.com.my.", ""}))

	// lc1.hlb.com.my does not exist (NXDOMAIN).
	f.set("10.0.0.4", "lc1.hlb.com.my.", dns.TypeA, nxdomainMsg("lc1.hlb.com.my.", dns.TypeA))
	f.set("10.0.0.5", "lc1.hlb.com.my.", dns.TypeA, nxdomainMsg("lc1.hlb.com.my.", dns.TypeA))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.hlb.com.my")
	out := renderTreeAndSummary(engine, tree, "www.hlb.com.my")

	if !f.called("10.0.0.4", "www.hlb.com.my.", dns.TypeA) || !f.called("10.0.0.5", "www.hlb.com.my.", dns.TypeA) {
		t.Fatalf("expected both NS servers to be queried for www.hlb.com.my")
	}
	if !f.called("10.0.0.4", "lb.hlb.com.my.", dns.TypeNS) || !f.called("10.0.0.5", "lb.hlb.com.my.", dns.TypeNS) {
		t.Fatalf("expected both NS servers to be queried for the minimized lb.hlb.com.my NS query")
	}
	if rec := engine.patterns["INCONSISTENT_NS_RESPONSES"]; rec == nil {
		t.Fatalf("expected INCONSISTENT_NS_RESPONSES pattern, output:\n%s", out)
	}
	if rec := engine.patterns["UNRESOLVABLE_NS"]; rec == nil {
		t.Fatalf("expected UNRESOLVABLE_NS pattern, output:\n%s", out)
	}
	if rec := engine.patterns["RESOLVED"]; rec == nil {
		t.Fatalf("expected good branch to resolve, output:\n%s", out)
	}
	if !strings.Contains(out, "CNAME -> www.lb.hlb.com.my.") {
		t.Fatalf("expected tree to show the stale CNAME target, output:\n%s", out)
	}
	if !strings.Contains(out, "lc1.hlb.com.my.") || !strings.Contains(out, "NXDOMAIN") {
		t.Fatalf("expected dangling NS details, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: FAIL - mixed success/failure paths") {
		t.Fatalf("expected mixed success/failure summary, output:\n%s", out)
	}
}

func TestQminDetectsTimeoutAndInconsistentResponses(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "example.com.", dns.TypeNS, referralMsg(t, "example.com.", dns.TypeNS, "example.com.",
		fakeNS{"ns1.example.com.", "10.0.0.3"},
		fakeNS{"ns2.example.com.", "10.0.0.4"},
	))
	f.set("10.0.0.3", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1"))
	f.setErr("10.0.0.4", "www.example.com.", dns.TypeA, timeoutErr())

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if !f.called("10.0.0.3", "www.example.com.", dns.TypeA) || !f.called("10.0.0.4", "www.example.com.", dns.TypeA) {
		t.Fatalf("expected both NS servers to be queried")
	}
	if engine.patterns["NS_TIMEOUT"] == nil {
		t.Fatalf("expected NS_TIMEOUT pattern, output:\n%s", out)
	}
	if engine.patterns["INCONSISTENT_NS_RESPONSES"] == nil {
		t.Fatalf("expected INCONSISTENT_NS_RESPONSES pattern, output:\n%s", out)
	}
	if engine.patterns["RESOLVED"] == nil {
		t.Fatalf("expected successful path, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: FAIL - mixed success/failure paths") {
		t.Fatalf("expected mixed success/failure summary, output:\n%s", out)
	}
}

func TestQminAddressOrderIsNotInconsistent(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "example.com.", dns.TypeNS, referralMsg(t, "example.com.", dns.TypeNS, "example.com.",
		fakeNS{"ns1.example.com.", "10.0.0.3"},
		fakeNS{"ns2.example.com.", "10.0.0.4"},
	))
	f.set("10.0.0.3", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1", "192.0.2.2"))
	f.set("10.0.0.4", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.2", "192.0.2.1"))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if engine.patterns["INCONSISTENT_NS_RESPONSES"] != nil {
		t.Fatalf("same addresses in different order should not be inconsistent, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: OK") {
		t.Fatalf("expected OK summary, output:\n%s", out)
	}
}

func TestQminNodataIntermediateKeepsZoneAndContinues(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "example.com.", dns.TypeNS, nodataMsg(t, "example.com.", dns.TypeNS, "com."))
	f.set("10.0.0.2", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1"))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if !f.called("10.0.0.2", "www.example.com.", dns.TypeA) {
		t.Fatalf("expected query to continue at current zone after NODATA")
	}
	if !strings.Contains(out, "Overall: OK") {
		t.Fatalf("expected OK summary, output:\n%s", out)
	}
}

func TestQminNxdomain(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "example.com.", dns.TypeNS, nxdomainMsg("example.com.", dns.TypeNS))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if engine.patterns["NXDOMAIN"] == nil {
		t.Fatalf("expected NXDOMAIN pattern, output:\n%s", out)
	}
	if engine.patterns["RESOLVED"] != nil {
		t.Fatalf("did not expect RESOLVED pattern, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: FAIL") {
		t.Fatalf("expected FAIL summary, output:\n%s", out)
	}
}

func TestQminCnameLoop(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "example.com.", dns.TypeNS, referralMsg(t, "example.com.", dns.TypeNS, "example.com.", fakeNS{"ns.example.com.", "10.0.0.3"}))
	f.set("10.0.0.3", "www.example.com.", dns.TypeA, cnameAnswerMsg(t, "www.example.com.", "www.example.com."))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if engine.patterns["CNAME_LOOP"] == nil {
		t.Fatalf("expected CNAME_LOOP pattern, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: FAIL") {
		t.Fatalf("expected FAIL summary, output:\n%s", out)
	}
}

func TestNonMinimizedAllNSQueriesFullQnameAtEveryZone(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "www.example.com.", dns.TypeA, referralMsg(t, "www.example.com.", dns.TypeA, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "www.example.com.", dns.TypeA, referralMsg(t, "www.example.com.", dns.TypeA, "example.com.",
		fakeNS{"ns1.example.com.", "10.0.0.3"},
		fakeNS{"ns2.example.com.", "10.0.0.4"},
	))
	f.set("10.0.0.3", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1"))
	f.set("10.0.0.4", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1"))

	engine := newResolverEngine(rootIP, false, false, true, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if !f.called(rootIP, "www.example.com.", dns.TypeA) {
		t.Fatalf("expected full qname query at root")
	}
	if !f.called("10.0.0.2", "www.example.com.", dns.TypeA) {
		t.Fatalf("expected full qname query at com NS")
	}
	if !f.called("10.0.0.3", "www.example.com.", dns.TypeA) || !f.called("10.0.0.4", "www.example.com.", dns.TypeA) {
		t.Fatalf("expected full qname query at both authoritative NS servers")
	}
	if f.called(rootIP, "com.", dns.TypeNS) {
		t.Fatalf("non-minimized mode must not send minimized NS queries")
	}
	if engine.patterns["INCONSISTENT_NS_RESPONSES"] != nil {
		t.Fatalf("unexpected inconsistency, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: OK") {
		t.Fatalf("expected OK summary, output:\n%s", out)
	}
}

func TestNonMinimizedAllNSDetectsInconsistentNS(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "www.example.com.", dns.TypeA, referralMsg(t, "www.example.com.", dns.TypeA, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "www.example.com.", dns.TypeA, referralMsg(t, "www.example.com.", dns.TypeA, "example.com.",
		fakeNS{"ns1.example.com.", "10.0.0.3"},
		fakeNS{"ns2.example.com.", "10.0.0.4"},
	))
	f.set("10.0.0.3", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1"))
	f.setErr("10.0.0.4", "www.example.com.", dns.TypeA, timeoutErr())

	engine := newResolverEngine(rootIP, false, false, true, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if engine.patterns["INCONSISTENT_NS_RESPONSES"] == nil || engine.patterns["NS_TIMEOUT"] == nil {
		t.Fatalf("expected timeout and inconsistent patterns, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: FAIL - mixed success/failure paths") {
		t.Fatalf("expected mixed summary, output:\n%s", out)
	}
}

func TestNonMinimizedSingleNSQueriesOnlyOneServer(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "www.example.com.", dns.TypeA, referralMsg(t, "www.example.com.", dns.TypeA, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "www.example.com.", dns.TypeA, referralMsg(t, "www.example.com.", dns.TypeA, "example.com.",
		fakeNS{"ns1.example.com.", "10.0.0.3"},
		fakeNS{"ns2.example.com.", "10.0.0.4"},
	))
	f.set("10.0.0.3", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1"))

	engine := newResolverEngine(rootIP, false, false, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if !f.called("10.0.0.3", "www.example.com.", dns.TypeA) {
		t.Fatalf("expected first NS server to be queried")
	}
	if f.called("10.0.0.4", "www.example.com.", dns.TypeA) {
		t.Fatalf("single-NS mode must not query the second NS server")
	}
	if !strings.Contains(out, "1 of 2 NS") {
		t.Fatalf("expected tree to show single NS was selected, output:\n%s", out)
	}
}

func findQminTreeNode(n *qminTreeNode, seen map[*qminTreeNode]bool, match func(*qminTreeNode) bool) *qminTreeNode {
	if n == nil || seen[n] {
		return nil
	}
	seen[n] = true
	if match(n) {
		return n
	}
	for _, child := range n.Children {
		if found := findQminTreeNode(child, seen, match); found != nil {
			return found
		}
	}
	return nil
}

func TestQminAllNSTreeBranchesUnderEachServer(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.",
		fakeNS{"ns1.com.", "10.0.0.2"},
		fakeNS{"ns2.com.", "10.0.0.20"},
	))
	for _, server := range []string{"10.0.0.2", "10.0.0.20"} {
		f.set(server, "example.com.", dns.TypeNS, referralMsg(t, "example.com.", dns.TypeNS, "example.com.",
			fakeNS{"ns1.example.com.", "10.0.0.3"},
			fakeNS{"ns2.example.com.", "10.0.0.4"},
		))
	}
	f.set("10.0.0.3", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.1"))
	f.set("10.0.0.4", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.2"))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com")

	delegationQuery := findQminTreeNode(tree, make(map[*qminTreeNode]bool), func(n *qminTreeNode) bool {
		return strings.HasPrefix(n.Header, "Query example.com. NS @ com.")
	})
	if delegationQuery == nil {
		t.Fatal("expected minimized query node for example.com. NS")
	}
	if len(delegationQuery.Children) != 1 {
		t.Fatalf("identical NS responses should be collapsed into one branch, got %d", len(delegationQuery.Children))
	}
	for _, serverNode := range delegationQuery.Children {
		if !strings.Contains(serverNode.Header, "DELEGATION -> example.com.") {
			t.Fatalf("expected delegation under NS server, got %q", serverNode.Header)
		}
		if !strings.Contains(serverNode.Header, "[same response: 2 NS]") {
			t.Fatalf("expected same-response marker for collapsed NS servers, got %q", serverNode.Header)
		}
		if len(serverNode.Children) == 0 || !strings.HasPrefix(serverNode.Children[0].Header, "Query www.example.com. A @ example.com.") {
			t.Fatalf("expected continuation query under NS server %q, got %+v", serverNode.Header, serverNode.Children)
		}
	}

	finalQuery := findQminTreeNode(tree, make(map[*qminTreeNode]bool), func(n *qminTreeNode) bool {
		return strings.HasPrefix(n.Header, "Query www.example.com. A @ example.com.")
	})
	if finalQuery == nil {
		t.Fatal("expected final query node for www.example.com. A")
	}
	if len(finalQuery.Children) != 2 {
		t.Fatalf("expected one tree branch per NS server for final query, got %d", len(finalQuery.Children))
	}
	for _, serverNode := range finalQuery.Children {
		if strings.Contains(serverNode.Header, "same response") {
			t.Fatalf("different responses must not be marked as same response: %q", serverNode.Header)
		}
		if len(serverNode.Children) == 0 || !strings.HasPrefix(serverNode.Children[0].Header, "Result: OK: RESOLVED") {
			t.Fatalf("expected RESOLVED result under NS server %q, got %+v", serverNode.Header, serverNode.Children)
		}
	}
}

func TestQminFallbackAfterDanglingNSAnswer(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "my.", dns.TypeNS, referralMsg(t, "my.", dns.TypeNS, "my.", fakeNS{"ns.my.", "10.0.0.2"}))
	f.set("10.0.0.2", "com.my.", dns.TypeNS, referralMsg(t, "com.my.", dns.TypeNS, "com.my.", fakeNS{"ns.com.my.", "10.0.0.3"}))
	f.set("10.0.0.3", "hlb.com.my.", dns.TypeNS, referralMsg(t, "hlb.com.my.", dns.TypeNS, "hlb.com.my.",
		fakeNS{"ns.hlb.com.my.", "10.0.0.4"},
	))
	// qname minimisation asks for lb.hlb.com.my NS and follows the
	// authoritative NS answer to lc1.hlb.com.my.
	f.set("10.0.0.4", "lb.hlb.com.my.", dns.TypeNS, nsAnswerMsg(t, "lb.hlb.com.my.", fakeNS{"lc1.hlb.com.my.", ""}))
	f.set("10.0.0.4", "lc1.hlb.com.my.", dns.TypeA, nxdomainMsg("lc1.hlb.com.my.", dns.TypeA))
	// The parent zone can still answer the full qname.
	f.set("10.0.0.4", "www.lb.hlb.com.my.", dns.TypeA, addressAnswerMsg(t, "www.lb.hlb.com.my.", "192.0.2.50"))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.lb.hlb.com.my")
	out := renderTreeAndSummary(engine, tree, "www.lb.hlb.com.my")

	if !f.called("10.0.0.4", "lb.hlb.com.my.", dns.TypeNS) {
		t.Fatalf("expected minimized NS query for lb.hlb.com.my")
	}
	if !f.called("10.0.0.4", "www.lb.hlb.com.my.", dns.TypeA) {
		t.Fatalf("expected fallback full query for www.lb.hlb.com.my")
	}
	if engine.patterns["UNRESOLVABLE_NS"] == nil {
		t.Fatalf("expected UNRESOLVABLE_NS pattern, output:\n%s", out)
	}
	if engine.patterns["RESOLVED"] == nil {
		t.Fatalf("expected fallback to resolve, output:\n%s", out)
	}
	if engine.patterns["QMIN_FALLBACK"] == nil {
		t.Fatalf("expected QMIN_FALLBACK pattern, output:\n%s", out)
	}
	if !strings.Contains(out, "Fallback: www.lb.hlb.com.my. A @ hlb.com.my.") {
		t.Fatalf("expected fallback query in tree, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: FAIL - mixed success/failure paths") {
		t.Fatalf("expected mixed result summary, output:\n%s", out)
	}
}

func TestQminFallbackWhenMinimizedQueryErrors(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "example.com.", dns.TypeNS, newTestMsg("example.com.", dns.TypeNS, dns.RcodeRefused))
	f.set("10.0.0.2", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.60"))

	engine := newQminEngine(rootIP, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if !f.called("10.0.0.2", "example.com.", dns.TypeNS) {
		t.Fatalf("expected minimized NS query for example.com.")
	}
	if !f.called("10.0.0.2", "www.example.com.", dns.TypeA) {
		t.Fatalf("expected fallback full query for www.example.com.")
	}
	if engine.patterns["NS_REFUSED"] == nil || engine.patterns["RESOLVED"] == nil || engine.patterns["QMIN_FALLBACK"] == nil {
		t.Fatalf("expected NS_REFUSED, RESOLVED and QMIN_FALLBACK patterns, output:\n%s", out)
	}
	if !strings.Contains(out, "Overall: FAIL - mixed success/failure paths") {
		t.Fatalf("expected mixed result summary, output:\n%s", out)
	}
}

func TestQminSingleNSFallsBackToNextServerOnTimeout(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "com.", dns.TypeNS, referralMsg(t, "com.", dns.TypeNS, "com.", fakeNS{"ns.com.", "10.0.0.2"}))
	f.set("10.0.0.2", "example.com.", dns.TypeNS, referralMsg(t, "example.com.", dns.TypeNS, "example.com.",
		fakeNS{"ns1.example.com.", "10.0.0.3"},
		fakeNS{"ns2.example.com.", "10.0.0.4"},
	))
	f.setErr("10.0.0.3", "www.example.com.", dns.TypeA, timeoutErr())
	f.set("10.0.0.4", "www.example.com.", dns.TypeA, addressAnswerMsg(t, "www.example.com.", "192.0.2.61"))

	engine := newResolverEngine(rootIP, false, true, false, f.query)
	tree := engine.Run("www.example.com")
	out := renderTreeAndSummary(engine, tree, "www.example.com")

	if !f.called("10.0.0.3", "www.example.com.", dns.TypeA) || !f.called("10.0.0.4", "www.example.com.", dns.TypeA) {
		t.Fatalf("expected fallback to query the next NS server after timeout")
	}
	if engine.patterns["NS_TIMEOUT"] == nil || engine.patterns["RESOLVED"] == nil || engine.patterns["QMIN_FALLBACK"] == nil {
		t.Fatalf("expected NS_TIMEOUT, RESOLVED and QMIN_FALLBACK patterns, output:\n%s", out)
	}
}

func TestQminAddressResolutionFallsBackToNextServer(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "my.", dns.TypeNS, referralMsg(t, "my.", dns.TypeNS, "my.", fakeNS{"ns.my.", "10.0.0.2"}))
	f.set("10.0.0.2", "com.my.", dns.TypeNS, referralMsg(t, "com.my.", dns.TypeNS, "com.my.", fakeNS{"ns.com.my.", "10.0.0.3"}))
	f.set("10.0.0.3", "hlb.com.my.", dns.TypeNS, referralMsg(t, "hlb.com.my.", dns.TypeNS, "hlb.com.my.",
		fakeNS{"ns1.hlb.com.my.", "10.0.0.4"},
		fakeNS{"ns2.hlb.com.my.", "10.0.0.5"},
	))
	f.setErr("10.0.0.4", "lc1.hlb.com.my.", dns.TypeA, timeoutErr())
	f.set("10.0.0.5", "lc1.hlb.com.my.", dns.TypeA, nxdomainMsg("lc1.hlb.com.my.", dns.TypeA))

	engine := newResolverEngine(rootIP, false, true, false, f.query)
	res := engine.resolveAddress("lc1.hlb.com.my.", 0)

	if res.Status != "NXDOMAIN" {
		t.Fatalf("expected NXDOMAIN after fallback to next NS, got %+v", res)
	}
	if !f.called("10.0.0.4", "lc1.hlb.com.my.", dns.TypeA) || !f.called("10.0.0.5", "lc1.hlb.com.my.", dns.TypeA) {
		t.Fatalf("expected both NS servers to be tried during address resolution")
	}
}

func TestQminSingleNSQueriesOnlyOneServer(t *testing.T) {
	f := newFakeDNS()
	const rootIP = "10.0.0.1"
	f.set(rootIP, "my.", dns.TypeNS, referralMsg(t, "my.", dns.TypeNS, "my.", fakeNS{"ns.my.", "10.0.0.2"}))
	f.set("10.0.0.2", "com.my.", dns.TypeNS, referralMsg(t, "com.my.", dns.TypeNS, "com.my.", fakeNS{"ns.com.my.", "10.0.0.3"}))
	f.set("10.0.0.3", "example.com.my.", dns.TypeNS, referralMsg(t, "example.com.my.", dns.TypeNS, "example.com.my.",
		fakeNS{"ns1.example.com.my.", "10.0.0.4"},
		fakeNS{"ns2.example.com.my.", "10.0.0.5"},
	))
	f.set("10.0.0.4", "www.example.com.my.", dns.TypeA, addressAnswerMsg(t, "www.example.com.my.", "192.0.2.1"))

	engine := newResolverEngine(rootIP, false, true, false, f.query)
	tree := engine.Run("www.example.com.my")
	out := renderTreeAndSummary(engine, tree, "www.example.com.my")

	if !f.called("10.0.0.4", "www.example.com.my.", dns.TypeA) {
		t.Fatalf("expected first NS server to be queried")
	}
	if f.called("10.0.0.5", "www.example.com.my.", dns.TypeA) {
		t.Fatalf("single-NS qmin mode must not query the second NS server")
	}
	if !strings.Contains(out, "1 of 2 NS") {
		t.Fatalf("expected tree to show single NS was selected, output:\n%s", out)
	}
}
