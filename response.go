package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

func (ex qminServerExecution) displayName() string {
	switch {
	case ex.Root:
		return fmt.Sprintf("root(%s)", ex.IP)
	case ex.Name != "" && ex.IP != "":
		return fmt.Sprintf("%s (%s)", ex.Name, ex.IP)
	case ex.Name != "":
		return ex.Name
	default:
		return ex.IP
	}
}

func summarizeQminAction(a qminAction) string {
	switch a.Kind {
	case qminActDelegation:
		return fmt.Sprintf("DELEGATION -> %s (%d NS)", a.Zone, len(a.Servers))
	case qminActNSAnswer:
		tag := "NS_ANSWER"
		if a.Authoritative {
			tag = "NS_ANSWER (AA)"
		}
		return fmt.Sprintf("%s -> %s (%d NS)", tag, a.Zone, len(a.Servers))
	case qminActSuccess:
		return "ANSWER -> " + strings.Join(a.Addresses, ", ")
	case qminActCname:
		return "CNAME -> " + a.Cname
	case qminActUnresolved:
		return "UNRESOLVABLE_NS: " + a.Detail
	default:
		if a.Detail != "" {
			return a.Kind + ": " + a.Detail
		}
		return a.Kind
	}
}

func groupQminExecutions(execs []qminServerExecution) []*qminActionGroup {
	var order []string
	m := make(map[string]*qminActionGroup)
	for i := range execs {
		a := execs[i].Action
		key := qminActionKey(a)
		g, ok := m[key]
		if !ok {
			g = &qminActionGroup{Key: key, Action: a}
			m[key] = g
			order = append(order, key)
		}
		g.Indices = append(g.Indices, i)
	}
	out := make([]*qminActionGroup, 0, len(order))
	for _, key := range order {
		out = append(out, m[key])
	}
	return out
}

func sortedQminAddresses(addrs []string) []string {
	out := append([]string(nil), addrs...)
	sort.Strings(out)
	return out
}

func qminActionKey(a qminAction) string {
	switch a.Kind {
	case qminActDelegation, qminActNSAnswer:
		return fmt.Sprintf("%s|%s|%s|%t", a.Kind, strings.ToLower(a.Zone), qminNameServersKey(a.Servers), a.Authoritative)
	case qminActSuccess:
		return a.Kind + "|" + strings.Join(sortedQminAddresses(a.Addresses), ",")
	case qminActCname:
		return a.Kind + "|" + strings.ToLower(a.Cname)
	case qminActUnresolved:
		return a.Kind + "|" + a.Detail
	default:
		return a.Kind
	}
}

func qminOutcomeClass(a qminAction) string {
	switch a.Kind {
	case qminActDelegation, qminActNSAnswer:
		return fmt.Sprintf("%s|%s|%s|%t", a.Kind, strings.ToLower(a.Zone), qminNameServersKey(a.Servers), a.Authoritative)
	case qminActSuccess:
		return a.Kind + "|" + strings.Join(sortedQminAddresses(a.Addresses), ",")
	case qminActCname:
		return a.Kind + "|" + strings.ToLower(a.Cname)
	default:
		return a.Kind
	}
}

func qminGroupServerNames(execs []qminServerExecution, group *qminActionGroup) string {
	names := make([]string, 0, len(group.Indices))
	for _, idx := range group.Indices {
		names = append(names, execs[idx].displayName())
	}
	return strings.Join(names, ", ")
}

func qminTerminalPattern(kind string) (string, string) {
	switch kind {
	case qminActNxdomain:
		return "NXDOMAIN", "FAIL"
	case qminActNodata:
		return "NODATA", "FAIL"
	case qminActTimeout:
		return "NS_TIMEOUT", "FAIL"
	case qminActServfail:
		return "NS_SERVFAIL", "FAIL"
	case qminActRefused:
		return "NS_REFUSED", "FAIL"
	case qminActError:
		return "NS_ERROR", "FAIL"
	case qminActUnresolved:
		return "UNRESOLVABLE_NS", "FAIL"
	case qminActUnexpectedCname:
		return "UNEXPECTED_CNAME_ON_NS_QUERY", "FAIL"
	case qminActLoop:
		return "RESOLUTION_LOOP", "FAIL"
	case qminActTruncated:
		return "TRUNCATED", "FAIL"
	default:
		return kind, "FAIL"
	}
}

func qminTerminalDetail(a qminAction, queryName string, qtype uint16, zone, servers string) string {
	base := fmt.Sprintf("query %s %s at %s", queryName, qminTypeName(qtype), zone)
	switch a.Kind {
	case qminActUnresolved:
		return base + ": " + a.Detail
	case qminActTimeout, qminActServfail, qminActRefused, qminActError:
		if a.Detail != "" {
			return fmt.Sprintf("%s: %s from %s (%s)", base, a.Kind, servers, a.Detail)
		}
		return fmt.Sprintf("%s: %s from %s", base, a.Kind, servers)
	default:
		if a.Detail != "" {
			return fmt.Sprintf("%s: %s (%s)", base, a.Kind, a.Detail)
		}
		return fmt.Sprintf("%s: %s", base, a.Kind)
	}
}

func analyzeQminResponse(zone, qname string, qtype uint16, r *dns.Msg, err error) qminAction {
	if err != nil {
		if isTimeoutError(err) {
			return qminAction{Kind: qminActTimeout, Detail: err.Error()}
		}
		return qminAction{Kind: qminActError, Detail: err.Error()}
	}
	if r == nil {
		return qminAction{Kind: qminActError, Detail: "empty DNS response"}
	}

	switch r.Rcode {
	case dns.RcodeSuccess:
	case dns.RcodeNameError:
		return qminAction{Kind: qminActNxdomain}
	case dns.RcodeServerFailure:
		return qminAction{Kind: qminActServfail}
	case dns.RcodeRefused:
		return qminAction{Kind: qminActRefused}
	default:
		rcode := dns.RcodeToString[r.Rcode]
		if rcode == "" {
			rcode = fmt.Sprintf("%d", r.Rcode)
		}
		return qminAction{Kind: qminActError, Detail: "RCODE " + rcode}
	}

	if qtype != dns.TypeCNAME {
		for _, rr := range r.Answer {
			if c, ok := rr.(*dns.CNAME); ok && sameDNSName(c.Hdr.Name, qname) {
				return qminAction{Kind: qminActCname, Cname: dns.Fqdn(c.Target), Zone: zone}
			}
		}
	}

	if qtype == dns.TypeNS {
		var nsNames []string
		seen := make(map[string]bool)
		for _, rr := range r.Answer {
			if ns, ok := rr.(*dns.NS); ok && sameDNSName(ns.Hdr.Name, qname) {
				key := strings.ToLower(dns.Fqdn(ns.Ns))
				if !seen[key] {
					seen[key] = true
					nsNames = append(nsNames, dns.Fqdn(ns.Ns))
				}
			}
		}
		if len(nsNames) > 0 {
			return qminAction{
				Kind:          qminActNSAnswer,
				Zone:          dns.Fqdn(qname),
				Servers:       buildQminNameServers(nsNames, r.Extra),
				Authoritative: r.Authoritative,
			}
		}
	} else {
		addrs := collectQminAddresses(r.Answer, qname, qtype)
		if len(addrs) > 0 {
			return qminAction{Kind: qminActSuccess, Addresses: addrs}
		}
	}

	if servers, owner, ok := findQminReferral(zone, qname, r.Ns, r.Extra); ok {
		return qminAction{Kind: qminActDelegation, Zone: owner, Servers: servers}
	}
	if hasQminSOA(r.Ns) {
		return qminAction{Kind: qminActNodata}
	}
	return qminAction{Kind: qminActNodata}
}

func collectQminAddresses(answer []dns.RR, qname string, qtype uint16) []string {
	var addrs []string
	seen := make(map[string]bool)
	for _, rr := range answer {
		var ip string
		switch a := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA && sameDNSName(a.Hdr.Name, qname) {
				ip = a.A.String()
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && sameDNSName(a.Hdr.Name, qname) {
				ip = a.AAAA.String()
			}
		}
		if ip != "" && !seen[ip] {
			seen[ip] = true
			addrs = append(addrs, ip)
		}
	}
	sort.Strings(addrs)
	return addrs
}

func findQminReferral(zone, qname string, auth, extra []dns.RR) ([]qminNameServer, string, bool) {
	byOwner := make(map[string][]string)
	ownerNames := make(map[string]string)
	for _, rr := range auth {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		owner := dns.Fqdn(ns.Hdr.Name)
		if !isDNSSubdomain(owner, qname) {
			continue
		}
		if sameDNSName(owner, zone) {
			continue
		}
		if !isDNSSubdomain(zone, owner) {
			continue
		}
		key := strings.ToLower(owner)
		ownerNames[key] = owner
		nsName := dns.Fqdn(ns.Ns)
		duplicate := false
		for _, existing := range byOwner[key] {
			if strings.EqualFold(existing, nsName) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			byOwner[key] = append(byOwner[key], nsName)
		}
	}
	if len(byOwner) == 0 {
		return nil, "", false
	}

	keys := make([]string, 0, len(byOwner))
	for key := range byOwner {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		li := dns.CountLabel(keys[i])
		lj := dns.CountLabel(keys[j])
		if li == lj {
			return keys[i] < keys[j]
		}
		return li > lj
	})
	best := keys[0]
	owner := ownerNames[best]
	return buildQminNameServers(byOwner[best], extra), owner, true
}

func buildQminNameServers(nsNames []string, extra []dns.RR) []qminNameServer {
	glueA := make(map[string]string)
	glueAAAA := make(map[string]string)
	for _, rr := range extra {
		switch a := rr.(type) {
		case *dns.A:
			key := strings.ToLower(dns.Fqdn(a.Hdr.Name))
			if _, ok := glueA[key]; !ok {
				glueA[key] = a.A.String()
			}
		case *dns.AAAA:
			key := strings.ToLower(dns.Fqdn(a.Hdr.Name))
			if _, ok := glueAAAA[key]; !ok {
				glueAAAA[key] = a.AAAA.String()
			}
		}
	}

	seen := make(map[string]bool)
	servers := make([]qminNameServer, 0, len(nsNames))
	for _, name := range nsNames {
		name = dns.Fqdn(name)
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		ip := glueA[key]
		if ip == "" {
			ip = glueAAAA[key]
		}
		servers = append(servers, qminNameServer{Name: name, IP: ip})
	}
	return servers
}

func qminNameServersKey(servers []qminNameServer) string {
	parts := make([]string, 0, len(servers))
	for _, s := range servers {
		parts = append(parts, strings.ToLower(dns.Fqdn(s.Name))+"@"+s.IP)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func hasQminSOA(rrs []dns.RR) bool {
	for _, rr := range rrs {
		if _, ok := rr.(*dns.SOA); ok {
			return true
		}
	}
	return false
}

func chooseQminAction(actions []qminAction, final bool) (qminAction, bool) {
	priority := func(a qminAction) int {
		switch a.Kind {
		case qminActSuccess:
			return 100
		case qminActCname:
			if final {
				return 90
			}
			return 10
		case qminActDelegation, qminActNSAnswer:
			return 80
		case qminActNodata:
			return 70
		case qminActNxdomain:
			return 50
		case qminActServfail:
			return 40
		case qminActRefused:
			return 35
		case qminActTimeout:
			return 30
		case qminActError:
			return 20
		case qminActUnresolved:
			return 15
		default:
			return 1
		}
	}
	best := -1
	var chosen qminAction
	for _, a := range actions {
		p := priority(a)
		if p > best {
			best = p
			chosen = a
		}
	}
	return chosen, best >= 0
}
