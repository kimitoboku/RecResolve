package main

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

type qminQueryFunc func(server, name string, qtype uint16) (*dns.Msg, error)

func defaultQminQuery(server, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false

	c := &dns.Client{Timeout: qminQueryTimeout}
	r, _, err := c.Exchange(m, net.JoinHostPort(server, "53"))
	if err != nil {
		return nil, err
	}
	if r != nil && r.Truncated {
		tc := &dns.Client{Timeout: qminQueryTimeout, Net: "tcp"}
		r2, _, err2 := tc.Exchange(m, net.JoinHostPort(server, "53"))
		if err2 == nil && r2 != nil {
			return r2, nil
		}
	}
	return r, nil
}

func qminTypeName(t uint16) string {
	if name, ok := dns.TypeToString[t]; ok {
		return name
	}
	return fmt.Sprintf("TYPE%d", t)
}

func sameDNSName(a, b string) bool {
	return strings.EqualFold(dns.Fqdn(a), dns.Fqdn(b))
}

func isDNSSubdomain(parent, child string) bool {
	p := strings.TrimSuffix(strings.ToLower(dns.Fqdn(parent)), ".")
	c := strings.TrimSuffix(strings.ToLower(dns.Fqdn(child)), ".")
	if p == "" {
		return true
	}
	return c == p || strings.HasSuffix(c, "."+p)
}

func isIPAddress(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}

func isTimeoutError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout")
}

func formatRRValue(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.NS:
		return v.Ns
	case *dns.CNAME:
		return v.Target
	case *dns.PTR:
		return v.Ptr
	case *dns.SOA:
		return v.Ns
	}
	fields := strings.Fields(rr.String())
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}
