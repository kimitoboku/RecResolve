package main

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// resolveAddress resolves an NS hostname to an IPv4 address without emitting a
// tree. It uses the same qname minimisation process, but only needs one usable
// answer to be able to contact the NS server.
func (e *qminEngine) resolveAddress(name string, depth int) qminAddrResult {
	name = dns.Fqdn(name)
	if isIPAddress(name) {
		return qminAddrResult{IP: strings.TrimSpace(name), Status: "OK"}
	}
	key := strings.ToLower(name)
	if res, ok := e.addrCache[key]; ok {
		return res
	}
	if depth > e.maxDep {
		return qminAddrResult{Status: "DEPTH_LIMIT", Detail: "NS address resolution depth limit"}
	}
	if e.addrInProgress[key] {
		return qminAddrResult{Status: "LOOP", Detail: "NS address resolution loop"}
	}
	e.addrInProgress[key] = true
	res := e.resolveAddressIter(name, depth)
	delete(e.addrInProgress, key)
	if res.Status != "LOOP" && res.Status != "DEPTH_LIMIT" {
		e.addrCache[key] = res
	}
	return res
}

func (e *qminEngine) resolveAddressIter(name string, depth int) qminAddrResult {
	target := dns.Fqdn(name)
	labels := dns.SplitDomainName(target)
	zone := "."
	servers := []qminNameServer{{Name: ".", IP: e.rootIP, Root: true}}
	exposed := 0
	serverStart := 0
	chain := map[string]bool{strings.ToLower(target): true}
	visited := make(map[string]bool)

	// If a query fails, first try another NS server from the same referral
	// (single-NS mode), then retry with one more label exposed at the same
	// zone. This lets resolution recover from one broken/lame NS server.
	fallback := func(final bool) bool {
		if !e.allNS && serverStart+1 < len(servers) {
			serverStart++
			return true
		}
		if !final {
			exposed++
			serverStart = 0
			return true
		}
		return false
	}

	for step := 0; step < e.maxStep; step++ {
		queryName, stepType, final := e.nextQuery(target, labels, exposed, dns.TypeA)
		queryServers := e.selectServers(servers)
		if !e.allNS && len(servers) > 1 {
			if serverStart >= len(servers) {
				serverStart = len(servers) - 1
			}
			queryServers = servers[serverStart : serverStart+1]
		}
		stateKey := fmt.Sprintf("%s|%d|%s|%d|%s", strings.ToLower(zone), exposed, strings.ToLower(queryName), stepType, qminNameServersKey(queryServers))
		if visited[stateKey] {
			return qminAddrResult{Status: "LOOP", Detail: "query state repeated"}
		}
		visited[stateKey] = true

		executions := e.executeQueries(zone, queryName, stepType, queryServers, depth)
		anyUsable := false
		var unresolvedDetails []string
		for i := range executions {
			exec := &executions[i]
			if exec.Unresolved != nil {
				unresolvedDetails = append(unresolvedDetails, exec.Unresolved.Detail)
				continue
			}
			if exec.IP == "" {
				continue
			}
			anyUsable = true
		}
		if !anyUsable {
			if fallback(final) {
				continue
			}
			detail := strings.Join(unresolvedDetails, "; ")
			if detail == "" {
				detail = "no usable NS server"
			}
			return qminAddrResult{Status: "UNRESOLVABLE_NS", Detail: detail}
		}

		actions := make([]qminAction, 0, len(executions))
		for i := range executions {
			if executions[i].Unresolved != nil {
				actions = append(actions, *executions[i].Unresolved)
			} else if executions[i].IP != "" {
				actions = append(actions, executions[i].Action)
			}
		}
		if len(actions) == 0 {
			if fallback(final) {
				continue
			}
			return qminAddrResult{Status: "UNRESOLVABLE_NS", Detail: "no usable NS server"}
		}

		chosen, ok := chooseQminAction(actions, final)
		if !ok {
			if fallback(final) {
				continue
			}
			return qminAddrResult{Status: "NO_RESULT", Detail: "no usable response"}
		}

		switch chosen.Kind {
		case qminActSuccess:
			if len(chosen.Addresses) == 0 {
				if fallback(final) {
					continue
				}
				return qminAddrResult{Status: "NODATA", Detail: queryName}
			}
			return qminAddrResult{IP: chosen.Addresses[0], Status: "OK"}

		case qminActCname:
			if !final {
				if fallback(final) {
					continue
				}
				return qminAddrResult{Status: "UNEXPECTED_CNAME", Detail: chosen.Cname}
			}
			nextTarget := dns.Fqdn(chosen.Cname)
			nextKey := strings.ToLower(nextTarget)
			if chain[nextKey] || len(chain) >= qminMaxCname {
				return qminAddrResult{Status: "CNAME_LOOP", Detail: nextTarget}
			}
			chain[nextKey] = true
			target = nextTarget
			labels = dns.SplitDomainName(target)
			exposed = 0
			serverStart = 0
			zone = "."
			servers = []qminNameServer{{Name: ".", IP: e.rootIP, Root: true}}
			visited = make(map[string]bool)

		case qminActDelegation, qminActNSAnswer:
			if len(chosen.Servers) == 0 {
				if fallback(final) {
					continue
				}
				return qminAddrResult{Status: "NO_NS_SERVERS", Detail: queryName}
			}
			if !final {
				exposed++
			}
			serverStart = 0
			zone = chosen.Zone
			servers = chosen.Servers

		case qminActNodata:
			if final {
				if fallback(final) {
					continue
				}
				return qminAddrResult{Status: "NODATA", Detail: queryName}
			}
			exposed++
			serverStart = 0

		default:
			if fallback(final) {
				continue
			}
			detail := chosen.Detail
			if detail == "" {
				detail = queryName
			}
			return qminAddrResult{Status: chosen.Kind, Detail: detail}
		}
	}
	return qminAddrResult{Status: "LOOP", Detail: "too many qname minimisation steps"}
}
