package main

import (
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

func newQminEngine(rootIP string, debug bool, query qminQueryFunc) *qminEngine {
	return newResolverEngine(rootIP, debug, true, true, query)
}

func newResolverEngine(rootIP string, debug, minimize, allNS bool, query qminQueryFunc) *qminEngine {
	if query == nil {
		query = defaultQminQuery
	}
	return &qminEngine{
		rootIP:         rootIP,
		debug:          debug,
		query:          query,
		minimize:       minimize,
		allNS:          allNS,
		maxDep:         qminMaxDepth,
		maxStep:        qminMaxSteps,
		maxNode:        qminMaxNodes,
		addrCache:      make(map[string]qminAddrResult),
		addrInProgress: make(map[string]bool),
		patterns:       make(map[string]*qminPatternRecord),
	}
}

func (e *qminEngine) Run(target string) *qminTreeNode {
	target = dns.Fqdn(strings.TrimSpace(target))
	e.patterns = make(map[string]*qminPatternRecord)
	e.leaves = nil
	e.nodeCount = 0

	root := &qminTreeNode{Header: ".", IsRoot: true}
	root.Children = []*qminTreeNode{e.resolveTargetNode(target, dns.TypeA, 0, nil)}
	return root
}

type qminResolveOutcome struct {
	node *qminTreeNode
	ok   bool
}

func (e *qminEngine) resolveTargetNode(target string, qtype uint16, depth int, cnameChain []string) *qminTreeNode {
	return e.resolveTargetNodeWithOutcome(target, qtype, depth, cnameChain).node
}

func (e *qminEngine) resolveTargetNodeWithOutcome(target string, qtype uint16, depth int, cnameChain []string) qminResolveOutcome {
	target = dns.Fqdn(target)
	key := strings.ToLower(target)
	for _, seen := range cnameChain {
		if strings.EqualFold(seen, key) {
			detail := fmt.Sprintf("CNAME loop involving %s", target)
			e.recordPattern("CNAME_LOOP", "FAIL", detail)
			e.recordLeaf(qminActLoop, nil, detail)
			return qminResolveOutcome{node: e.terminalNode("CNAME_LOOP", "FAIL", detail)}
		}
	}
	if depth > e.maxDep {
		detail := "resolution depth limit exceeded"
		e.recordPattern("DEPTH_LIMIT", "FAIL", detail)
		e.recordLeaf("DEPTH_LIMIT", nil, detail)
		return qminResolveOutcome{node: e.terminalNode("DEPTH_LIMIT", "FAIL", detail)}
	}
	if len(cnameChain) > qminMaxCname {
		detail := "too many CNAME redirections"
		e.recordPattern("CNAME_LOOP", "FAIL", detail)
		e.recordLeaf(qminActLoop, nil, detail)
		return qminResolveOutcome{node: e.terminalNode("CNAME_LOOP", "FAIL", detail)}
	}

	chain := append(append([]string(nil), cnameChain...), target)
	servers := []qminNameServer{{Name: ".", IP: e.rootIP, Root: true}}
	visited := make(map[string]bool)
	node, ok := e.resolveLoopOutcome(target, qtype, ".", servers, 0, visited, depth, chain, len(servers), qminMaxFallback)
	return qminResolveOutcome{node: node, ok: ok}
}

func (e *qminEngine) nextQuery(target string, labels []string, exposed int, finalType uint16) (string, uint16, bool) {
	if !e.minimize {
		return dns.Fqdn(target), finalType, true
	}
	if len(labels) == 0 {
		return dns.Fqdn(target), finalType, true
	}
	n := exposed + 1
	if n > len(labels) {
		n = len(labels)
	}
	name := strings.Join(labels[len(labels)-n:], ".") + "."
	if n == len(labels) {
		return name, finalType, true
	}
	return name, dns.TypeNS, false
}

func (e *qminEngine) selectServers(servers []qminNameServer) []qminNameServer {
	if e.allNS || len(servers) <= 1 {
		return servers
	}
	// In single-NS mode use the first server in the referral. Use --all-ns
	// (or the all-NS option) to inspect every server.
	return servers[:1]
}

func qminNSCountLabel(total, queried int) string {
	if queried == total {
		return fmt.Sprintf("%d NS", total)
	}
	return fmt.Sprintf("%d of %d NS", queried, total)
}

func (e *qminEngine) resolveLoop(target string, qtype uint16, zone string, servers []qminNameServer, exposed int, visited map[string]bool, depth int, cnameChain []string) *qminTreeNode {
	node, _ := e.resolveLoopOutcome(target, qtype, zone, servers, exposed, visited, depth, cnameChain, len(servers), qminMaxFallback)
	return node
}

func (e *qminEngine) resolveLoopOutcome(target string, qtype uint16, zone string, servers []qminNameServer, exposed int, visited map[string]bool, depth int, cnameChain []string, totalNS, fallbackBudget int) (*qminTreeNode, bool) {
	e.nodeCount++
	if e.nodeCount > e.maxNode {
		detail := "result tree became too large"
		e.recordPattern("TRUNCATED", "FAIL", detail)
		e.recordLeaf(qminActTruncated, nil, detail)
		return e.terminalNode("TRUNCATED", "FAIL", detail), false
	}
	if depth > e.maxDep {
		detail := "resolution depth limit exceeded"
		e.recordPattern("DEPTH_LIMIT", "FAIL", detail)
		e.recordLeaf("DEPTH_LIMIT", nil, detail)
		return e.terminalNode("DEPTH_LIMIT", "FAIL", detail), false
	}

	labels := dns.SplitDomainName(target)
	queryName, stepType, final := e.nextQuery(target, labels, exposed, qtype)

	stateKey := fmt.Sprintf("%s|%d|%s|%d|%s", strings.ToLower(zone), exposed, strings.ToLower(queryName), stepType, qminNameServersKey(servers))
	if visited[stateKey] {
		code := "RESOLUTION_LOOP"
		e.recordPattern(code, "FAIL", fmt.Sprintf("query %s %s at %s repeated", queryName, qminTypeName(stepType), zone))
		e.recordLeaf(qminActLoop, nil, "resolution loop")
		return e.terminalNode(code, "FAIL", fmt.Sprintf("query %s %s at %s repeated", queryName, qminTypeName(stepType), zone)), false
	}
	nextVisited := make(map[string]bool, len(visited)+1)
	for k, v := range visited {
		nextVisited[k] = v
	}
	nextVisited[stateKey] = true

	queryServers := e.selectServers(servers)
	if totalNS < len(servers) {
		totalNS = len(servers)
	}
	node := &qminTreeNode{
		Header: fmt.Sprintf("Query %s %s @ %s (%s)", queryName, qminTypeName(stepType), zone, qminNSCountLabel(totalNS, len(queryServers))),
	}

	if len(servers) == 0 {
		detail := fmt.Sprintf("query %s %s at %s has no NS servers", queryName, qminTypeName(stepType), zone)
		e.recordPattern("NO_NS_SERVERS", "FAIL", detail)
		e.recordLeaf("NO_NS_SERVERS", nil, detail)
		node.Children = append(node.Children, e.terminalNode("NO_NS_SERVERS", "FAIL", detail))
		return node, false
	}

	executions := e.executeQueries(zone, queryName, stepType, queryServers, depth)
	groups := groupQminExecutions(executions)

	// Different NS servers returning different answers is exactly the kind of
	// misconfiguration that makes qname minimisation fail intermittently.
	outcomeClasses := make(map[string]bool)
	for _, g := range groups {
		outcomeClasses[qminOutcomeClass(g.Action)] = true
	}
	if len(outcomeClasses) > 1 {
		e.recordPattern(
			"INCONSISTENT_NS_RESPONSES",
			"FAIL",
			fmt.Sprintf("query %s %s at %s: %d different responses among %d NS servers", queryName, qminTypeName(stepType), zone, len(outcomeClasses), len(executions)),
		)
	}

	stateResolved := false
	sameZoneAdvanceTried := false
	groupBranches := make(map[string]*qminTreeNode, len(groups))
	for _, group := range groups {
		action := group.Action
		serverNames := qminGroupServerNames(executions, group)
		var branch *qminTreeNode
		resolved := false

		switch action.Kind {
		case qminActDelegation, qminActNSAnswer:
			if len(action.Servers) == 0 {
				detail := fmt.Sprintf("query %s %s at %s: referral has no NS records", queryName, qminTypeName(stepType), zone)
				e.recordPattern("NO_NS_SERVERS", "FAIL", detail)
				e.recordLeaf("NO_NS_SERVERS", nil, detail)
				branch = e.terminalNode("NO_NS_SERVERS", "FAIL", detail)
				break
			}
			nextExposed := exposed + 1
			if final {
				// A referral for the full qname means the current server is a
				// parent of the zone we need. Retry the same query at the child.
				nextExposed = exposed
			}
			branch, resolved = e.resolveLoopOutcome(target, qtype, action.Zone, action.Servers, nextExposed, nextVisited, depth, cnameChain, len(action.Servers), fallbackBudget)

		case qminActNodata:
			if final {
				detail := fmt.Sprintf("query %s %s at %s: NODATA", queryName, qminTypeName(stepType), zone)
				e.recordPattern("NODATA", "FAIL", detail)
				e.recordLeaf(qminActNodata, nil, detail)
				branch = e.terminalNode("NODATA", "FAIL", detail)
				break
			}
			// The queried name is not a zone cut. Keep using the current zone's
			// servers and reveal one more label.
			sameZoneAdvanceTried = true
			branch, resolved = e.resolveLoopOutcome(target, qtype, zone, servers, exposed+1, nextVisited, depth, cnameChain, totalNS, fallbackBudget)

		case qminActCname:
			if !final {
				detail := fmt.Sprintf("query %s %s at %s: unexpected CNAME -> %s", queryName, qminTypeName(stepType), zone, action.Cname)
				e.recordPattern("UNEXPECTED_CNAME_ON_NS_QUERY", "FAIL", detail)
				e.recordLeaf(qminActUnexpectedCname, nil, detail)
				branch = e.terminalNode("UNEXPECTED_CNAME_ON_NS_QUERY", "FAIL", detail)
				break
			}
			resolvedOutcome := e.resolveTargetNodeWithOutcome(action.Cname, qtype, depth+1, cnameChain)
			branch = resolvedOutcome.node
			resolved = resolvedOutcome.ok

		case qminActSuccess:
			detail := strings.Join(action.Addresses, ", ")
			e.recordPattern("RESOLVED", "OK", fmt.Sprintf("%s %s -> %s", target, qminTypeName(qtype), detail))
			e.recordLeaf(qminActSuccess, action.Addresses, detail)
			branch = e.terminalNode("RESOLVED", "OK", detail)
			resolved = true

		default:
			code, severity := qminTerminalPattern(action.Kind)
			detail := qminTerminalDetail(action, queryName, stepType, zone, serverNames)
			e.recordPattern(code, severity, detail)
			e.recordLeaf(action.Kind, nil, detail)
			branch = e.terminalNode(code, severity, detail)
		}

		groupBranches[group.Key] = branch
		if resolved {
			stateResolved = true
		}
	}

	// Servers that returned the same response are collapsed into one branch.
	// A marker shows that the response was shared; servers with different
	// responses keep their own branch and continuation tree.
	for _, group := range groups {
		representative := executions[group.Indices[0]]
		header := fmt.Sprintf("%s: %s", representative.displayName(), summarizeQminAction(group.Action))
		if len(group.Indices) > 1 {
			header += fmt.Sprintf(" [same response: %d NS]", len(group.Indices))
		}
		serverNode := &qminTreeNode{Header: header}
		if branch := groupBranches[group.Key]; branch != nil {
			serverNode.Children = append(serverNode.Children, branch)
		}
		node.Children = append(node.Children, serverNode)
	}

	if !stateResolved && fallbackBudget > 0 {
		// First, in single-NS mode, backtrack to another NS server that was
		// returned with the same referral before giving up on this query.
		if !e.allNS && len(servers) > 1 {
			detail := fmt.Sprintf("query %s %s at %s failed; retrying with another NS server", queryName, qminTypeName(stepType), zone)
			e.recordPattern("QMIN_FALLBACK", "WARN", detail)
			fallbackNode := &qminTreeNode{Header: fmt.Sprintf("Fallback: retry %s %s @ %s with another NS", queryName, qminTypeName(stepType), zone)}
			child, resolved := e.resolveLoopOutcome(target, qtype, zone, servers[1:], exposed, nextVisited, depth, cnameChain, totalNS, fallbackBudget-1)
			fallbackNode.Children = append(fallbackNode.Children, child)
			node.Children = append(node.Children, fallbackNode)
			if resolved {
				stateResolved = true
			}
		}

		// Otherwise fall back to a less-minimised query at the current zone
		// and continue the search from there.
		if !stateResolved && !final && !sameZoneAdvanceTried {
			fallbackQuery, fallbackType, _ := e.nextQuery(target, labels, exposed+1, qtype)
			detail := fmt.Sprintf("query %s %s at %s failed; falling back to less-minimised query %s %s", queryName, qminTypeName(stepType), zone, fallbackQuery, qminTypeName(fallbackType))
			e.recordPattern("QMIN_FALLBACK", "WARN", detail)
			fallbackNode := &qminTreeNode{Header: fmt.Sprintf("Fallback: %s %s @ %s", fallbackQuery, qminTypeName(fallbackType), zone)}
			child, resolved := e.resolveLoopOutcome(target, qtype, zone, servers, exposed+1, nextVisited, depth, cnameChain, totalNS, fallbackBudget-1)
			fallbackNode.Children = append(fallbackNode.Children, child)
			node.Children = append(node.Children, fallbackNode)
			if resolved {
				stateResolved = true
			}
		}
	}

	return node, stateResolved
}

// executeQueries resolves server names and sends the same query to each usable
// server in parallel, returning the analyzed response for every execution.
func (e *qminEngine) executeQueries(zone, queryName string, qtype uint16, servers []qminNameServer, depth int) []qminServerExecution {
	executions := e.prepareServers(servers, depth)
	for i := range executions {
		exec := &executions[i]
		if exec.Unresolved != nil {
			exec.Action = *exec.Unresolved
			continue
		}
		if exec.IP == "" {
			exec.Action = qminAction{Kind: qminActError, Detail: "no address for NS"}
		}
	}

	var wg sync.WaitGroup
	for i := range executions {
		exec := &executions[i]
		if exec.Unresolved != nil || exec.IP == "" {
			continue
		}
		wg.Add(1)
		go func(idx int, server, ip string) {
			defer wg.Done()
			if e.debug {
				log.Printf("qmin query server=%s (%s) name=%s type=%s", server, ip, queryName, qminTypeName(qtype))
			}
			r, err := e.query(ip, queryName, qtype)
			if e.debug {
				if err != nil {
					log.Printf("qmin response server=%s (%s) name=%s err=%v", server, ip, queryName, err)
				} else if r != nil {
					log.Printf("qmin response server=%s (%s) name=%s\n%s", server, ip, queryName, r.String())
				}
			}
			executions[idx].Action = analyzeQminResponse(zone, queryName, qtype, r, err)
		}(i, exec.Name, exec.IP)
	}
	wg.Wait()
	return executions
}

func (e *qminEngine) prepareServers(servers []qminNameServer, depth int) []qminServerExecution {
	out := make([]qminServerExecution, 0, len(servers))
	for _, s := range servers {
		exec := qminServerExecution{
			Name: s.Name,
			IP:   s.IP,
			Root: s.Root,
		}
		switch {
		case s.Root:
			exec.Source = "root"
			if exec.IP == "" && isIPAddress(s.Name) {
				exec.IP = s.Name
			}
		case s.IP != "":
			exec.Source = "glue"
		case isIPAddress(s.Name):
			exec.IP = s.Name
			exec.Source = "trusted"
		default:
			if depth >= e.maxDep {
				act := qminAction{Kind: qminActUnresolved, Detail: fmt.Sprintf("%s (resolution depth limit)", s.Name)}
				exec.Unresolved = &act
				exec.Name = dns.Fqdn(s.Name)
				out = append(out, exec)
				continue
			}
			ar := e.resolveAddress(s.Name, depth+1)
			if ar.IP != "" {
				exec.IP = ar.IP
				exec.Source = "resolved"
			} else {
				detail := fmt.Sprintf("%s (%s", dns.Fqdn(s.Name), ar.Status)
				if ar.Detail != "" {
					detail += ": " + ar.Detail
				}
				detail += ")"
				act := qminAction{Kind: qminActUnresolved, Detail: detail}
				exec.Unresolved = &act
			}
		}
		if exec.Name != "" {
			exec.Name = dns.Fqdn(exec.Name)
		}
		out = append(out, exec)
	}
	return out
}
