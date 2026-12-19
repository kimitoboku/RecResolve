package main

import "time"

const (
	qminQueryTimeout = 2 * time.Second
	qminMaxDepth     = 24
	qminMaxSteps     = 96
	qminMaxNodes     = 4000
	qminMaxCname     = 12
	qminMaxFallback  = 8
)

const (
	qminActDelegation      = "DELEGATION"
	qminActNSAnswer        = "NS_ANSWER"
	qminActNodata          = "NODATA"
	qminActNxdomain        = "NXDOMAIN"
	qminActSuccess         = "ANSWER"
	qminActCname           = "CNAME"
	qminActServfail        = "SERVFAIL"
	qminActRefused         = "REFUSED"
	qminActTimeout         = "TIMEOUT"
	qminActError           = "ERROR"
	qminActUnresolved      = "UNRESOLVED_NS"
	qminActUnexpectedCname = "UNEXPECTED_CNAME"
	qminActLoop            = "LOOP"
	qminActTruncated       = "TRUNCATED"
)

type qminNameServer struct {
	Name string
	IP   string
	Root bool
}

type qminAction struct {
	Kind          string
	Zone          string
	Servers       []qminNameServer
	Addresses     []string
	Cname         string
	Detail        string
	Authoritative bool
}

type qminServerExecution struct {
	Name       string
	IP         string
	Source     string
	Root       bool
	Unresolved *qminAction
	Action     qminAction
}

type qminActionGroup struct {
	Key     string
	Action  qminAction
	Indices []int
}

type qminPatternRecord struct {
	Code     string
	Severity string
	Count    int
	Messages map[string]int
}

type qminLeaf struct {
	Kind      string
	Addresses []string
	Detail    string
}

type qminTreeNode struct {
	Header   string
	Lines    []string
	Children []*qminTreeNode
	IsRoot   bool
}

type qminAddrResult struct {
	IP     string
	Status string
	Detail string
}

type qminEngine struct {
	rootIP   string
	debug    bool
	query    qminQueryFunc
	minimize bool
	allNS    bool
	maxDep   int
	maxStep  int
	maxNode  int

	addrCache      map[string]qminAddrResult
	addrInProgress map[string]bool

	patterns  map[string]*qminPatternRecord
	leaves    []qminLeaf
	nodeCount int
}
