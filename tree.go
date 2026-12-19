package main

import (
	"fmt"
	"io"
)

func (e *qminEngine) terminalNode(code, severity, detail string) *qminTreeNode {
	label := code
	switch severity {
	case "FAIL":
		label = "FAIL: " + code
	case "WARN":
		label = "WARN: " + code
	case "OK":
		label = "OK: " + code
	}
	if detail != "" {
		label += " - " + detail
	}
	return &qminTreeNode{Header: "Result: " + label}
}

func printQminTree(w io.Writer, root *qminTreeNode) {
	printQminNode(w, root, "", true, true)
}

func printQminNode(w io.Writer, n *qminTreeNode, prefix string, isLast, isRoot bool) {
	if isRoot {
		fmt.Fprintln(w, n.Header)
	} else {
		connector := "├── "
		if isLast {
			connector = "└── "
		}
		fmt.Fprintln(w, prefix+connector+n.Header)
	}

	childPrefix := prefix
	if !isRoot {
		if isLast {
			childPrefix += "    "
		} else {
			childPrefix += "│   "
		}
	}

	total := len(n.Lines) + len(n.Children)
	index := 0
	for _, line := range n.Lines {
		index++
		connector := "├── "
		if index == total {
			connector = "└── "
		}
		fmt.Fprintln(w, childPrefix+connector+line)
	}
	for _, child := range n.Children {
		index++
		printQminNode(w, child, childPrefix, index == total, false)
	}
}
