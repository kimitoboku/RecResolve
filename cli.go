package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/miekg/dns"
	"github.com/urfave/cli"
)

const (
	Version = "0.1.0"
)

var (
	root      string
	debug     bool
	fool      bool
	qminMode  bool
	allNSMode bool
)

// runTreeMode is the common entry point for rec/qmin display. Both commands
// share the same tree renderer and result summary; the options only control
// whether QNAME minimisation and all-NS querying are enabled.
func runTreeMode(target string, minimize, allNS bool) {
	target = strings.TrimSpace(target)
	if target == "" {
		fmt.Fprintln(os.Stderr, "a hostname is required")
		return
	}
	if debug {
		log.SetFlags(log.Llongfile)
	}
	engine := newResolverEngine(root, debug, minimize, allNS, defaultQminQuery)
	tree := engine.Run(target)

	title := "Iterative resolution tree"
	if minimize {
		title = "QNAME minimisation tree"
	}
	mode := "single NS"
	if allNS {
		mode = "all NS"
	}
	fmt.Printf("%s for %s (A, %s)\n", title, dns.Fqdn(target), mode)
	printQminTree(os.Stdout, tree)
	fmt.Println()
	engine.PrintSummary(os.Stdout, target)
}

// newCLIApp builds the command line application. The actual process entry
// point in main.go only runs it.
func newCLIApp() *cli.App {
	app := cli.NewApp()
	app.Usage = "It is a tool to see Iterative Search of the DNS is how to."
	app.Version = Version

	app.Commands = []cli.Command{
		{
			Name:    "rec",
			Aliases: []string{"r"},
			Usage:   "Iterative Search and print a tree",
			Flags: []cli.Flag{
				cli.BoolFlag{
					Name:  "qname-minimisation, qmin, qm",
					Usage: "Use QNAME minimisation",
				},
				cli.BoolFlag{
					Name:  "all-ns, allns, all",
					Usage: "Query every encountered NS server and print a tree",
				},
			},
			Action: func(c *cli.Context) {
				if debug {
					log.SetFlags(log.Llongfile)
				}
				minimize := qminMode || c.Bool("qname-minimisation")
				allNS := allNSMode || c.Bool("all-ns")
				runTreeMode(c.Args().First(), minimize, allNS)
			},
		},
		{
			Name:    "norec",
			Aliases: []string{"n"},
			Usage:   "No Iterative Search",
			Action: func(c *cli.Context) {
				if debug {
					log.SetFlags(log.Llongfile)
				}
				if qminMode || allNSMode {
					runTreeMode(c.Args().First(), qminMode, allNSMode)
					return
				}
				noRecRsolve(c.Args().First(), root)
			},
		},
		{
			Name:    "qmin",
			Aliases: []string{"qm", "qname", "qname-minimisation", "qname-minimization"},
			Usage:   "Resolve a name using QNAME minimisation and print a tree",
			Flags: []cli.Flag{
				cli.BoolFlag{
					Name:  "all-ns, allns, all",
					Usage: "Query every encountered NS server instead of a single NS",
				},
			},
			Action: func(c *cli.Context) {
				if debug {
					log.SetFlags(log.Llongfile)
				}
				runTreeMode(c.Args().First(), true, allNSMode || c.Bool("all-ns"))
			},
		},
	}

	app.Action = func(c *cli.Context) {
		if qminMode || allNSMode {
			if debug {
				log.SetFlags(log.Llongfile)
			}
			if c.NArg() == 0 {
				fmt.Fprintln(os.Stderr, "a hostname is required")
				return
			}
			runTreeMode(c.Args().First(), qminMode, allNSMode)
			return
		}
		cli.ShowAppHelp(c)
	}

	app.Flags = []cli.Flag{
		cli.StringFlag{
			Name:        "root",
			Value:       "202.12.27.33",
			Usage:       "Root DNS Server's IP address",
			Destination: &root,
		},
		cli.BoolFlag{
			Name:        "debug",
			Usage:       "Debug Option for Developer",
			EnvVar:      "false",
			Destination: &debug,
		},
		cli.BoolFlag{
			Name:        "fool",
			Usage:       "Believe something like flue record",
			EnvVar:      "false",
			Destination: &fool,
		},
		cli.BoolFlag{
			Name:        "qname-minimisation, qmin, qm",
			Usage:       "Use QNAME minimisation",
			EnvVar:      "false",
			Destination: &qminMode,
		},
		cli.BoolFlag{
			Name:        "all-ns, allns, all",
			Usage:       "Query every encountered NS server and print a tree",
			EnvVar:      "false",
			Destination: &allNSMode,
		},
	}
	return app
}
