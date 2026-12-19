[English](README.md) | [日本語](README.ja.md)

# RecResolve

A tool for observing how iterative DNS resolution works.
It is built for learning and for investigating QNAME minimisation,
inconsistent NS responses, dangling NS references, timeouts, and other
resolution failures.

## Build and test

```text
$ make            # build RecResolve
$ make build      # same as make
$ make test       # run tests
$ make test-race  # run tests with the race detector
$ make check      # gofmt, go vet, go test
$ make clean      # remove the build artifact
```

Or use Go directly:

```text
$ go build
$ go test ./...
```

## Usage

```text
$ ./RecResolve

NAME:
   RecResolve - It is a tool to see Iterative Search of the DNS is how to.

USAGE:
   RecResolve [global options] command [command options] [arguments...]

VERSION:
   0.1.0

COMMANDS:
   rec, r                                                   Iterative Search and print a tree
   norec, n                                                 No Iterative Search
   qmin, qm, qname, qname-minimisation, qname-minimization  Resolve a name using QNAME minimisation and print a tree
   help, h                                                  Shows a list of commands or help for one command

GLOBAL OPTIONS:
   --root value                        Root DNS Server's IP address (default: "202.12.27.33")
   --debug                             Debug Option for Developer [$false]
   --fool                              Believe something like flue record [$false]
   --qname-minimisation, --qmin, --qm  Use QNAME minimisation [$false]
   --all-ns, --allns, --all            Query every encountered NS server and print a tree [$false]
   --help, -h                          show help
   --version, -v                       print the version
```

### Tree output

`rec` and `qmin` use the same tree display and result summary.
The `--qmin` and `--all-ns` options are independent:

- `--qmin`: use QNAME minimisation
- `--all-ns`: query every NS server encountered from the root

```text
# QNAME minimisation + all NS servers
$ ./RecResolve rec --qmin --all-ns www.example.com
$ ./RecResolve qmin --all-ns www.example.com
$ ./RecResolve --qmin --all-ns www.example.com

# Full QNAME iterative resolution + all NS servers
$ ./RecResolve rec --all-ns www.example.com
$ ./RecResolve --all-ns www.example.com

# QNAME minimisation with a single NS server
$ ./RecResolve rec --qmin www.example.com
$ ./RecResolve qmin www.example.com
```

Example output:

```text
$ ./RecResolve rec www.example.com
Iterative resolution tree for www.example.com. (A, single NS)
.
└── Query www.example.com. A @ . (1 NS)
    └── root(202.12.27.33): DELEGATION -> com. (13 NS)
        └── Query www.example.com. A @ com. (1 of 13 NS)
            └── d.gtld-servers.net. (192.31.80.30): DELEGATION -> example.com. (2 NS)
                └── Query www.example.com. A @ example.com. (1 of 2 NS)
                    └── hera.ns.cloudflare.com. (108.162.192.162): ANSWER -> 104.20.23.154, 172.66.147.243
                        └── Result: OK: RESOLVED - 104.20.23.154, 172.66.147.243

Result patterns:
  [OK] RESOLVED (1)
         - www.example.com. A -> 104.20.23.154, 172.66.147.243

Overall: OK - resolved successfully
```

With `--all-ns`, each NS server gets its own branch containing that server's
response and the continuation of the query tree beneath it.
NS servers that return the same response are collapsed into one branch and
marked with `[same response: N NS]`.
Servers that return different responses remain separate branches and are
reported as inconsistent responses.

When a QNAME minimisation query fails, RecResolve continues by falling back:

- In single-NS mode, it tries another NS server from the same referral.
- If that still fails, it reveals one more label and retries with a
  less-minimised query at the same zone.
- Both the original failure path and the fallback path are recorded in the
  result patterns.

## Result patterns

At the end of the output, RecResolve prints the observed patterns and an
overall verdict.

```text
Result patterns:
  [FAIL] INCONSISTENT_NS_RESPONSES (1)
         - query lb.hlb.com.my. NS at hlb.com.my.: 2 different responses among 4 NS servers
  [FAIL] UNRESOLVABLE_NS (1)
         - query www.lb.hlb.com.my. A at lb.hlb.com.my.: lc1.hlb.com.my. (NXDOMAIN: lc1.hlb.com.my.)
  [FAIL] NS_TIMEOUT (1)
         - query lb.hlb.com.my. NS at hlb.com.my.: TIMEOUT from ...
  [WARN] QMIN_FALLBACK (1)
         - query lb.hlb.com.my. NS at hlb.com.my. failed; falling back to less-minimised query www.lb.hlb.com.my. A
  [OK] RESOLVED (1)
         - www.good.test. A -> 192.0.2.10

Overall: FAIL - mixed success/failure paths (1 success, 1 failure); this name can fail depending on NS server responses
```

Main patterns:

- `RESOLVED`: a path resolved successfully.
- `INCONSISTENT_NS_RESPONSES`: NS servers returned different responses to the same query.
- `QMIN_FALLBACK`: after a query failure, resolution continued by trying another NS server or a less-minimised query.
- `UNRESOLVABLE_NS`: a referenced NS hostname could not be resolved.
- `NS_TIMEOUT` / `NS_SERVFAIL` / `NS_REFUSED` / `NS_ERROR`: an NS server did not respond or returned an error.
- `NXDOMAIN` / `NODATA`: an authoritative server said the name does not exist or has no data of the requested type.
- `CNAME_LOOP` / `RESOLUTION_LOOP`: CNAMEs or referrals formed a loop.
- Other failure patterns include `UNEXPECTED_CNAME_ON_NS_QUERY`, `NO_NS_SERVERS`, `DEPTH_LIMIT`, and `TRUNCATED`.
