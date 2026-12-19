package main

import (
	"fmt"
	"log"
	"math/rand"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func pickRandomNSRR(rrs []dns.RR, rng *rand.Rand) *dns.NS {
	var nss []*dns.NS
	for _, rr := range rrs {
		if ns, ok := rr.(*dns.NS); ok {
			nss = append(nss, ns)
		}
	}
	if len(nss) == 0 {
		return nil
	}
	return nss[rng.Intn(len(nss))]
}

func selectNSAddress(nsRR *dns.NS, extra []dns.RR, qns string) string {
	target := dns.Fqdn(nsRR.Ns)
	owner := dns.Fqdn(nsRR.Hdr.Name)
	useExtra := fool || strings.Compare(qns, root) == 0 || strings.Contains(target, owner)
	if useExtra {
		for _, rr := range extra {
			if a, ok := rr.(*dns.A); ok && sameDNSName(a.Hdr.Name, target) {
				return a.A.String()
			}
		}
	}
	return target
}

func noRecRsolve(dst, ns string) string {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	for {
		if debug {
			log.Printf("NS %v,Question %v", ns, dst)
		}
		r, err := defaultQminQuery(ns, dst, dns.TypeA)
		if err != nil {
			fmt.Println(err.Error())
			os.Exit(1)
		}
		if debug {
			log.Printf("NS %v,Response %v", ns, r.String())
		}
		if len(r.Answer) == 0 {
			nsRR := pickRandomNSRR(r.Ns, rng)
			if nsRR == nil {
				fmt.Println("Domain Name Not found")
				os.Exit(1)
			}
			fmt.Println(ns + "=>")
			fmt.Printf("\t%s -> %s\n", nsRR.Hdr.Name, nsRR.Ns)
			if nsRR.Hdr.Name == "." {
				fmt.Println("Domain Name Not found")
				os.Exit(1)
			}
			ns = selectNSAddress(nsRR, r.Extra, ns)
			continue
		}
		fmt.Println("Answer : " + ns + "=>")
		var ip string
		for _, ans := range r.Answer {
			value := formatRRValue(ans)
			fmt.Printf("\t%s -> %s\n", dst, value)
			if a, ok := ans.(*dns.A); ok {
				ip = a.A.String()
			} else if ip == "" {
				ip = value
			}
		}
		return ip
	}
}
