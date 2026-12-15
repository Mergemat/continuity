// Package ports compiles optional per-device destination grants. The zero
// value adds no ports. The same code runs on both sides of the tunnel.
package ports

import (
	"errors"
	"strconv"
	"strings"
)

type Set struct {
	text  string
	words *[1024]uint64
}

func (s Set) String() string { return s.text }
func (s Set) Has(port uint16) bool {
	return s.words != nil && s.words[port/64]&(uint64(1)<<(port%64)) != 0
}
func (s Set) AllowsTCP(port uint16) bool { return port == 80 || port == 443 || s.Has(port) }
func (s Set) AllowsUDP(port uint16) bool { return port == 443 || s.Has(port) }

type Grant struct{ TCP, UDP Set }

func Parse(tcp, udp string) (Grant, error) {
	t, err := parse(tcp)
	if err != nil {
		return Grant{}, err
	}
	u, err := parse(udp)
	if err != nil {
		return Grant{}, err
	}
	return Grant{TCP: t, UDP: u}, nil
}

var errPorts = errors.New("expected comma-separated destination ports or ranges within 1..65535, excluding DNS port 53")

func number(s string) (int, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || s[0] == '0' {
		return 0, errPorts
	}
	return int(n), nil
}

func parse(text string) (Set, error) {
	if text == "" {
		return Set{}, nil
	}
	if len(text) > 1024 {
		return Set{}, errPorts
	}
	set := Set{text: text, words: new([1024]uint64)}
	for part := range strings.SplitSeq(text, ",") {
		first, last, span := strings.Cut(part, "-")
		lo, err := number(first)
		if err != nil {
			return Set{}, err
		}
		hi := lo
		if span {
			hi, err = number(last)
			if err != nil || hi < lo {
				return Set{}, errPorts
			}
		}
		if lo <= 53 && hi >= 53 {
			return Set{}, errPorts
		}
		for n := lo; n <= hi; n++ {
			if set.Has(uint16(n)) {
				return Set{}, errors.New("duplicate or overlapping port grants")
			}
			set.words[n/64] |= uint64(1) << (n % 64)
		}
	}
	return set, nil
}
