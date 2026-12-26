package setup

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Mergemat/continuity/internal/relay"
)

// ResolverIP applies the same destination policy as Flow to the resolver
// before pairing, when importing profiles and at connection time.
func ResolverIP(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Path != "/dns-query" || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(server, "#") || strings.HasSuffix(u.Host, ":") || u.Port() != "" && u.Port() != "443" {
		return "", errors.New("continuity requires https://IP/dns-query")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || ip.Is6() != strings.HasPrefix(u.Host, "[") || ip.Is4In6() || !relay.PublicIP(ip) {
		return "", errors.New("continuity requires a public resolver IP")
	}
	return ip.String(), nil
}

func validateCover(value string) error {
	if value == "" {
		return nil
	}
	host, port, hasPort := strings.Cut(value, ":")
	if len(host) > 253 || !coverDomain.MatchString(host) || numericHost.MatchString(host) {
		return errors.New("cover must be a domain name with an optional port, for example example.org:443")
	}
	if hasPort {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 || strconv.Itoa(int(p)) != port {
			return errors.New("invalid cover port")
		}
	}
	return nil
}

func (o options) validateNetwork() error {
	if err := checkAlternate(o.address, o.alternate); err != nil {
		return err
	}
	if o.prefer != "" && o.alternate == "" {
		return errors.New("IP preference requires both IPv4 and IPv6 addresses")
	}
	return nil
}
