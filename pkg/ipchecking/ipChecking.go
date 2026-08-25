// Package ipchecking wrapper over net/netip to compare both IP and CIRD.
package ipchecking

import (
	"fmt"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// IPViewed struct.
type IPViewed struct {
	Viewed time.Time
	Count  int
	Denied bool
}

// ipViewedFieldCount is the number of colon-separated fields in the Encode
// output ("viewedUnixMilli:count:denied").
const ipViewedFieldCount = 3

// Encode serializes an IPViewed into a compact, human-readable string
// suitable for storing in an external key-value store. Viewed is truncated
// to millisecond precision.
func (v IPViewed) Encode() string {
	denied := "0"
	if v.Denied {
		denied = "1"
	}

	return strconv.FormatInt(v.Viewed.UnixMilli(), 10) + ":" + strconv.Itoa(v.Count) + ":" + denied
}

// DecodeIPViewed parses a string produced by IPViewed.Encode.
func DecodeIPViewed(s string) (IPViewed, error) {
	parts := strings.SplitN(s, ":", ipViewedFieldCount)
	if len(parts) != ipViewedFieldCount {
		return IPViewed{}, fmt.Errorf("ipchecking: malformed IPViewed value %q", s)
	}

	viewedMs, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return IPViewed{}, fmt.Errorf("ipchecking: failed to parse viewed timestamp in %q: %w", s, err)
	}

	count, err := strconv.Atoi(parts[1])
	if err != nil {
		return IPViewed{}, fmt.Errorf("ipchecking: failed to parse count in %q: %w", s, err)
	}

	denied := parts[2] == "1"

	return IPViewed{
		Viewed: time.UnixMilli(viewedMs),
		Count:  count,
		Denied: denied,
	}, nil
}

// NetIP struct that holds an NetIP IP address, and a IP network.
// If the network is nil, the NetIP is a single IP.
type NetIP struct {
	Net  *netip.Prefix
	Addr netip.Addr
}

// ParseNetIPs Parse a slice string to extract the netip.
// Returns an error on the first IP that failed to parse.
func ParseNetIPs(iplist []string) (NetIPs, error) {
	rlist := make([]NetIP, 0, len(iplist))

	for _, v := range iplist {
		ip, err := ParseNetIP(v)
		if err != nil {
			return nil, fmt.Errorf("failed to parse %q: %w", v, err)
		}

		rlist = append(rlist, ip)
	}

	return rlist, nil
}

// ParseNetIP Parse a string to extract the netip.
func ParseNetIP(ip string) (NetIP, error) {
	tmpSubnet := strings.Split(ip, "/")
	if len(tmpSubnet) == 1 {
		tempIP, err := netip.ParseAddr(ip)
		if err != nil {
			return NetIP{}, fmt.Errorf("failed to parse %q: %s", ip, err.Error())
		}

		return NetIP{Addr: tempIP}, nil
	}

	ipNet, err := netip.ParsePrefix(ip)
	if err != nil {
		return NetIP{}, fmt.Errorf("failed to parse CIDR %q: %w", ip, err)
	}

	return NetIP{Net: &ipNet}, nil
}

// String convert IP struct to string.
func (ip NetIP) String() string {
	if ip.Net == nil {
		return ip.Addr.String()
	}

	return ip.Net.String()
}

// Contains Check is the IP is the same or in the same subnet.
func (ip NetIP) Contains(i string) bool {
	rip, err := netip.ParseAddr(i)
	if err != nil {
		log.Printf("%s is not a valid IP or IP/Net: %s", i, err.Error())

		return false
	}

	if ip.Net == nil {
		return ip.Addr == rip
	}

	return ip.Net.Contains(rip)
}

type NetIPs []NetIP

// Contains Check is the IP is the same or in the same subnet.
func (netIPs NetIPs) Contains(ip string) bool {
	rip, err := netip.ParseAddr(ip)
	if err != nil {
		log.Printf("failed to parse %q: %s", ip, err.Error())

		return false
	}

	for _, netIP := range netIPs {
		if netIP.Net == nil {
			if netIP.Addr == rip {
				return true
			}

			continue
		}

		if netIP.Net.Contains(rip) {
			return true
		}
	}

	return false
}
