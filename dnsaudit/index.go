package dnsaudit

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

const (
	maxIndexNames = 2_000_000
	maxIndexArena = 32 << 20
)

// domainIndex holds length-prefixed DNS names in one immutable arena. Its offsets
// are sorted by name, without allocating a Go map or string per retained name.
// The arena keeps input order so building the index doesn't need a second copy.
type domainIndex struct {
	arena   string
	offsets []uint32
}

func buildDomainIndex(r io.Reader) (*domainIndex, error) {
	var arena strings.Builder
	var offsets []uint32
	if err := scanRules(r, func(rule []byte) error {
		fqdnLen := len(rule)
		dotted := rule[len(rule)-1] == '.'
		if !dotted {
			fqdnLen++
		}
		if fqdnLen > 255 || len(offsets) == maxIndexNames || arena.Len()+1+fqdnLen > maxIndexArena {
			return fmt.Errorf("HaGeZi index exceeds size limit")
		}
		offsets = append(offsets, uint32(arena.Len()))
		arena.WriteByte(byte(fqdnLen))
		arena.Write(rule)
		if !dotted {
			arena.WriteByte('.')
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(offsets) == 0 {
		return nil, fmt.Errorf("HaGeZi list is empty; use hagezi off to disable the source")
	}
	d := &domainIndex{arena: arena.String(), offsets: offsets}
	slices.SortFunc(offsets, func(a, b uint32) int { return strings.Compare(d.name(a), d.name(b)) })
	d.offsets = slices.CompactFunc(offsets, func(a, b uint32) bool { return d.name(a) == d.name(b) })
	return d, nil
}

func (d *domainIndex) name(at uint32) string {
	return d.arena[at+1 : at+1+uint32(d.arena[at])]
}

func (d *domainIndex) size() int { return len(d.arena) + 4*len(d.offsets) }

func (d *domainIndex) same(other *domainIndex) bool {
	return other != nil && d.arena == other.arena && slices.Equal(d.offsets, other.offsets)
}

func (d *domainIndex) match(qname string) string {
	for offset := 0; ; {
		name := qname[offset:]
		i := sort.Search(len(d.offsets), func(i int) bool { return d.name(d.offsets[i]) >= name })
		if i < len(d.offsets) && d.name(d.offsets[i]) == name {
			return name
		}
		next, end := dns.NextLabel(qname, offset)
		if end {
			return ""
		}
		offset = next
	}
}
