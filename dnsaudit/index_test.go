package dnsaudit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestCompactIndexExactMatching(t *testing.T) {
	idx, err := buildDomainIndex(strings.NewReader("# comment\nZ.test\nSub.EXAMPLE.test.\nexample.test\nexample.test.\n"))
	if err != nil || len(idx.offsets) != 3 {
		t.Fatalf("index=%v, err=%v", idx, err)
	}
	for query, want := range map[string]string{
		"EXAMPLE.test": "example.test.", "a.sub.example.test.": "sub.example.test.",
		"a.example.test.": "example.test.", "notexample.test.": "", "z.test.": "z.test.",
		`sub\.example.test.`: "", `foo\.bar.example.test.`: "example.test.", ".": "",
	} {
		if got := idx.match(dns.CanonicalName(query)); got != want {
			t.Errorf("match(%q) = %q; want %q", query, got, want)
		}
	}
}

func TestCacheRoundTripAndInvalidFiles(t *testing.T) {
	idx, err := buildDomainIndex(strings.NewReader("parent.test\nother.test\nparent.test.\n"))
	if err != nil {
		t.Fatal(err)
	}
	const source = "https://example.test/domains.txt"
	path := filepath.Join(t.TempDir(), "hagezi.bin")
	if err := saveIndexCache(path, source, idx); err != nil {
		t.Fatal(err)
	}
	got, err := loadIndexCache(path, source)
	if err != nil || !idx.same(got) {
		t.Fatalf("cache round trip: %v, %v", got, err)
	}
	if match := got.match("child.parent.test."); match != "parent.test." {
		t.Errorf("cache match = %q", match)
	}
	if _, err := loadIndexCache(path, "https://example.test/another-list.txt"); err == nil {
		t.Fatal("accepted a cache from another source")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(data)
	corrupt[len(corrupt)-1] ^= 1
	badOffset := bytes.Clone(data)
	binary.LittleEndian.PutUint32(badOffset[len(indexMagic)+sha256.Size+8:], ^uint32(0))
	checkAt := len(badOffset) - sha256.Size
	digest := sha256.Sum256(badOffset[:checkAt])
	copy(badOffset[checkAt:], digest[:])
	for name, blob := range map[string][]byte{
		"truncated": data[:len(data)-1], "corrupted": corrupt,
		"bad offset with valid checksum": badOffset, "trailing data": append(bytes.Clone(data), 42),
	} {
		if _, err := decodeIndex(bufio.NewReader(bytes.NewReader(blob)), source); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
