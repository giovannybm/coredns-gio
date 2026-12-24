package dnsaudit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const indexMagic = "CDHAGZ01"

// Cache format: magic, SHA-256 of the configured source, count, arena length,
// little-endian offsets, arena, then SHA-256 of the preceding bytes.
func loadIndexCache(path, source string) (*domainIndex, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return decodeIndex(bufio.NewReaderSize(f, 32<<10), source)
}

func decodeIndex(r *bufio.Reader, source string) (*domainIndex, error) {
	var header [len(indexMagic) + sha256.Size + 8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256([]byte(source))
	if string(header[:len(indexMagic)]) != indexMagic {
		return nil, fmt.Errorf("unknown HaGeZi cache format")
	}
	if !bytes.Equal(header[len(indexMagic):len(indexMagic)+sha256.Size], fingerprint[:]) {
		return nil, fmt.Errorf("HaGeZi cache belongs to a different source")
	}
	sizes := header[len(header)-8:]
	count, length := binary.LittleEndian.Uint32(sizes), binary.LittleEndian.Uint32(sizes[4:])
	if count == 0 || count > maxIndexNames || length > maxIndexArena || count > length/3 {
		return nil, fmt.Errorf("invalid HaGeZi cache dimensions")
	}
	digest := sha256.New()
	digest.Write(header[:])
	payload := io.TeeReader(r, digest)
	d := &domainIndex{offsets: make([]uint32, count)}
	var block [4096]byte
	for pos := 0; pos < len(d.offsets); {
		n := min(len(block)/4, len(d.offsets)-pos)
		if _, err := io.ReadFull(payload, block[:4*n]); err != nil {
			return nil, err
		}
		for i := range n {
			d.offsets[pos+i] = binary.LittleEndian.Uint32(block[i*4:])
		}
		pos += n
	}
	var arena strings.Builder
	arena.Grow(int(length))
	if _, err := io.CopyN(&arena, payload, int64(length)); err != nil {
		return nil, err
	}
	d.arena = arena.String()
	var expected [sha256.Size]byte
	if _, err := io.ReadFull(r, expected[:]); err != nil {
		return nil, err
	}
	if !bytes.Equal(expected[:], digest.Sum(nil)) {
		return nil, fmt.Errorf("HaGeZi cache checksum mismatch")
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return nil, fmt.Errorf("unexpected data after HaGeZi cache")
	}
	previous := ""
	for _, at := range d.offsets {
		if at >= length || uint32(d.arena[at])+1 > length-at {
			return nil, fmt.Errorf("invalid HaGeZi cache offset")
		}
		name := d.name(at)
		if len(name) <= 1 || name[len(name)-1] != '.' || name <= previous || !validRule(name) {
			return nil, fmt.Errorf("invalid or unsorted name in HaGeZi cache")
		}
		previous = name
	}
	return d, nil
}

func saveIndexCache(path, source string, d *domainIndex) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".hagezi-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	w := bufio.NewWriterSize(f, 32<<10)
	if err := encodeIndex(w, source, d); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func encodeIndex(w io.Writer, source string, d *domainIndex) error {
	digest := sha256.New()
	payload := io.MultiWriter(w, digest)
	f := sha256.Sum256([]byte(source))
	header := append([]byte(indexMagic), f[:]...)
	header = binary.LittleEndian.AppendUint32(header, uint32(len(d.offsets)))
	header = binary.LittleEndian.AppendUint32(header, uint32(len(d.arena)))
	if _, err := payload.Write(header); err != nil {
		return err
	}
	var block [4096]byte
	for pos := 0; pos < len(d.offsets); {
		n := min(len(block)/4, len(d.offsets)-pos)
		for i := range n {
			binary.LittleEndian.PutUint32(block[i*4:], d.offsets[pos+i])
		}
		if _, err := payload.Write(block[:n*4]); err != nil {
			return err
		}
		pos += n
	}
	for pos := 0; pos < len(d.arena); {
		n := copy(block[:], d.arena[pos:])
		if _, err := payload.Write(block[:n]); err != nil {
			return err
		}
		pos += n
	}
	_, err := w.Write(digest.Sum(nil))
	return err
}
