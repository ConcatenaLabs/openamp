package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"os"
	"path/filepath"
)

const (
	maxWALBytes   = 4 << 20
	maxWALEntries = 1024
	headerSize    = 16
)

// A snapshot remains a State JSON document. Legacy files lack _wal.
// LogBytes includes only transparency entries whose heads were committed.
type position struct {
	Sequence uint64 `json:"sequence"`
	LogBytes int64  `json:"log_bytes"`
}

type snapshot struct {
	*State
	Position *position `json:"_wal,omitempty"`
}

type transaction struct {
	Sequence uint64 `json:"sequence"`
	Delta    delta  `json:"delta"`
	Line     string `json:"line,omitempty"`
}

// The length has its own checksum. A damaged length must never turn a
// corrupt middle record into an apparently incomplete final record.
func frame(tx transaction) ([]byte, error) {
	data, err := json.Marshal(tx)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, headerSize, headerSize+len(data))
	binary.LittleEndian.PutUint64(buf, uint64(len(data)))
	binary.LittleEndian.PutUint32(buf[8:], crc32.ChecksumIEEE(buf[:8]))
	binary.LittleEndian.PutUint32(buf[12:], crc32.ChecksumIEEE(data))
	return append(buf, data...), nil
}

func (s *Store) walPath() string { return s.path + ".wal" }

// replay accepts only a contiguous run of transactions. An incomplete
// header, short payload or bad payload checksum at EOF is a torn append.
// A bad length checksum or corruption before EOF has no safe repair.
func (s *Store) replay(lines *bytes.Buffer) error {
	path := s.walPath()
	buf, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if s.needsSnapshot && len(buf) != 0 {
		return fmt.Errorf("WAL without its base snapshot")
	}
	var prev uint64
	for len(buf) > 0 {
		if len(buf) < headerSize {
			break
		}
		if crc32.ChecksumIEEE(buf[:8]) != binary.LittleEndian.Uint32(buf[8:]) {
			return fmt.Errorf("WAL length checksum at byte %d", s.walBytes)
		}
		size := binary.LittleEndian.Uint64(buf)
		if size > uint64(len(buf)-headerSize) {
			break
		}
		end := headerSize + int(size)
		data := buf[headerSize:end]
		if crc32.ChecksumIEEE(data) != binary.LittleEndian.Uint32(buf[12:]) {
			if end == len(buf) {
				break
			}
			return fmt.Errorf("WAL payload checksum at byte %d", s.walBytes)
		}
		var tx transaction
		if err := json.Unmarshal(data, &tx); err != nil {
			return fmt.Errorf("WAL at byte %d: %w", s.walBytes, err)
		}
		if tx.Sequence == 0 || (prev != 0 && tx.Sequence != prev+1) {
			return fmt.Errorf("WAL sequence gap at byte %d", s.walBytes)
		}
		prev = tx.Sequence
		// A crash after snapshot rename can leave already covered frames.
		if tx.Sequence > s.pos.Sequence {
			if tx.Sequence != s.pos.Sequence+1 {
				return fmt.Errorf("WAL does not follow snapshot at byte %d", s.walBytes)
			}
			if err := tx.Delta.apply(s.state); err != nil {
				return fmt.Errorf("WAL at byte %d: %w", s.walBytes, err)
			}
			s.pos.Sequence = tx.Sequence
			lines.WriteString(tx.Line)
		}
		s.walBytes += int64(end)
		s.walEntries++
		buf = buf[end:]
	}
	if len(buf) != 0 {
		if err := preserveTail(path, s.walBytes, int64(len(buf)), s.pos.Sequence, bytes.NewReader(buf)); err != nil {
			return err
		}
	}
	// A stale prefix must not introduce a sequence gap on the next append.
	if prev != 0 && prev < s.pos.Sequence {
		if err := syncDir(s.Dir()); err != nil {
			return err
		}
		s.walBytes, s.walEntries = 0, 0
		return truncateSynced(path, 0)
	}
	if len(buf) != 0 {
		return truncateSynced(path, s.walBytes)
	}
	return nil
}

func (s *Store) recover(snap snapshot) error {
	s.needsSnapshot = snap.Position == nil
	if snap.Position != nil {
		s.pos = *snap.Position
	}
	var lines bytes.Buffer
	if err := s.replay(&lines); err != nil {
		return err
	}
	// WAL records include the exact transparency lines since the snapshot.
	// Repair a lost or torn tail, or undo a line written before a failed
	// WAL append. The checkpointed prefix must already be durable.
	var size int64
	info, err := os.Stat(s.log)
	if err == nil {
		size = info.Size()
	} else if !os.IsNotExist(err) {
		return err
	}
	if s.needsSnapshot {
		s.pos.LogBytes = size
		return nil
	}
	base := s.pos.LogBytes
	if base < 0 || size < base {
		return fmt.Errorf("transparency log shorter than checkpoint length %d", base)
	}
	s.pos.LogBytes += int64(lines.Len())
	if size > base {
		f, err := os.Open(s.log)
		if err != nil {
			return err
		}
		defer f.Close()
		if lines.Len() > 0 && size >= s.pos.LogBytes {
			tail := make([]byte, lines.Len())
			if _, err := f.ReadAt(tail, base); err != nil {
				return err
			}
			if bytes.Equal(tail, lines.Bytes()) {
				// Keep the committed lines and preserve only the excess.
				base = s.pos.LogBytes
				lines.Reset()
			}
		}
		if size == base {
			return nil
		}
		if _, err := f.Seek(base, io.SeekStart); err != nil {
			return err
		}
		if err := preserveTail(s.log, base, size-base, s.pos.Sequence, f); err != nil {
			return err
		}
		if err := truncateSynced(s.log, base); err != nil {
			return err
		}
	}
	if lines.Len() > 0 {
		return appendFile(s.log, base, lines.Bytes(), true)
	}
	return nil
}

// Make the discarded bytes and their directory entry durable before truncation.
func preserveTail(path string, offset, length int64, sequence uint64, tail io.Reader) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".discarded-*")
	if err != nil {
		return err
	}
	if _, err = io.CopyN(f, tail, length); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	log.Printf("store: WARNING: discarding tail of %s at offset %d (%d bytes, last committed sequence %d), saved to %s",
		path, offset, length, sequence, f.Name())
	return nil
}

// commit runs under the store mutex. The synced WAL append is the commit
// point. No fallible housekeeping after it may turn success into failure.
func (s *Store) commit(d delta, line []byte) error {
	tx := transaction{Sequence: s.pos.Sequence + 1, Delta: d, Line: string(line)}
	buf, err := frame(tx)
	if err != nil {
		return err
	}
	// Establish the base (including the legacy transparency log length)
	// once, or retry a failed checkpoint before growing the WAL further.
	if s.needsSnapshot {
		if err := s.compact(); err != nil {
			return err
		}
	}
	if len(line) > 0 {
		if err := appendFile(s.log, s.pos.LogBytes, line, false); err != nil {
			return err
		}
	}
	if err := appendFile(s.walPath(), s.walBytes, buf, true); err != nil {
		if len(line) > 0 {
			err = errors.Join(err, truncateSynced(s.log, s.pos.LogBytes))
		}
		return err
	}
	s.pos.Sequence = tx.Sequence
	s.pos.LogBytes += int64(len(line))
	s.walEntries++
	s.walBytes += int64(len(buf))
	// The supply-cap tooling reads the instance directly from state.json.
	// Publish a checkpoint when it is provisioned or rekeyed.
	if d.Assets != nil {
		for id, a := range d.Assets.Put {
			old := s.committed.Assets[id]
			if a != nil && a.SupplyCap != nil && (old == nil || old.SupplyCap == nil ||
				!bytes.Equal(old.SupplyCap.Instance, a.SupplyCap.Instance)) {
				s.needsSnapshot = true
			}
		}
	}
	// diff constructs only valid transfer indices and lengths.
	if err := d.apply(s.committed); err != nil {
		panic(err)
	}
	if s.needsSnapshot || s.walBytes >= maxWALBytes || s.walEntries >= maxWALEntries {
		if err := s.compact(); err != nil {
			s.needsSnapshot = true
			log.Printf("store: checkpoint failed, will retry before next write: %v", err)
		}
	}
	return nil
}

// compact never discards WAL data until both the snapshot and its directory
// entry are durable. Until then either snapshot is usable with the old WAL.
func (s *Store) compact() error {
	// Until this sync the WAL is the durable copy of new log lines.
	if s.pos.LogBytes > 0 {
		f, err := os.OpenFile(s.log, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(snapshot{State: s.committed, Position: &s.pos}, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir(), ".state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	if err = syncDir(s.Dir()); err != nil {
		return err
	}
	if s.walBytes != 0 {
		if err := truncateSynced(s.walPath(), 0); err != nil {
			return err
		}
	}
	s.walBytes, s.walEntries, s.needsSnapshot = 0, 0, false
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func truncateSynced(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		return err
	}
	return f.Sync()
}

func appendFile(path string, offset int64, data []byte, durable bool) error {
	flags := os.O_WRONLY | os.O_APPEND
	if offset == 0 {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() != offset {
		return fmt.Errorf("%s: expected size %d, got %d", path, offset, info.Size())
	}
	if offset == 0 {
		if err := syncDir(filepath.Dir(path)); err != nil {
			return err
		}
	}
	if _, err = f.Write(data); durable && err == nil {
		err = f.Sync()
	}
	if err != nil {
		// Never append behind a failed write. A failed truncate will also
		// trip the size check on the next attempt.
		return errors.Join(err, truncateSynced(path, offset))
	}
	return nil
}
