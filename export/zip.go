package export

import (
	"archive/zip"
	"bytes"
	"io"
	"time"
)

// zipModified is the fixed modification time of every zip entry: the earliest
// timestamp the zip format can store (1980-01-01 00:00:00).
var zipModified = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

// WriteZip writes t as a zip archive to w. Entries are written in sorted path
// order with Deflate compression and a fixed modification time, so the same tree always produces the same
// archive bytes. archive/zip records that time in the MS-DOS fields and in the
// extended timestamp extra field (0x5455); both are derived from the fixed time. This is the
// archive the AdminitY auth constructor and the fastygo-auth CLI both return.
func (t Tree) WriteZip(w io.Writer) error {
	zw := zip.NewWriter(w)
	for _, p := range t.Paths() {
		h := &zip.FileHeader{Name: p, Method: zip.Deflate, Modified: zipModified}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := fw.Write(t[p]); err != nil {
			return err
		}
	}
	return zw.Close()
}

// Zip returns the archive written by WriteZip.
func (t Tree) Zip() ([]byte, error) {
	var buf bytes.Buffer
	if err := t.WriteZip(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
