package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"sync"
)

type writerFactory func(io.Writer) (io.WriteCloser, error)

type compressedPayload struct {
	once sync.Once
	data []byte
	err  error
}

var (
	gzipPayload    compressedPayload
	deflatePayload compressedPayload
)

func (p *compressedPayload) get(size uint64, newWriter writerFactory) ([]byte, error) {
	p.once.Do(func() {
		var buffer bytes.Buffer

		buffer.Grow(estimatedCompressedLength(size))

		writer, err := newWriter(&buffer)
		if err != nil {
			p.err = err

			return
		}

		_, p.err = io.Copy(writer, newPayloadReader(size))
		if p.err != nil {
			return
		}

		p.err = writer.Close()
		if p.err != nil {
			return
		}

		p.data = buffer.Bytes()
	})

	return p.data, p.err
}

func newGzipWriter(destination io.Writer) (io.WriteCloser, error) {
	return gzip.NewWriterLevel(destination, flate.BestSpeed)
}

func newZlibWriter(destination io.Writer) (io.WriteCloser, error) {
	return zlib.NewWriterLevel(destination, flate.BestSpeed)
}

func estimatedCompressedLength(size uint64) int {
	return int(size/1000) + 64
}

func warmCompressedPayloads(size uint64) {
	var group sync.WaitGroup

	group.Add(2)

	go func() {
		defer group.Done()

		gzipPayload.get(size, newGzipWriter)
	}()

	go func() {
		defer group.Done()

		deflatePayload.get(size, newZlibWriter)
	}()

	group.Wait()
}
