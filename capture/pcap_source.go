package capture

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

var pcapngMagic = []byte{0x0a, 0x0d, 0x0d, 0x0a}

type linkReader interface {
	gopacket.PacketDataSource
	LinkType() layers.LinkType
}

// ErrUnsupportedLinkType is returned for capture files that do not carry
// Ethernet frames. The analysis reads Ethernet only, so such a file would
// otherwise look like an empty network.
var ErrUnsupportedLinkType = errors.New("unsupported link type")

type PCAPSource struct {
	file   *os.File
	source *gopacket.PacketSource
}

func NewPCAPSource(path string) (*PCAPSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	buffered := bufio.NewReaderSize(f, 1<<20)
	magic, err := buffered.Peek(len(pcapngMagic))
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s is not a capture file: %w", path, err)
	}

	var reader linkReader
	if bytes.Equal(magic, pcapngMagic) {
		// By default the reader silently skips packets whose link type differs
		// from the first interface. Report them instead.
		opts := pcapgo.DefaultNgReaderOptions
		opts.ErrorOnMismatchingLinkType = true
		reader, err = pcapgo.NewNgReader(buffered, opts)
	} else {
		reader, err = pcapgo.NewReader(buffered)
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if lt := reader.LinkType(); lt != layers.LinkTypeEthernet {
		f.Close()
		return nil, fmt.Errorf("%s: %w: %v, only Ethernet is supported", path, ErrUnsupportedLinkType, lt)
	}

	source := gopacket.NewPacketSource(reader, reader.LinkType())
	source.DecodeOptions = gopacket.Lazy

	return &PCAPSource{file: f, source: source}, nil
}

func (p *PCAPSource) Next() (gopacket.Packet, error) {
	packet, err := p.source.NextPacket()
	if errors.Is(err, pcapgo.ErrNgLinkTypeMismatch) {
		return nil, fmt.Errorf("%w: the file mixes link types, only Ethernet is supported", ErrUnsupportedLinkType)
	}
	return packet, err
}

func (p *PCAPSource) Close() error {
	return p.file.Close()
}
