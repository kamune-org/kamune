package peer

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"math/big"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/kamune-org/kamune/internal/box/pb"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

const maxPlaintext = 65431

var (
	buckets     = [...]int{512, 1024, 4096, 16384, 32768, maxPlaintext}
	ErrTooLarge = errors.New("peer record cannot fit a padding bucket")
)

func allowedSize(n int) bool {
	for _, size := range buckets {
		if n == size {
			return true
		}
	}
	return false
}

// Empty bytes are omitted. A positive gap requires one nonempty bytes
// field with a one-byte tag and a minimal, one- to three-byte length.
func padding(gap int) (int, bool) {
	if gap == 0 {
		return 0, true
	}
	for overhead := 2; overhead <= 4; overhead++ {
		n := gap - overhead
		if n > 0 && 1+protowire.SizeBytes(n) == gap {
			return n, true
		}
	}
	return 0, false
}

// Choose among representable sizes only. Cap the bump at the final
// representable bucket, including when the largest size has a gap.
func choosePadding(size, percent int) (int, error) {
	var bump int
	switch {
	case percent >= 99:
		bump = 3
	case percent >= 95:
		bump = 2
	case percent >= 80:
		bump = 1
	}
	last := -1
	for _, bucket := range buckets {
		if bucket < size {
			continue
		}
		if n, ok := padding(bucket - size); ok {
			last = n
			if bump == 0 {
				break
			}
			bump--
		}
	}
	if last < 0 {
		return 0, ErrTooLarge
	}
	return last, nil
}

func envelope(
	key peercred.Key, metadata, data []byte,
) ([]byte, error) {
	if len(data) > maxPlaintext {
		return nil, ErrTooLarge
	}
	sig, err := key.SignFrame(metadata, data)
	if err != nil {
		return nil, err
	}
	body := &pb.SignedTransport{Data: data, Signature: sig, Metadata: metadata}
	draw, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		return nil, err
	}
	return marshalPadded(body, int(draw.Int64()))
}

func marshalPadded(body *pb.SignedTransport, percent int) ([]byte, error) {
	n, err := choosePadding(proto.Size(body), percent)
	if err != nil {
		return nil, err
	}
	if n != 0 {
		body.Padding = make([]byte, n)
		if _, err := io.ReadFull(rand.Reader, body.Padding); err != nil {
			return nil, err
		}
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(body)
}

// All four fields of SignedTransport are bytes with single-byte tags.
// Consume in order without traversing unknown protobuf groups. Preserve
// the exact signed values, without their enclosing tags or lengths.
func parseEnvelope(raw []byte) (*pb.SignedTransport, error) {
	if !allowedSize(len(raw)) {
		return nil, ErrEnvelope
	}
	var body pb.SignedTransport
	for i, dest := range []*[]byte{
		&body.Data, &body.Signature, &body.Metadata, &body.Padding,
	} {
		tag := byte(protowire.EncodeTag(protowire.Number(i+1), protowire.BytesType))
		if len(raw) == 0 || raw[0] != tag {
			continue
		}
		field, n := protowire.ConsumeBytes(raw[1:])
		if len(field) == 0 || n != protowire.SizeBytes(len(field)) {
			return nil, ErrEnvelope
		}
		*dest = field[:len(field):len(field)]
		raw = raw[1+n:]
	}
	if len(raw) != 0 || len(body.Signature) != ed25519.SignatureSize ||
		len(body.Metadata) == 0 {
		return nil, ErrEnvelope
	}
	return &body, nil
}

func verifyEnvelope(
	peer attest.PublicIdentity, raw []byte, seq uint64,
) (*pb.Metadata, *pb.SignedTransport, error) {
	body, err := parseEnvelope(raw)
	if err != nil {
		return nil, nil, err
	}
	m, err := parseMetadata(body.Metadata, seq)
	if err != nil {
		return nil, nil, err
	}
	if err := peercred.VerifyFrame(peer, body.Metadata, body.Data,
		body.Signature); err != nil {
		return nil, nil, err
	}
	if err := validateControl(m.Route, body.Data); err != nil {
		return nil, nil, err
	}
	return m, body, nil
}
