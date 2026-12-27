package model

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"c5full/blockchain/protocol_fidelity/gaiec"
)

const (
	CodeDuplicateGaiECDelivery = "REJECT_DUPLICATE_GAIEC_DELIVERY"

	GaiECProfileID          = "Gai-EC/secp256k1/k256/p32/w8"
	GaiECVariantMultiClient = "native-multi-client"
	GaiECVariantSingle      = "single-receiver-adaptation"
)

// GaiECTaskRecord registers the public Gai-EC state and parameters. The
// registration is the trust anchor for H and the authoritative output
// commitments CZ; deliveries are checked only against this record.
type GaiECTaskRecord struct {
	Trace      *gaiec.Trace `json:"trace"`
	Schema     string       `json:"schema"`
	TaskID     string       `json:"task_id"`
	Scheme     string       `json:"scheme"`
	Profile    string       `json:"profile"`
	N          int          `json:"n"`
	F          int          `json:"f"`
	Threshold  int          `json:"t"`
	Clients    int          `json:"m_clients"`
	Variant    string       `json:"variant"`
	K          int          `json:"k"`
	ChunkBits  int          `json:"chunk_bits"`
	W          int          `json:"w"`
	GroupOrder string       `json:"group_order_hex"`
	HHex       string       `json:"h_hex"`
	CZHex      []string     `json:"cz_hex"`
	Notes      string       `json:"notes,omitempty"`
}

func (r *GaiECTaskRecord) Validate() error {
	if r == nil {
		return Reject(CodeMalformedRecord, "nil Gai-EC task record")
	}
	if r.Schema != SchemaID {
		return Reject(CodeMalformedRecord, "schema mismatch")
	}
	if r.TaskID == "" {
		return Reject(CodeMalformedRecord, "empty task_id")
	}
	if r.Scheme != "Gai-EC" || r.Profile != GaiECProfileID {
		return Reject(CodeProfileMismatch, "unexpected Gai-EC scheme/profile")
	}
	if r.N < 2 || r.F < 0 || r.N < 2*r.F+1 {
		return Reject(CodeShapeMismatch, fmt.Sprintf("bad n/f = %d/%d", r.N, r.F))
	}
	if r.Threshold != r.F+1 {
		return Reject(CodeShapeMismatch, "threshold must equal f+1")
	}
	if r.Clients < 1 {
		return Reject(CodeShapeMismatch, "m_clients must be >= 1")
	}
	switch r.Variant {
	case GaiECVariantMultiClient:
		if r.Clients < 2 {
			return Reject(CodeShapeMismatch, "native multi-client variant requires m_clients >= 2")
		}
	case GaiECVariantSingle:
		if r.Clients != 1 {
			return Reject(CodeShapeMismatch, "single-receiver adaptation requires m_clients = 1")
		}
	default:
		return Reject(CodeProfileMismatch, "unknown Gai-EC variant")
	}
	if r.K != 256 || r.ChunkBits != 32 || r.W != 8 {
		return Reject(CodeProfileMismatch, fmt.Sprintf("Gai-EC profile requires k=256,p=32,w=8 (got %d/%d/%d)", r.K, r.ChunkBits, r.W))
	}
	if _, err := decodeCanonicalHex(r.GroupOrder, 32); err != nil {
		return err
	}
	if _, err := decodeCanonicalHex(r.HHex, 64); err != nil {
		return Reject(CodeNonCanonicalPoint, "invalid H encoding: "+hexFieldReason(err))
	}
	if len(r.CZHex) != r.N {
		return Reject(CodeShapeMismatch, "cz_hex length != n")
	}
	for _, c := range r.CZHex {
		if _, err := decodeCanonicalHex(c, 64); err != nil {
			return Reject(CodeNonCanonicalPoint, "invalid CZ encoding: "+hexFieldReason(err))
		}
	}
	return nil
}

type GaiECBlockRecord struct {
	C0 string `json:"c0"`
	C1 string `json:"c1"`
	A0 string `json:"a0"`
	A1 string `json:"a1"`
	D  string `json:"d"`
	F  string `json:"f"`
}

type GaiECDeliverySubmission struct {
	Schema      string             `json:"schema"`
	TaskID      string             `json:"task_id"`
	ServerIndex int                `json:"server_index"` // 1-based
	Blocks      []GaiECBlockRecord `json:"blocks"`
}

func (s *GaiECDeliverySubmission) Validate() error {
	if s == nil {
		return Reject(CodeMalformedRecord, "nil Gai-EC submission")
	}
	if s.Schema != SchemaID {
		return Reject(CodeMalformedRecord, "schema mismatch")
	}
	if s.TaskID == "" {
		return Reject(CodeMalformedRecord, "empty task_id")
	}
	if s.ServerIndex < 1 {
		return Reject(CodeInvalidIndex, "server_index must be >= 1")
	}
	if len(s.Blocks) != 8 {
		return Reject(CodeShapeMismatch, fmt.Sprintf("Gai-EC delivery requires w=8 blocks, got %d", len(s.Blocks)))
	}
	for j, b := range s.Blocks {
		for _, h := range []string{b.C0, b.C1, b.A0, b.A1} {
			if _, err := decodeCanonicalHex(h, 64); err != nil {
				return Reject(CodeNonCanonicalPoint, fmt.Sprintf("block %d point: %s", j, hexFieldReason(err)))
			}
		}
		for _, h := range []string{b.D, b.F} {
			if _, err := decodeCanonicalHex(h, 32); err != nil {
				return Reject(CodeNonCanonicalScalar, fmt.Sprintf("block %d response: %s", j, hexFieldReason(err)))
			}
		}
	}
	return nil
}

type AcceptedGaiECDelivery struct {
	Schema      string             `json:"schema"`
	TaskID      string             `json:"task_id"`
	ServerIndex int                `json:"server_index"`
	Blocks      []GaiECBlockRecord `json:"blocks"`
	DigestHex   string             `json:"digest_hex"`
}

// CanonicalGaiECDeliveryBytes encodes
//
//	u32 server_index | u32 w | w*(4*64B points | D 32B | F 32B)
//
// using little-endian integers, matching the canonical style of the other
// ledger records.
func CanonicalGaiECDeliveryBytes(s *GaiECDeliverySubmission) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 8+len(s.Blocks)*320)
	var u [4]byte
	binary.LittleEndian.PutUint32(u[:], uint32(s.ServerIndex))
	out = append(out, u[:]...)
	binary.LittleEndian.PutUint32(u[:], uint32(len(s.Blocks)))
	out = append(out, u[:]...)
	for _, b := range s.Blocks {
		for _, h := range []string{b.C0, b.C1, b.A0, b.A1} {
			raw, _ := hex.DecodeString(h)
			out = append(out, raw...)
		}
		for _, h := range []string{b.D, b.F} {
			raw, _ := hex.DecodeString(h)
			out = append(out, raw...)
		}
	}
	return out, nil
}

func decodeCanonicalHex(h string, n int) ([]byte, error) {
	if len(h) != 2*n {
		return nil, Reject(CodeShapeMismatch, fmt.Sprintf("expected %d hex chars, got %d", 2*n, len(h)))
	}
	if strings.ToLower(h) != h {
		return nil, Reject(CodeNonCanonicalScalar, "hex must be lowercase")
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, Reject(CodeMalformedRecord, "bad hex")
	}
	return b, nil
}

func hexFieldReason(err error) string {
	if re, ok := IsReject(err); ok {
		return re.Detail
	}
	return err.Error()
}
