package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"c5full/internal/c5/m1"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

const schema = "B5-Rdel-BLS12-381-gnark0.15.0-v1"

type manifest struct {
	Schema         string
	L, Constraints int
	PublicInputs   int    `json:"public_inputs,omitempty"` // Excludes the R1CS constant wire.
	Mask           int    `json:"maskctx_len"`
	CCS            string `json:"sha256_ccs"`
	PK             string `json:"sha256_pk"`
	VK             string `json:"sha256_vk"`
	CCSBytes       int    `json:"size_ccs_bytes"`
	PKBytes        int    `json:"size_pk_bytes"`
	VKBytes        int    `json:"size_vk_bytes"`
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (m manifest) check(width int, ccsOnly bool) error {
	if m.L != width || m.Mask != maskLen || m.Constraints <= 0 || m.CCS == "" || m.CCSBytes <= 0 ||
		(m.PublicInputs != 0 && m.PublicInputs != maskLen+16+12*width) {
		return fmt.Errorf("wrong circuit or missing CCS: need L=%d mask=%d", width, maskLen)
	}
	switch m.Schema {
	case "c5-blockchain-setup-artifact-v1":
		if width != 1 || m.Constraints != 891908 ||
			m.CCS != "258617aa796a7fd13a951cb68266fd7a68c4a5ddc85c684074b6082dd796ffee" ||
			m.PK != "93fb39895d25ed19cf60c9d36e93a050190d9a503f9c4d2f12789ae38fe78a52" ||
			m.VK != "0da6a524b4602e7ad971efe67bb90b04f23c224629280734ce1f34350d0fa704" {
			return fmt.Errorf("not canonical C5 L=1 parameters")
		}
	case schema:
	default:
		return fmt.Errorf("unknown parameter schema")
	}
	if !ccsOnly && (m.PK == "" || m.VK == "" || m.PKBytes <= 0 || m.VKBytes <= 0) {
		return fmt.Errorf("incomplete key set")
	}
	return nil
}

func (r *report) read(name, hash string, size int, dst io.ReaderFrom) error {
	t := now()
	data, err := os.ReadFile(filepath.Join(r.Params, name+".bin"))
	r.elapsed(name+"_read", t)
	if err != nil {
		return err
	}
	t = now()
	if len(data) != size || digest(data) != hash {
		return fmt.Errorf("%s size/hash mismatch", name)
	}
	r.elapsed(name+"_hash", t)
	t = now()
	src := bytes.NewReader(data)
	_, err = dst.ReadFrom(src)
	r.elapsed(name+"_deserialize", t)
	if err != nil {
		return err
	}
	if src.Len() != 0 {
		return fmt.Errorf("trailing %s data", name)
	}
	return nil
}

func (r *report) load() (*m1.Prover, error) {
	if r.Params == "" {
		return nil, fmt.Errorf("need -params")
	}
	start := now()
	data, err := os.ReadFile(filepath.Join(r.Params, "manifest.json"))
	if err != nil {
		return nil, err
	}
	m := &r.ParameterInfo
	if err = json.Unmarshal(data, m); err != nil {
		return nil, err
	}
	only := r.Stage == "setup" || r.Stage == "witness"
	if err = m.check(r.width(), only); err != nil {
		return nil, err
	}
	if r.Stage == "setup" && (m.PK != "" || m.VK != "") {
		return nil, fmt.Errorf("already set up: use compile-only CCS")
	}
	r.Constraints = m.Constraints
	p := &m1.Prover{L: m.L, MaskCtxLen: m.Mask}
	if r.Stage != "verify" {
		p.Ccs = groth16.NewCS(ecc.BLS12_381)
		if err = r.read("ccs", m.CCS, m.CCSBytes, p.Ccs); err != nil {
			return nil, err
		}
		if p.Constraints() != m.Constraints || p.Ccs.GetNbPublicVariables() != 1+maskLen+16+12*m.L {
			return nil, fmt.Errorf("CCS constraint or public dimension mismatch: %d / %d", p.Constraints(), p.Ccs.GetNbPublicVariables())
		}
	}
	if !only {
		p.Vk = groth16.NewVerifyingKey(ecc.BLS12_381)
		if err = r.read("vk", m.VK, m.VKBytes, p.Vk); err != nil {
			return nil, err
		}
		if p.Vk.NbPublicWitness() != maskLen+16+12*m.L+1 {
			return nil, fmt.Errorf("VK public dimension mismatch: %d", p.Vk.NbPublicWitness())
		}
		if r.Stage != "verify" {
			p.Pk = groth16.NewProvingKey(ecc.BLS12_381)
			if err = r.read("pk", m.PK, m.PKBytes, p.Pk); err != nil {
				return nil, err
			}
		}
	}
	r.elapsed("load", start)
	return p, nil
}

func (r *report) write(name string, fn func(io.Writer) (int64, error), sha *string, size *int) error {
	var buf bytes.Buffer
	t := now()
	_, err := fn(&buf)
	r.elapsed(name+"_serialize", t)
	if err != nil {
		return err
	}
	t = now()
	*size = buf.Len()
	*sha = digest(buf.Bytes())
	r.elapsed(name+"_output_hash", t)
	t = now()
	err = os.WriteFile(filepath.Join(r.Out, "params", name+".bin"), buf.Bytes(), 0600)
	r.elapsed(name+"_write", t)
	return err
}

func (r *report) setup(p *m1.Prover) error {
	if r.SetupCalls != 0 || p.Ccs == nil || p.Pk != nil || p.Vk != nil {
		return fmt.Errorf("setup requires unkeyed CCS")
	}
	r.SetupCalls++
	t := now()
	err := p.SetupKeys()
	r.elapsed("setup", t)
	return err
}

func (r *report) run() error {
	var p *m1.Prover
	var err error
	switch r.Stage {
	case "compile", "prepare":
		if r.Params != "" {
			return fmt.Errorf("compile/prepare do not read -params")
		}
		r.CompileCalls++
		t := now()
		p, err = m1.CompileOnly(r.width(), maskLen)
		r.elapsed("compile", t)
	case "setup", "load", "prove", "verify", "delivery", "witness":
		p, err = r.load()
	default:
		return fmt.Errorf("unknown stage")
	}
	if err != nil {
		return err
	}
	switch r.Stage {
	case "load":
		return nil
	case "compile", "prepare", "setup":
		r.Constraints = p.Constraints()
		if r.Stage != "compile" {
			if err = r.setup(p); err != nil {
				return err
			}
		}
		dir := filepath.Join(r.Out, "params")
		if err = os.Mkdir(dir, 0700); err != nil {
			return err
		}
		m := manifest{Schema: schema, L: p.L, Mask: maskLen, Constraints: r.Constraints,
			PublicInputs: p.Ccs.GetNbPublicVariables() - 1}
		if err = r.write("ccs", p.Ccs.WriteTo, &m.CCS, &m.CCSBytes); err != nil {
			return err
		}
		if p.HasKeys() {
			if err = r.write("pk", p.Pk.WriteRawTo, &m.PK, &m.PKBytes); err != nil {
				return err
			}
			if err = r.write("vk", p.Vk.WriteRawTo, &m.VK, &m.VKBytes); err != nil {
				return err
			}
		}
		r.ParameterInfo = m
		return save(filepath.Join(dir, "manifest.json"), m)
	default:
		return r.experiment(p)
	}
}
