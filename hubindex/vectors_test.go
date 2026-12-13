package hubindex_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	api "github.com/mainvec/zirafa-hub-api/hub/go/api"
	"github.com/mainvec/zirafa-hub-api/hubindex"
)

func TestKeyParsingAndVerifyCollectionDocument(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x42 + i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	parsedPub, err := hubindex.ParsePublicKeyBase64(base64.StdEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatalf("ParsePublicKeyBase64() error = %v", err)
	}
	if parsedPub.KeyID != hubindex.KeyIDFromPublicKey(pub) {
		t.Fatalf("KeyID = %q, want %q", parsedPub.KeyID, hubindex.KeyIDFromPublicKey(pub))
	}

	parsedSeedPriv, err := hubindex.ParsePrivateKeyBase64(base64.StdEncoding.EncodeToString(seed))
	if err != nil {
		t.Fatalf("ParsePrivateKeyBase64(seed) error = %v", err)
	}
	if !parsedSeedPriv.Equal(priv) {
		t.Fatal("parsedSeedPriv != priv")
	}
	parsedFullPriv, err := hubindex.ParsePrivateKeyBase64(base64.StdEncoding.EncodeToString(priv))
	if err != nil {
		t.Fatalf("ParsePrivateKeyBase64(full) error = %v", err)
	}
	if !parsedFullPriv.Equal(priv) {
		t.Fatal("parsedFullPriv != priv")
	}

	// Verify lazy per-document collection + document verification (for runtimes/recipes).
	docRaw := []byte(`{"id":"llama-cpp-b1234","version":"b1234"}` + "\n")
	docSum := sha256.Sum256(docRaw)
	col := &api.Collection{
		SchemaVersion: 1,
		Kind:          hubindex.CollectionRuntimes,
		Entries: []*api.CollectionEntry{
			{
				Id:        "llama-cpp-b1234",
				Revision:  1,
				Title:     "llama.cpp b1234",
				Document:  "runtimes/llama-cpp-b1234.json",
				Sha256:    hex.EncodeToString(docSum[:]),
				SizeBytes: int64(len(docRaw)),
			},
		},
	}
	colRaw, err := json.MarshalIndent(col, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	colSum := sha256.Sum256(colRaw)
	idx := &api.HubIndex{
		SchemaVersion: 1,
		Serial:        3,
		GeneratedAt:   "2026-12-04T00:00:00Z",
		Collections: []*api.CollectionRef{
			{
				Kind:      hubindex.CollectionRuntimes,
				Path:      "runtimes.json",
				Sha256:    hex.EncodeToString(colSum[:]),
				SizeBytes: int64(len(colRaw)),
				Count:     1,
			},
		},
	}
	idxRaw, _ := json.MarshalIndent(idx, "", "  ")
	sigRaw, err := hubindex.SignIndex(idxRaw, "", priv)
	if err != nil {
		t.Fatal(err)
	}
	verifiedIdx, _, err := hubindex.VerifyIndex(idxRaw, sigRaw, []hubindex.PublicKey{parsedPub})
	if err != nil {
		t.Fatalf("VerifyIndex() error = %v", err)
	}
	verifiedCol, err := hubindex.VerifyCollection(verifiedIdx, hubindex.CollectionRuntimes, colRaw)
	if err != nil {
		t.Fatalf("VerifyCollection() error = %v", err)
	}
	if err := hubindex.VerifyDocument(verifiedCol.Entries[0], docRaw); err != nil {
		t.Fatalf("VerifyDocument() error = %v", err)
	}
	badDoc := append([]byte(nil), docRaw...)
	badDoc[0] = ' '
	if err := hubindex.VerifyDocument(verifiedCol.Entries[0], badDoc); !errors.Is(err, hubindex.ErrHashMismatch) {
		t.Fatalf("VerifyDocument(tampered) = %v, want ErrHashMismatch", err)
	}
}

func TestVerifyMLXMultiPartVariantAndValidationRules(t *testing.T) {
	pub, priv := deterministicTestKey(t, 7)

	cat := &api.ModelCatalogue{
		SchemaVersion: 1,
		GeneratedAt:   "2026-12-04T00:00:00Z",
		Families: []*api.ModelFamily{
			{
				Id:              "qwen3-4b",
				Revision:        1,
				Name:            "Qwen 3 4B",
				Description:     "Compact 4B reasoning and chat model",
				Modality:        "chat",
				Architecture:    "qwen3",
				ParameterCountB: 4.0,
				ContextLength:   32768,
				QualityTier:     3,
				QualityScore:    82,
				Capabilities:    []string{"chat", "reasoning"},
				License:         "Apache-2.0",
				Variants: []*api.ModelVariant{
					{
						Id:           "qwen3-4b-mlx-4bit",
						Format:       "mlx",
						Quantization: "4bit",
						Hub:          "hf",
						SourceRepo:   "mlx-community/Qwen3-4B-4bit",
						Revision:     "0123456789abcdef0123456789abcdef01234567",
						SizeBytes:    2_400_000_000,
						Parts: []*api.ModelPart{
							{
								Role:      "weights",
								Filename:  "model.safetensors",
								Url:       "https://huggingface.co/mlx-community/Qwen3-4B-4bit/resolve/0123456789abcdef0123456789abcdef01234567/model.safetensors",
								SizeBytes: 2_399_000_000,
								Sha256:    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
							},
							{
								Role:      "config",
								Filename:  "config.json",
								Url:       "https://huggingface.co/mlx-community/Qwen3-4B-4bit/resolve/0123456789abcdef0123456789abcdef01234567/config.json",
								SizeBytes: 1_000_000,
								Sha256:    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
							},
						},
					},
				},
			},
		},
	}
	modelsRaw, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	indexRaw := sampleIndexBytes(t, modelsRaw, 1)
	sigRaw, _ := hubindex.SignIndex(indexRaw, pub.KeyID, priv)
	idx, _, err := hubindex.VerifyIndex(indexRaw, sigRaw, []hubindex.PublicKey{pub})
	if err != nil {
		t.Fatalf("VerifyIndex() error = %v", err)
	}
	if _, err := hubindex.VerifyModelsCatalogue(idx, modelsRaw); err != nil {
		t.Fatalf("VerifyModelsCatalogue(mlx multi-part) error = %v", err)
	}

	// Accept forward-compatible lowercase format slugs under schemaVersion 1.
	for _, fmtSlug := range []string{"safetensors", "litertlm", "ggml", "onnx"} {
		cat.Families[0].Variants[0].Format = fmtSlug
		raw, _ := json.MarshalIndent(cat, "", "  ")
		idxRaw := sampleIndexBytes(t, raw, 1)
		sig, _ := hubindex.SignIndex(idxRaw, pub.KeyID, priv)
		vIdx, _, _ := hubindex.VerifyIndex(idxRaw, sig, []hubindex.PublicKey{pub})
		if _, err := hubindex.VerifyModelsCatalogue(vIdx, raw); err != nil {
			t.Fatalf("VerifyModelsCatalogue(format=%q) error = %v, want nil", fmtSlug, err)
		}
	}

	// Reject malformed format slugs.
	for _, badFmt := range []string{"", "ONNX", "bad format", "../gguf"} {
		cat.Families[0].Variants[0].Format = badFmt
		badRaw, _ := json.MarshalIndent(cat, "", "  ")
		badIdxRaw := sampleIndexBytes(t, badRaw, 1)
		badSig, _ := hubindex.SignIndex(badIdxRaw, pub.KeyID, priv)
		badIdx, _, _ := hubindex.VerifyIndex(badIdxRaw, badSig, []hubindex.PublicKey{pub})
		if _, err := hubindex.VerifyModelsCatalogue(badIdx, badRaw); !errors.Is(err, hubindex.ErrInvalidSchema) {
			t.Fatalf("VerifyModelsCatalogue(bad format=%q) = %v, want ErrInvalidSchema", badFmt, err)
		}
	}
	cat.Families[0].Variants[0].Format = "mlx"

	// Reject malformed family modality slug.
	cat.Families[0].Modality = "Bad Modality!"
	badModRaw, _ := json.MarshalIndent(cat, "", "  ")
	badModIdxRaw := sampleIndexBytes(t, badModRaw, 1)
	badModSig, _ := hubindex.SignIndex(badModIdxRaw, pub.KeyID, priv)
	badModIdx, _, _ := hubindex.VerifyIndex(badModIdxRaw, badModSig, []hubindex.PublicKey{pub})
	if _, err := hubindex.VerifyModelsCatalogue(badModIdx, badModRaw); !errors.Is(err, hubindex.ErrInvalidSchema) {
		t.Fatalf("VerifyModelsCatalogue(bad modality) = %v, want ErrInvalidSchema", err)
	}
}

func TestConformanceVectorFile(t *testing.T) {
	dir := filepath.Join("testdata", "vectors", "valid")
	keyRaw, err := os.ReadFile(filepath.Join(dir, "key.json"))
	if err != nil {
		t.Fatalf("read key.json: %v", err)
	}
	var keyMeta struct {
		PublicKeyBase64 string `json:"publicKeyBase64"`
		KeyID           string `json:"keyId"`
	}
	if err := json.Unmarshal(keyRaw, &keyMeta); err != nil {
		t.Fatalf("unmarshal key.json: %v", err)
	}
	indexRaw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatalf("read index.json: %v", err)
	}
	sigRaw, err := os.ReadFile(filepath.Join(dir, "index.json.sig"))
	if err != nil {
		t.Fatalf("read index.json.sig: %v", err)
	}
	modelsRaw, err := os.ReadFile(filepath.Join(dir, "models.json"))
	if err != nil {
		t.Fatalf("read models.json: %v", err)
	}

	pub, err := hubindex.ParsePublicKeyBase64(keyMeta.PublicKeyBase64)
	if err != nil {
		t.Fatalf("ParsePublicKeyBase64() error = %v", err)
	}
	if pub.KeyID != keyMeta.KeyID {
		t.Fatalf("keyId = %q, want %q", pub.KeyID, keyMeta.KeyID)
	}
	idx, gotKeyID, err := hubindex.VerifyIndex(indexRaw, sigRaw, []hubindex.PublicKey{pub})
	if err != nil {
		t.Fatalf("VerifyIndex(vector) error = %v", err)
	}
	if gotKeyID != keyMeta.KeyID {
		t.Fatalf("gotKeyID = %q, want %q", gotKeyID, keyMeta.KeyID)
	}
	cat, err := hubindex.VerifyModelsCatalogue(idx, modelsRaw)
	if err != nil {
		t.Fatalf("VerifyModelsCatalogue(vector) error = %v", err)
	}
	if len(cat.Families) != 1 {
		t.Fatalf("len(cat.Families) = %d, want 1", len(cat.Families))
	}
}
