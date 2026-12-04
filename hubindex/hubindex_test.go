package hubindex_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	api "github.com/mainvec/zirafa-hub-api/hub/go/api"
	"github.com/mainvec/zirafa-hub-api/hubindex"
)

func deterministicTestKey(t *testing.T, seedByte byte) (hubindex.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return hubindex.PublicKey{
		KeyID: hubindex.KeyIDFromPublicKey(pub),
		Key:   pub,
	}, priv
}

func sampleModelsBytes(t *testing.T) []byte {
	t.Helper()
	cat := &api.ModelCatalogue{
		SchemaVersion: 1,
		GeneratedAt:   "2026-12-04T00:00:00Z",
		Families: []*api.ModelFamily{
			{
				Id:              "qwen3-8b",
				Revision:        1,
				Name:            "Qwen 3 8B",
				Description:     "Strong general-purpose 8B model with reasoning and tool calling",
				Modality:        "chat",
				Architecture:    "qwen3",
				ParameterCountB: 8.2,
				ContextLength:   32768,
				QualityTier:     4,
				QualityScore:    88,
				Capabilities:    []string{"chat", "reasoning", "tools"},
				License:         "Apache-2.0",
				Kv:              &api.KVGeometry{Layers: 36, KvHeads: 8, KeyLength: 128, ValueLength: 128},
				Variants: []*api.ModelVariant{
					{
						Id:           "qwen3-8b",
						Format:       "gguf",
						Quantization: "Q4_K_M",
						IsDefault:    true,
						Hub:          "hf",
						SourceRepo:   "Qwen/Qwen3-8B-GGUF",
						Revision:     "0123456789abcdef0123456789abcdef01234567",
						Filename:     "Qwen3-8B-Q4_K_M.gguf",
						Url:          "https://huggingface.co/Qwen/Qwen3-8B-GGUF/resolve/0123456789abcdef0123456789abcdef01234567/Qwen3-8B-Q4_K_M.gguf",
						SizeBytes:    5_027_784_800,
						Sha256:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					},
				},
			},
		},
	}
	raw, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func sampleIndexBytes(t *testing.T, modelsBytes []byte, serial int64) []byte {
	t.Helper()
	sum := sha256.Sum256(modelsBytes)
	idx := &api.HubIndex{
		SchemaVersion: 1,
		Serial:        serial,
		GeneratedAt:   "2026-12-04T00:00:00Z",
		Collections: []*api.CollectionRef{
			{
				Kind:      hubindex.CollectionModels,
				Path:      "models.json",
				Sha256:    hex.EncodeToString(sum[:]),
				SizeBytes: int64(len(modelsBytes)),
				Count:     1,
			},
		},
	}
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func TestSignAndVerifyIndexAndModelsCatalogue(t *testing.T) {
	pub1, priv1 := deterministicTestKey(t, 1)
	pub2, _ := deterministicTestKey(t, 2)

	modelsRaw := sampleModelsBytes(t)
	indexRaw := sampleIndexBytes(t, modelsRaw, 7)

	sigRaw, err := hubindex.SignIndex(indexRaw, pub1.KeyID, priv1)
	if err != nil {
		t.Fatalf("SignIndex() error = %v", err)
	}

	idx, keyID, err := hubindex.VerifyIndex(indexRaw, sigRaw, []hubindex.PublicKey{pub2, pub1})
	if err != nil {
		t.Fatalf("VerifyIndex() error = %v", err)
	}
	if keyID != pub1.KeyID {
		t.Fatalf("keyID = %q, want %q", keyID, pub1.KeyID)
	}
	if idx.Serial != 7 || idx.SchemaVersion != 1 {
		t.Fatalf("idx = %+v, want serial=7 schema=1", idx)
	}

	// VerifyIndexHeaders must match VerifyIndex.
	var env hubindex.SignatureEnvelope
	if err := json.Unmarshal(sigRaw, &env); err != nil {
		t.Fatal(err)
	}
	if _, gotKey, err := hubindex.VerifyIndexHeaders(indexRaw, env.KeyID, env.Signature, []hubindex.PublicKey{pub1}); err != nil || gotKey != pub1.KeyID {
		t.Fatalf("VerifyIndexHeaders() = (%q, %v), want (%q, nil)", gotKey, err, pub1.KeyID)
	}

	// VerifyModelsCatalogue accepts matching bytes.
	cat, err := hubindex.VerifyModelsCatalogue(idx, modelsRaw)
	if err != nil {
		t.Fatalf("VerifyModelsCatalogue() error = %v", err)
	}
	if len(cat.Families) != 1 || cat.Families[0].Id != "qwen3-8b" {
		t.Fatalf("cat.Families = %+v, want 1 family qwen3-8b", cat.Families)
	}
}

func TestVerifyIndexRejectsTamperingAndInvalidSchemas(t *testing.T) {
	pub1, priv1 := deterministicTestKey(t, 1)
	pubOther, _ := deterministicTestKey(t, 9)

	modelsRaw := sampleModelsBytes(t)
	indexRaw := sampleIndexBytes(t, modelsRaw, 10)
	sigRaw, err := hubindex.SignIndex(indexRaw, pub1.KeyID, priv1)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("tampered index bytes", func(t *testing.T) {
		tampered := append([]byte(nil), indexRaw...)
		tampered[len(tampered)-2] = ' '
		if _, _, err := hubindex.VerifyIndex(tampered, sigRaw, []hubindex.PublicKey{pub1}); !errors.Is(err, hubindex.ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("unknown key ID", func(t *testing.T) {
		if _, _, err := hubindex.VerifyIndex(indexRaw, sigRaw, []hubindex.PublicKey{pubOther}); !errors.Is(err, hubindex.ErrUnknownKey) {
			t.Fatalf("err = %v, want ErrUnknownKey", err)
		}
	})

	t.Run("bad signature bytes", func(t *testing.T) {
		badSig, _ := json.Marshal(hubindex.SignatureEnvelope{
			KeyID:     pub1.KeyID,
			Signature: base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
		})
		if _, _, err := hubindex.VerifyIndex(indexRaw, badSig, []hubindex.PublicKey{pub1}); !errors.Is(err, hubindex.ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("unknown JSON field rejected strictly", func(t *testing.T) {
		badJSON := []byte(`{"schemaVersion":1,"serial":1,"generatedAt":"2026-12-04T00:00:00Z","bogus":true}`)
		sig, _ := hubindex.SignIndex(badJSON, pub1.KeyID, priv1)
		if _, _, err := hubindex.VerifyIndex(badJSON, sig, []hubindex.PublicKey{pub1}); !errors.Is(err, hubindex.ErrInvalidSchema) {
			t.Fatalf("err = %v, want ErrInvalidSchema", err)
		}
	})

	t.Run("newer schema version rejected", func(t *testing.T) {
		futureJSON := []byte(`{"schemaVersion":2,"serial":1,"generatedAt":"2026-12-04T00:00:00Z"}`)
		sig, _ := hubindex.SignIndex(futureJSON, pub1.KeyID, priv1)
		if _, _, err := hubindex.VerifyIndex(futureJSON, sig, []hubindex.PublicKey{pub1}); !errors.Is(err, hubindex.ErrUnsupportedSchema) {
			t.Fatalf("err = %v, want ErrUnsupportedSchema", err)
		}
	})
}

func TestCheckSerialAndCollectionVerification(t *testing.T) {
	if err := hubindex.CheckSerial(10, 10); err != nil {
		t.Fatalf("CheckSerial(10, 10) = %v, want nil", err)
	}
	if err := hubindex.CheckSerial(10, 11); err != nil {
		t.Fatalf("CheckSerial(10, 11) = %v, want nil", err)
	}
	if err := hubindex.CheckSerial(10, 9); !errors.Is(err, hubindex.ErrRollback) {
		t.Fatalf("CheckSerial(10, 9) = %v, want ErrRollback", err)
	}

	pub1, priv1 := deterministicTestKey(t, 1)
	modelsRaw := sampleModelsBytes(t)
	indexRaw := sampleIndexBytes(t, modelsRaw, 1)
	sigRaw, _ := hubindex.SignIndex(indexRaw, pub1.KeyID, priv1)
	idx, _, err := hubindex.VerifyIndex(indexRaw, sigRaw, []hubindex.PublicKey{pub1})
	if err != nil {
		t.Fatal(err)
	}

	// Tampered content of same length -> hash mismatch.
	tamperedSameLen := append([]byte(nil), modelsRaw...)
	tamperedSameLen[0] = ' '
	if _, err := hubindex.VerifyModelsCatalogue(idx, tamperedSameLen); !errors.Is(err, hubindex.ErrHashMismatch) {
		t.Fatalf("VerifyModelsCatalogue(tampered) = %v, want ErrHashMismatch", err)
	}

	// Wrong length -> size mismatch.
	if _, err := hubindex.VerifyModelsCatalogue(idx, append(modelsRaw, ' ')); !errors.Is(err, hubindex.ErrSizeMismatch) {
		t.Fatalf("VerifyModelsCatalogue(extra byte) = %v, want ErrSizeMismatch", err)
	}

	// Compatible semver helper.
	if !hubindex.Compatible("0.1.0", "0.1.1-ea.1") {
		t.Fatal("Compatible(0.1.0, 0.1.1-ea.1) = false, want true")
	}
	if hubindex.Compatible("0.2.0", "0.1.1-ea.1") {
		t.Fatal("Compatible(0.2.0, 0.1.1-ea.1) = true, want false")
	}
	if !hubindex.Compatible("0.1.0", "devel") {
		t.Fatal("Compatible(0.1.0, devel) = false, want true")
	}
}
