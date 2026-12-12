package hubindex_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	api "github.com/mainvec/zirafa-hub-api/hub/go/api"
	"github.com/mainvec/zirafa-hub-api/hubindex"
)

func sampleRecipe() *api.Recipe {
	return &api.Recipe{
		Id:          "qwen3-8b-llamacpp-fast",
		Revision:    1,
		Publisher:   "zirafa",
		Title:       "Qwen 3 8B on llama.cpp (Balanced)",
		Description: "General chat and coding with 32K context and Q8_0 KV cache",
		Modality:    "chat",
		Tags:        []string{"chat", "coding", "reasoning"},
		Model: &api.RecipeModelRef{
			FamilyId:     "qwen3-8b",
			VariantId:    "qwen3-8b",
			Hub:          "hf",
			Repo:         "Qwen/Qwen3-8B-GGUF",
			Quantization: "Q4_K_M",
		},
		Runtime: &api.RecipeRuntimeRef{
			Id:          "llamacpp",
			MinRevision: 1,
			Backend:     "metal",
		},
		ContextSize: 32768,
		Params: []*api.RecipeParam{
			{Name: "flash_attn", Value: "on"},
			{Name: "cache_type_k", Value: "q8_0"},
			{Name: "cache_type_v", Value: "q8_0"},
		},
		Targets: []*api.Platform{
			{Os: "darwin", Arch: "arm64", Backend: "metal", GpuVendor: "apple", MinRamBytes: 16 << 30},
			{Os: "linux", Arch: "amd64", Backend: "cuda", GpuVendor: "nvidia", MinVramBytes: 8 << 30},
		},
		Benchmarks: []*api.RecipeBenchmark{
			{
				Hardware: &api.RecipeHardware{
					MachineLabel:  "MacBook Pro M3 Pro 18 GB",
					Os:            "darwin",
					OsVersion:     "15.3",
					Arch:          "arm64",
					Cpu:           "Apple M3 Pro",
					Gpu:           "Apple M3 Pro (14-core)",
					GpuVendor:     "apple",
					Backend:       "metal",
					RamBytes:      18 << 30,
					UnifiedMemory: true,
				},
				RuntimeVersion:        "b5120/metal",
				ZirafaVersion:         "0.1.1",
				ContextTokens:         32768,
				GenTokensPerSecond:    41.2,
				PromptTokensPerSecond: 610.0,
				MemoryBytes:           6_400_000_000,
				MeasuredAt:            "2026-12-07",
			},
			{
				Hardware: &api.RecipeHardware{
					MachineLabel: "RTX 4070 12 GB Linux",
					Os:           "linux",
					Arch:         "amd64",
					Gpu:          "NVIDIA GeForce RTX 4070",
					GpuVendor:    "nvidia",
					Backend:      "cuda",
					RamBytes:     32 << 30,
					VramBytes:    12 << 30,
				},
				RuntimeVersion:        "b5120/cuda",
				ZirafaVersion:         "0.1.1",
				ContextTokens:         32768,
				GenTokensPerSecond:    84.5,
				PromptTokensPerSecond: 1420.0,
				MemoryBytes:           6_700_000_000,
				MeasuredAt:            "2026-12-07",
			},
		},
	}
}

func entryForDoc(t *testing.T, id string, rev int32, raw []byte) *api.CollectionEntry {
	t.Helper()
	sum := sha256.Sum256(raw)
	return &api.CollectionEntry{
		Id:        id,
		Revision:  rev,
		Publisher: "zirafa",
		Title:     "Test Recipe",
		Document:  "recipes/" + id + "/1.json",
		Sha256:    hex.EncodeToString(sum[:]),
		SizeBytes: int64(len(raw)),
	}
}

func TestVerifyRecipeDocumentValid(t *testing.T) {
	rec := sampleRecipe()
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	entry := entryForDoc(t, rec.Id, rec.Revision, raw)

	got, err := hubindex.VerifyRecipeDocument(entry, raw)
	if err != nil {
		t.Fatalf("VerifyRecipeDocument() error = %v", err)
	}
	if got.Id != rec.Id || len(got.Benchmarks) != 2 || got.Benchmarks[0].Hardware.MachineLabel != "MacBook Pro M3 Pro 18 GB" {
		t.Fatalf("unexpected decoded recipe: %+v", got)
	}

	// Verify extended canonical modalities under schemaVersion 1.
	for _, mod := range []string{"embeddings", "rerank", "decision", "stt", "tts", "image"} {
		r := sampleRecipe()
		r.Modality = mod
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		e := entryForDoc(t, r.Id, r.Revision, b)
		e.Modalities = []string{mod}
		if _, err := hubindex.VerifyRecipeDocument(e, b); err != nil {
			t.Fatalf("VerifyRecipeDocument(modality=%q) error = %v", mod, err)
		}
	}
}

func TestVerifyRecipeDocumentRejectsInvalid(t *testing.T) {
	base := sampleRecipe()
	baseRaw, _ := json.MarshalIndent(base, "", "  ")
	baseEntry := entryForDoc(t, base.Id, base.Revision, baseRaw)

	t.Run("tampered bytes", func(t *testing.T) {
		tampered := append([]byte(nil), baseRaw...)
		tampered[0] = ' '
		if _, err := hubindex.VerifyRecipeDocument(baseEntry, tampered); !errors.Is(err, hubindex.ErrHashMismatch) {
			t.Fatalf("err = %v, want ErrHashMismatch", err)
		}
	})

	t.Run("id mismatch", func(t *testing.T) {
		badEntry := entryForDoc(t, "other-id", base.Revision, baseRaw)
		if _, err := hubindex.VerifyRecipeDocument(badEntry, baseRaw); !errors.Is(err, hubindex.ErrInvalidSchema) {
			t.Fatalf("err = %v, want ErrInvalidSchema", err)
		}
	})

	t.Run("revision mismatch", func(t *testing.T) {
		badEntry := entryForDoc(t, base.Id, 99, baseRaw)
		if _, err := hubindex.VerifyRecipeDocument(badEntry, baseRaw); !errors.Is(err, hubindex.ErrInvalidSchema) {
			t.Fatalf("err = %v, want ErrInvalidSchema", err)
		}
	})

	t.Run("unknown JSON field", func(t *testing.T) {
		badRaw := []byte(`{"id":"x","revision":1,"bogus":true}`)
		entry := entryForDoc(t, "x", 1, badRaw)
		if _, err := hubindex.VerifyRecipeDocument(entry, badRaw); !errors.Is(err, hubindex.ErrInvalidSchema) {
			t.Fatalf("err = %v, want ErrInvalidSchema", err)
		}
	})

	cases := []struct {
		name   string
		mutate func(*api.Recipe)
	}{
		{"missing targets", func(r *api.Recipe) { r.Targets = nil }},
		{"missing benchmarks", func(r *api.Recipe) { r.Benchmarks = nil }},
		{"missing hardware in benchmark", func(r *api.Recipe) { r.Benchmarks[0].Hardware = nil }},
		{"empty machine label", func(r *api.Recipe) { r.Benchmarks[0].Hardware.MachineLabel = "" }},
		{"non-positive gen tok/s", func(r *api.Recipe) { r.Benchmarks[0].GenTokensPerSecond = 0 }},
		{"missing model ref", func(r *api.Recipe) { r.Model = nil }},
		{"missing runtime id", func(r *api.Recipe) { r.Runtime.Id = "" }},
		{"empty param name", func(r *api.Recipe) { r.Params = []*api.RecipeParam{{Name: "", Value: "1"}} }},
		{"invalid publisher slug", func(r *api.Recipe) { r.Publisher = "Bad Publisher!" }},
		{"invalid modality slug", func(r *api.Recipe) { r.Modality = "Bad Modality!" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := sampleRecipe()
			tc.mutate(rec)
			raw, _ := json.MarshalIndent(rec, "", "  ")
			entry := entryForDoc(t, rec.Id, rec.Revision, raw)
			if _, err := hubindex.VerifyRecipeDocument(entry, raw); !errors.Is(err, hubindex.ErrInvalidSchema) {
				t.Fatalf("err = %v, want ErrInvalidSchema", err)
			}
		})
	}

	t.Run("publisher mismatch", func(t *testing.T) {
		badEntry := entryForDoc(t, base.Id, base.Revision, baseRaw)
		badEntry.Publisher = "peonist-ai"
		if _, err := hubindex.VerifyRecipeDocument(badEntry, baseRaw); !errors.Is(err, hubindex.ErrInvalidSchema) {
			t.Fatalf("err = %v, want ErrInvalidSchema", err)
		}
	})
}

func TestVerifyRuntimeDocument(t *testing.T) {
	raw := []byte(`{"id":"llamacpp","revision":2,"publisher":"zirafa","server_binary":"llama-server"}`)
	entry := entryForDoc(t, "llamacpp", 2, raw)
	entry.Document = "runtimes/llamacpp/2.json"

	if err := hubindex.VerifyRuntimeDocument(entry, raw); err != nil {
		t.Fatalf("VerifyRuntimeDocument(valid) error = %v", err)
	}

	badRev := entryForDoc(t, "llamacpp", 3, raw)
	if err := hubindex.VerifyRuntimeDocument(badRev, raw); !errors.Is(err, hubindex.ErrInvalidSchema) {
		t.Fatalf("revision mismatch err = %v, want ErrInvalidSchema", err)
	}

	badPub := entryForDoc(t, "llamacpp", 2, raw)
	badPub.Publisher = "other"
	if err := hubindex.VerifyRuntimeDocument(badPub, raw); !errors.Is(err, hubindex.ErrInvalidSchema) {
		t.Fatalf("publisher mismatch err = %v, want ErrInvalidSchema", err)
	}

	badSlugRaw := []byte(`{"id":"llamacpp","revision":2,"publisher":"INVALID SLUG"}`)
	badSlugEntry := entryForDoc(t, "llamacpp", 2, badSlugRaw)
	badSlugEntry.Publisher = "INVALID SLUG"
	if err := hubindex.VerifyRuntimeDocument(badSlugEntry, badSlugRaw); !errors.Is(err, hubindex.ErrInvalidSchema) {
		t.Fatalf("invalid publisher slug err = %v, want ErrInvalidSchema", err)
	}
}
