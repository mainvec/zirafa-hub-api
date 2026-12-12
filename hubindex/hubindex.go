// NOMVEP: Pure Go verifier, signer, and rollback guard for Zirafa Hub indexes.
// Zero network or filesystem I/O — callers supply raw bytes and trusted public keys.
package hubindex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	api "github.com/mainvec/zirafa-hub-api/hub/go/api"
)

const (
	// SupportedSchemaVersion is the Hub index and catalogue schema version understood by this verifier.
	SupportedSchemaVersion int32 = 1

	CollectionModels   = "models"
	CollectionRuntimes = "runtimes"
	CollectionRecipes  = "recipes"

	HeaderKeyID     = "X-Zirafa-Key-Id"
	HeaderSignature = "X-Zirafa-Signature"
)

var (
	ErrInvalidSignature   = errors.New("hubindex: invalid signature")
	ErrUnknownKey         = errors.New("hubindex: unknown signing key")
	ErrInvalidSchema      = errors.New("hubindex: invalid schema")
	ErrUnsupportedSchema  = errors.New("hubindex: unsupported schema version")
	ErrRollback           = errors.New("hubindex: index serial rollback detected")
	ErrCollectionNotFound = errors.New("hubindex: collection not found in index")
	ErrHashMismatch       = errors.New("hubindex: sha256 digest mismatch")
	ErrSizeMismatch       = errors.New("hubindex: byte size mismatch")
)

// PublicKey represents a trusted Ed25519 signing key paired with its KeyID.
type PublicKey struct {
	KeyID string
	Key   ed25519.PublicKey
}

// SignatureEnvelope is the JSON format of index.json.sig.
type SignatureEnvelope struct {
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

// KeyIDFromPublicKey derives the canonical 16-character lowercase hex key identifier
// from the SHA-256 digest of a raw Ed25519 public key.
func KeyIDFromPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ParsePublicKeyBase64 parses a base64-encoded 32-byte Ed25519 public key and derives its KeyID.
func ParsePublicKeyBase64(b64 string) (PublicKey, error) {
	raw, err := decodeBase64(strings.TrimSpace(b64))
	if err != nil {
		return PublicKey{}, fmt.Errorf("hubindex: decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return PublicKey{}, fmt.Errorf("hubindex: invalid public key length %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	pub := ed25519.PublicKey(raw)
	return PublicKey{
		KeyID: KeyIDFromPublicKey(pub),
		Key:   pub,
	}, nil
}

// ParsePrivateKeyBase64 parses a base64-encoded Ed25519 private key (either 64-byte full key or 32-byte seed).
func ParsePrivateKeyBase64(b64 string) (ed25519.PrivateKey, error) {
	raw, err := decodeBase64(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("hubindex: decode private key: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("hubindex: invalid private key length %d, want %d or %d", len(raw), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

// SignIndex signs the exact bytes of index.json with priv and returns the serialized SignatureEnvelope JSON.
// If keyID is empty, it is derived from priv's public key via KeyIDFromPublicKey.
func SignIndex(indexBytes []byte, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("hubindex: invalid private key length %d", len(priv))
	}
	if len(indexBytes) == 0 {
		return nil, fmt.Errorf("%w: empty index bytes", ErrInvalidSchema)
	}
	if keyID == "" {
		pub, ok := priv.Public().(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("hubindex: unable to derive public key")
		}
		keyID = KeyIDFromPublicKey(pub)
	}
	sig := ed25519.Sign(priv, indexBytes)
	env := SignatureEnvelope{
		KeyID:     keyID,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// VerifyIndex verifies the Ed25519 signature in sigBytes over indexBytes against trusted keys,
// then strictly decodes and validates the HubIndex payload.
func VerifyIndex(indexBytes, sigBytes []byte, trusted []PublicKey) (*api.HubIndex, string, error) {
	var env SignatureEnvelope
	if err := decodeStrictJSON(sigBytes, &env); err != nil {
		return nil, "", fmt.Errorf("%w: malformed signature envelope: %v", ErrInvalidSignature, err)
	}
	return VerifyIndexHeaders(indexBytes, env.KeyID, env.Signature, trusted)
}

// VerifyIndexHeaders verifies an index payload against HTTP signature header values
// (X-Zirafa-Key-Id and X-Zirafa-Signature), then strictly decodes and validates the HubIndex.
func VerifyIndexHeaders(indexBytes []byte, keyID, sigBase64 string, trusted []PublicKey) (*api.HubIndex, string, error) {
	keyID = strings.TrimSpace(keyID)
	sigBase64 = strings.TrimSpace(sigBase64)
	if keyID == "" {
		return nil, "", fmt.Errorf("%w: empty keyId", ErrUnknownKey)
	}
	var pub *PublicKey
	for i := range trusted {
		if trusted[i].KeyID == keyID {
			pub = &trusted[i]
			break
		}
	}
	if pub == nil || len(pub.Key) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("%w: %q", ErrUnknownKey, keyID)
	}

	sig, err := decodeBase64(sigBase64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, "", fmt.Errorf("%w: malformed signature encoding", ErrInvalidSignature)
	}
	if !ed25519.Verify(pub.Key, indexBytes, sig) {
		return nil, "", ErrInvalidSignature
	}

	if err := checkSchemaVersionPeek(indexBytes); err != nil {
		return nil, "", err
	}

	var idx api.HubIndex
	if err := decodeStrictJSON(indexBytes, &idx); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	if err := validateHubIndex(&idx); err != nil {
		return nil, "", err
	}
	return &idx, pub.KeyID, nil
}

// CheckSerial rejects any candidate serial strictly lower than a previously accepted serial.
func CheckSerial(previousSerial, nextSerial int64) error {
	if nextSerial < previousSerial {
		return fmt.Errorf("%w: got serial %d < previous %d", ErrRollback, nextSerial, previousSerial)
	}
	return nil
}

// VerifyModelsCatalogue verifies the byte size and SHA-256 digest of models.json against
// the signed index's "models" collection reference, then strictly decodes and validates it.
func VerifyModelsCatalogue(idx *api.HubIndex, modelsBytes []byte) (*api.ModelCatalogue, error) {
	ref, err := verifyCollectionBytes(idx, CollectionModels, modelsBytes)
	if err != nil {
		return nil, err
	}
	if err := checkSchemaVersionPeek(modelsBytes); err != nil {
		return nil, err
	}
	var cat api.ModelCatalogue
	if err := decodeStrictJSON(modelsBytes, &cat); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	if err := validateModelCatalogue(&cat); err != nil {
		return nil, err
	}
	if ref.Count > 0 && int(ref.Count) != len(cat.Families) {
		return nil, fmt.Errorf("%w: index count %d does not match catalogue families %d", ErrInvalidSchema, ref.Count, len(cat.Families))
	}
	return &cat, nil
}

// VerifyCollection verifies a lazy per-document collection (e.g. "runtimes", "recipes")
// against the signed index, then strictly decodes and validates it.
func VerifyCollection(idx *api.HubIndex, kind string, colBytes []byte) (*api.Collection, error) {
	ref, err := verifyCollectionBytes(idx, kind, colBytes)
	if err != nil {
		return nil, err
	}
	if err := checkSchemaVersionPeek(colBytes); err != nil {
		return nil, err
	}
	var col api.Collection
	if err := decodeStrictJSON(colBytes, &col); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	if err := validateCollection(&col, kind); err != nil {
		return nil, err
	}
	if ref.Count > 0 && int(ref.Count) != len(col.Entries) {
		return nil, fmt.Errorf("%w: index count %d does not match collection entries %d", ErrInvalidSchema, ref.Count, len(col.Entries))
	}
	return &col, nil
}

// VerifyDocument verifies raw document bytes against a verified CollectionEntry's SizeBytes and Sha256.
func VerifyDocument(entry *api.CollectionEntry, docBytes []byte) error {
	if entry == nil {
		return fmt.Errorf("%w: nil collection entry", ErrInvalidSchema)
	}
	if err := checkSizeAndHash(docBytes, entry.SizeBytes, entry.Sha256); err != nil {
		return err
	}
	return nil
}

// ValidSlug reports whether s is a canonical lowercase slug
// matching ^[a-z0-9][a-z0-9._-]*$ (1..64 chars).
func ValidSlug(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ValidPublisherSlug reports whether s is a canonical lowercase publisher slug
// matching ^[a-z0-9][a-z0-9._-]*$ (1..64 chars).
func ValidPublisherSlug(s string) bool {
	return ValidSlug(s)
}

// VerifyRuntimeDocument verifies a runtime definition's SHA-256 and byte size against
// its verified CollectionEntry and enforces ID, revision, and publisher agreement.
func VerifyRuntimeDocument(entry *api.CollectionEntry, docBytes []byte) error {
	if err := VerifyDocument(entry, docBytes); err != nil {
		return err
	}
	var hdr struct {
		ID        string `json:"id"`
		Revision  int32  `json:"revision"`
		Publisher string `json:"publisher"`
	}
	if err := json.Unmarshal(docBytes, &hdr); err != nil {
		return fmt.Errorf("%w: decode runtime header: %v", ErrInvalidSchema, err)
	}
	if hdr.ID != entry.Id {
		return fmt.Errorf("%w: runtime id %q does not match collection entry id %q", ErrInvalidSchema, hdr.ID, entry.Id)
	}
	if hdr.Revision < 0 {
		return fmt.Errorf("%w: runtime %q negative revision %d", ErrInvalidSchema, hdr.ID, hdr.Revision)
	}
	if hdr.Revision > 0 && entry.Revision > 0 && hdr.Revision != entry.Revision {
		return fmt.Errorf("%w: runtime revision %d does not match collection entry revision %d", ErrInvalidSchema, hdr.Revision, entry.Revision)
	}
	if hdr.Publisher != "" && !ValidPublisherSlug(hdr.Publisher) {
		return fmt.Errorf("%w: runtime %q invalid publisher %q", ErrInvalidSchema, hdr.ID, hdr.Publisher)
	}
	if (entry.Publisher != "" || hdr.Publisher != "") && hdr.Publisher != entry.Publisher {
		return fmt.Errorf("%w: runtime publisher %q does not match collection entry publisher %q", ErrInvalidSchema, hdr.Publisher, entry.Publisher)
	}
	return nil
}

// VerifyRecipeDocument verifies a recipe document against its verified CollectionEntry,
// strictly decodes it, checks ID/revision/publisher agreement, and validates all required fields
// including targets and structured tested-hardware benchmarks.
func VerifyRecipeDocument(entry *api.CollectionEntry, docBytes []byte) (*api.Recipe, error) {
	if err := VerifyDocument(entry, docBytes); err != nil {
		return nil, err
	}
	var rec api.Recipe
	if err := decodeStrictJSON(docBytes, &rec); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	if err := ValidateRecipe(&rec); err != nil {
		return nil, err
	}
	if rec.Id != entry.Id {
		return nil, fmt.Errorf("%w: recipe id %q does not match collection entry id %q", ErrInvalidSchema, rec.Id, entry.Id)
	}
	if entry.Revision > 0 && rec.Revision != entry.Revision {
		return nil, fmt.Errorf("%w: recipe revision %d does not match collection entry revision %d", ErrInvalidSchema, rec.Revision, entry.Revision)
	}
	if (entry.Publisher != "" || rec.Publisher != "") && rec.Publisher != entry.Publisher {
		return nil, fmt.Errorf("%w: recipe publisher %q does not match collection entry publisher %q", ErrInvalidSchema, rec.Publisher, entry.Publisher)
	}
	return &rec, nil
}

// ValidateRecipe checks structural and semantic invariants of a curated Hub Recipe.
func ValidateRecipe(rec *api.Recipe) error {
	if rec == nil {
		return fmt.Errorf("%w: nil recipe", ErrInvalidSchema)
	}
	if strings.TrimSpace(rec.Id) == "" {
		return fmt.Errorf("%w: recipe missing id", ErrInvalidSchema)
	}
	if rec.Revision <= 0 {
		return fmt.Errorf("%w: recipe %q revision must be > 0", ErrInvalidSchema, rec.Id)
	}
	if rec.Publisher != "" && !ValidPublisherSlug(rec.Publisher) {
		return fmt.Errorf("%w: recipe %q invalid publisher %q", ErrInvalidSchema, rec.Id, rec.Publisher)
	}
	if strings.TrimSpace(rec.Title) == "" {
		return fmt.Errorf("%w: recipe %q missing title", ErrInvalidSchema, rec.Id)
	}
	if strings.TrimSpace(rec.Description) == "" {
		return fmt.Errorf("%w: recipe %q missing description", ErrInvalidSchema, rec.Id)
	}
	if rec.Modality != "" && !ValidSlug(rec.Modality) {
		return fmt.Errorf("%w: recipe %q invalid modality %q", ErrInvalidSchema, rec.Id, rec.Modality)
	}
	if rec.Model == nil {
		return fmt.Errorf("%w: recipe %q missing model reference", ErrInvalidSchema, rec.Id)
	}
	if strings.TrimSpace(rec.Model.VariantId) == "" && strings.TrimSpace(rec.Model.Repo) == "" {
		return fmt.Errorf("%w: recipe %q model must specify variantId or repo", ErrInvalidSchema, rec.Id)
	}
	if rec.Runtime == nil || strings.TrimSpace(rec.Runtime.Id) == "" {
		return fmt.Errorf("%w: recipe %q missing runtime.id", ErrInvalidSchema, rec.Id)
	}
	if rec.ContextSize < 0 {
		return fmt.Errorf("%w: recipe %q negative contextSize", ErrInvalidSchema, rec.Id)
	}
	for i, p := range rec.Params {
		if p == nil || strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("%w: recipe %q param %d missing name", ErrInvalidSchema, rec.Id, i)
		}
	}
	if len(rec.Targets) == 0 {
		return fmt.Errorf("%w: recipe %q must specify at least one target platform", ErrInvalidSchema, rec.Id)
	}
	for i, t := range rec.Targets {
		if t == nil || strings.TrimSpace(t.Os) == "" || strings.TrimSpace(t.Arch) == "" || strings.TrimSpace(t.Backend) == "" {
			return fmt.Errorf("%w: recipe %q target %d missing os, arch, or backend", ErrInvalidSchema, rec.Id, i)
		}
	}
	if len(rec.Benchmarks) == 0 {
		return fmt.Errorf("%w: recipe %q must include at least one tested-hardware benchmark", ErrInvalidSchema, rec.Id)
	}
	for i, b := range rec.Benchmarks {
		if b == nil || b.Hardware == nil {
			return fmt.Errorf("%w: recipe %q benchmark %d missing hardware", ErrInvalidSchema, rec.Id, i)
		}
		hw := b.Hardware
		if strings.TrimSpace(hw.MachineLabel) == "" || strings.TrimSpace(hw.Os) == "" || strings.TrimSpace(hw.Arch) == "" || strings.TrimSpace(hw.Backend) == "" {
			return fmt.Errorf("%w: recipe %q benchmark %d hardware missing machineLabel, os, arch, or backend", ErrInvalidSchema, rec.Id, i)
		}
		if hw.RamBytes <= 0 {
			return fmt.Errorf("%w: recipe %q benchmark %d hardware ramBytes must be > 0", ErrInvalidSchema, rec.Id, i)
		}
		if strings.TrimSpace(b.RuntimeVersion) == "" || strings.TrimSpace(b.MeasuredAt) == "" {
			return fmt.Errorf("%w: recipe %q benchmark %d missing runtimeVersion or measuredAt", ErrInvalidSchema, rec.Id, i)
		}
		if b.GenTokensPerSecond <= 0 {
			return fmt.Errorf("%w: recipe %q benchmark %d genTokensPerSecond must be > 0", ErrInvalidSchema, rec.Id, i)
		}
	}
	return nil
}

// Compatible reports whether currentVersion satisfies minVersion using SemVer ordering.
// Empty minVersion or non-release development versions ("", "dev", "devel") are always compatible.
func Compatible(minVersion, currentVersion string) bool {
	minVersion = strings.TrimSpace(minVersion)
	if minVersion == "" {
		return true
	}
	currentVersion = strings.TrimSpace(currentVersion)
	if currentVersion == "" || currentVersion == "dev" || currentVersion == "devel" {
		return true
	}
	minSem, ok1 := parseSemver(minVersion)
	curSem, ok2 := parseSemver(currentVersion)
	if !ok1 || !ok2 {
		return false
	}
	return compareSemver(curSem, minSem) >= 0
}

func verifyCollectionBytes(idx *api.HubIndex, kind string, raw []byte) (*api.CollectionRef, error) {
	if idx == nil {
		return nil, fmt.Errorf("%w: nil index", ErrInvalidSchema)
	}
	var ref *api.CollectionRef
	for _, c := range idx.Collections {
		if c != nil && c.Kind == kind {
			ref = c
			break
		}
	}
	if ref == nil {
		return nil, fmt.Errorf("%w: %q", ErrCollectionNotFound, kind)
	}
	if err := checkSizeAndHash(raw, ref.SizeBytes, ref.Sha256); err != nil {
		return nil, err
	}
	return ref, nil
}

func checkSizeAndHash(raw []byte, expectedSize int64, expectedSHA256 string) error {
	if int64(len(raw)) != expectedSize {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrSizeMismatch, len(raw), expectedSize)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: got %s, want %s", ErrHashMismatch, got, want)
	}
	return nil
}

func checkSchemaVersionPeek(raw []byte) error {
	var peek struct {
		SchemaVersion int32 `json:"schemaVersion"`
	}
	if err := json.Unmarshal(raw, &peek); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	if peek.SchemaVersion > SupportedSchemaVersion {
		return fmt.Errorf("%w: got %d, max supported %d", ErrUnsupportedSchema, peek.SchemaVersion, SupportedSchemaVersion)
	}
	if peek.SchemaVersion <= 0 {
		return fmt.Errorf("%w: missing or non-positive schemaVersion %d", ErrInvalidSchema, peek.SchemaVersion)
	}
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func validateHubIndex(idx *api.HubIndex) error {
	if idx.SchemaVersion != SupportedSchemaVersion {
		if idx.SchemaVersion > SupportedSchemaVersion {
			return fmt.Errorf("%w: got %d", ErrUnsupportedSchema, idx.SchemaVersion)
		}
		return fmt.Errorf("%w: schemaVersion %d", ErrInvalidSchema, idx.SchemaVersion)
	}
	if idx.Serial <= 0 {
		return fmt.Errorf("%w: serial must be > 0", ErrInvalidSchema)
	}
	if _, err := time.Parse(time.RFC3339, idx.GeneratedAt); err != nil {
		return fmt.Errorf("%w: invalid generatedAt %q: %v", ErrInvalidSchema, idx.GeneratedAt, err)
	}
	seenKinds := make(map[string]struct{}, len(idx.Collections))
	for i, c := range idx.Collections {
		if c == nil {
			return fmt.Errorf("%w: nil collection at index %d", ErrInvalidSchema, i)
		}
		if strings.TrimSpace(c.Kind) == "" {
			return fmt.Errorf("%w: empty collection kind at index %d", ErrInvalidSchema, i)
		}
		if _, dup := seenKinds[c.Kind]; dup {
			return fmt.Errorf("%w: duplicate collection kind %q", ErrInvalidSchema, c.Kind)
		}
		seenKinds[c.Kind] = struct{}{}
		if !isSafeRelativePath(c.Path) {
			return fmt.Errorf("%w: unsafe collection path %q", ErrInvalidSchema, c.Path)
		}
		if !isValidSHA256(c.Sha256) {
			return fmt.Errorf("%w: invalid collection sha256 %q", ErrInvalidSchema, c.Sha256)
		}
		if c.SizeBytes < 0 || c.Count < 0 {
			return fmt.Errorf("%w: negative size or count for collection %q", ErrInvalidSchema, c.Kind)
		}
	}
	return nil
}

func validateModelCatalogue(cat *api.ModelCatalogue) error {
	if cat.SchemaVersion != SupportedSchemaVersion {
		if cat.SchemaVersion > SupportedSchemaVersion {
			return fmt.Errorf("%w: got %d", ErrUnsupportedSchema, cat.SchemaVersion)
		}
		return fmt.Errorf("%w: schemaVersion %d", ErrInvalidSchema, cat.SchemaVersion)
	}
	if _, err := time.Parse(time.RFC3339, cat.GeneratedAt); err != nil {
		return fmt.Errorf("%w: invalid generatedAt %q: %v", ErrInvalidSchema, cat.GeneratedAt, err)
	}
	seenFamilies := make(map[string]struct{}, len(cat.Families))
	seenVariants := make(map[string]struct{})
	for i, f := range cat.Families {
		if f == nil {
			return fmt.Errorf("%w: nil family at index %d", ErrInvalidSchema, i)
		}
		if strings.TrimSpace(f.Id) == "" {
			return fmt.Errorf("%w: empty family id at index %d", ErrInvalidSchema, i)
		}
		if _, dup := seenFamilies[f.Id]; dup {
			return fmt.Errorf("%w: duplicate family id %q", ErrInvalidSchema, f.Id)
		}
		seenFamilies[f.Id] = struct{}{}
		if strings.TrimSpace(f.Name) == "" {
			return fmt.Errorf("%w: family %q missing name", ErrInvalidSchema, f.Id)
		}
		if f.Modality != "" && !ValidSlug(f.Modality) {
			return fmt.Errorf("%w: family %q invalid modality %q", ErrInvalidSchema, f.Id, f.Modality)
		}
		if f.QualityTier < 1 || f.QualityTier > 5 {
			return fmt.Errorf("%w: family %q qualityTier %d out of range [1,5]", ErrInvalidSchema, f.Id, f.QualityTier)
		}
		if f.QualityScore < 0 || f.QualityScore > 100 {
			return fmt.Errorf("%w: family %q qualityScore %d out of range [0,100]", ErrInvalidSchema, f.Id, f.QualityScore)
		}
		if len(f.Variants) == 0 {
			return fmt.Errorf("%w: family %q has no variants", ErrInvalidSchema, f.Id)
		}
		for _, v := range f.Variants {
			if v == nil {
				return fmt.Errorf("%w: family %q has nil variant", ErrInvalidSchema, f.Id)
			}
			if strings.TrimSpace(v.Id) == "" {
				return fmt.Errorf("%w: family %q has variant with empty id", ErrInvalidSchema, f.Id)
			}
			if _, dup := seenVariants[v.Id]; dup {
				return fmt.Errorf("%w: duplicate variant id %q", ErrInvalidSchema, v.Id)
			}
			seenVariants[v.Id] = struct{}{}
			if !ValidSlug(v.Format) {
				return fmt.Errorf("%w: variant %q invalid format %q", ErrInvalidSchema, v.Id, v.Format)
			}
			if v.SizeBytes <= 0 {
				return fmt.Errorf("%w: variant %q sizeBytes must be > 0", ErrInvalidSchema, v.Id)
			}
			if v.Sha256 != "" && !isValidSHA256(v.Sha256) {
				return fmt.Errorf("%w: variant %q invalid sha256 %q", ErrInvalidSchema, v.Id, v.Sha256)
			}
			if v.Sha256 == "" && len(v.Parts) == 0 {
				return fmt.Errorf("%w: variant %q must specify sha256 or parts", ErrInvalidSchema, v.Id)
			}
			for j, p := range v.Parts {
				if p == nil || strings.TrimSpace(p.Filename) == "" || strings.TrimSpace(p.Url) == "" || p.SizeBytes <= 0 {
					return fmt.Errorf("%w: variant %q invalid part %d", ErrInvalidSchema, v.Id, j)
				}
				if !isValidSHA256(p.Sha256) {
					return fmt.Errorf("%w: variant %q part %d invalid sha256", ErrInvalidSchema, v.Id, j)
				}
			}
		}
	}
	return nil
}

func validateCollection(col *api.Collection, wantKind string) error {
	if col.SchemaVersion != SupportedSchemaVersion {
		if col.SchemaVersion > SupportedSchemaVersion {
			return fmt.Errorf("%w: got %d", ErrUnsupportedSchema, col.SchemaVersion)
		}
		return fmt.Errorf("%w: schemaVersion %d", ErrInvalidSchema, col.SchemaVersion)
	}
	if col.Kind != wantKind {
		return fmt.Errorf("%w: collection kind %q does not match expected %q", ErrInvalidSchema, col.Kind, wantKind)
	}
	seenIDs := make(map[string]struct{}, len(col.Entries))
	for i, e := range col.Entries {
		if e == nil || strings.TrimSpace(e.Id) == "" {
			return fmt.Errorf("%w: invalid collection entry at index %d", ErrInvalidSchema, i)
		}
		if _, dup := seenIDs[e.Id]; dup {
			return fmt.Errorf("%w: duplicate entry id %q", ErrInvalidSchema, e.Id)
		}
		seenIDs[e.Id] = struct{}{}
		if !isSafeRelativePath(e.Document) {
			return fmt.Errorf("%w: unsafe document path %q", ErrInvalidSchema, e.Document)
		}
		if !isValidSHA256(e.Sha256) {
			return fmt.Errorf("%w: invalid entry sha256 %q", ErrInvalidSchema, e.Sha256)
		}
		if e.SizeBytes < 0 {
			return fmt.Errorf("%w: negative entry size for %q", ErrInvalidSchema, e.Id)
		}
		if e.Publisher != "" && !ValidPublisherSlug(e.Publisher) {
			return fmt.Errorf("%w: invalid publisher %q for %q", ErrInvalidSchema, e.Publisher, e.Id)
		}
		for _, m := range e.Modalities {
			if !ValidSlug(m) {
				return fmt.Errorf("%w: invalid modality %q for %q", ErrInvalidSchema, m, e.Id)
			}
		}
	}
	return nil
}

func isValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isSafeRelativePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func decodeBase64(s string) ([]byte, error) {
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(v string) (semver, bool) {
	v = strings.TrimPrefix(v, "v")
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	var pre string
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		pre = v[idx+1:]
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat := 0
	var err3 error
	if len(parts) == 3 {
		pat, err3 = strconv.Atoi(parts[2])
	}
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: pre}, true
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		return cmpInt(a.major, b.major)
	}
	if a.minor != b.minor {
		return cmpInt(a.minor, b.minor)
	}
	if a.patch != b.patch {
		return cmpInt(a.patch, b.patch)
	}
	switch {
	case a.pre == "" && b.pre == "":
		return 0
	case a.pre == "":
		return 1
	case b.pre == "":
		return -1
	default:
		return strings.Compare(a.pre, b.pre)
	}
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
