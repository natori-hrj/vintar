package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/strictjson"
)

const (
	MaxDocumentBytes = 1 << 20
	MaxArtifactBytes = 1 << 20
	GeneratorVersion = 1
	maxMetadataText  = 4096
)

// Document owns the validated OpenAPI envelope and the object graph used to
// resolve local pointers. OpenAPI extensions and schema values remain dynamic.
type Document struct {
	root, paths map[string]any
	version     string
	source      string
	digest      string
}

func ParseDocument(ctx context.Context, data []byte, source string) (*Document, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(data) > MaxDocumentBytes || !utf8.ValidString(source) || len(source) > maxMetadataText ||
		path.IsAbs(source) || source == "." || source == ".." || strings.ContainsRune(source, 0) ||
		strings.HasPrefix(source, "../") || path.Clean(source) != source {
		return nil, errInventoryInput
	}
	var value any
	var err error
	switch strings.ToLower(path.Ext(source)) {
	case ".json":
		value, err = strictjson.Parse(data)
	case ".yaml", ".yml":
		value, err = decodeYAMLValue(data)
	default:
		return nil, errInventoryInput
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	root, ok := value.(map[string]any)
	if err != nil || !ok || !validDiscoveryDocument(root) {
		return nil, errInventoryInput
	}
	version, ok := root["openapi"].(string)
	if !ok || !(strings.HasPrefix(version, "3.0.") || strings.HasPrefix(version, "3.1.")) ||
		len(version) == 4 || len(version) > maxMetadataText ||
		strings.ContainsFunc(version[4:], func(r rune) bool { return r < '0' || r > '9' }) {
		return nil, errInventoryInput
	}
	paths, mapPaths := root["paths"].(map[string]any)
	if _, hasPaths := root["paths"]; !mapPaths && (hasPaths || strings.HasPrefix(version, "3.0.")) {
		return nil, errInventoryInput
	}
	return &Document{root: root, paths: paths, version: version, source: source, digest: digestBytes(data)}, nil
}

func digestBytes(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
