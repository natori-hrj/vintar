package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/natori-hrj/vintar/internal/strictjson"
)

const draftBundleType = "discovery_draft_bundle"
const draftBundleSchema = 2

var (
	errDraftStale   = errors.New("Draft bundle is stale, invalid, or incompatible. Regenerate it with discover and reconfirm the input.")
	ErrArtifactSize = errors.New("Offline artifact exceeds 1 MiB. Split the spec or narrow the selection.")
)

type DraftBundle struct {
	ReportType    string           `json:"report_type"`
	SchemaVersion int              `json:"schema_version"`
	Generator     int              `json:"generator_version"`
	Source        string           `json:"source"`
	SpecSHA256    string           `json:"spec_sha256"`
	Operations    []DraftOperation `json:"operations"`
}

type DraftOperation struct {
	Method     string           `json:"method"`
	Path       string           `json:"path"`
	Parameters []DraftParameter `json:"query_parameters"`
}

type DraftParameter struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	InputID  string `json:"input_id"` // nonempty only for inputs selected for review
}

// DraftBundle groups selected inputs by operation so common query context is
// recorded once. The bundle records declarations and carries no authority.
func (r Inventory) DraftBundle() DraftBundle {
	out := DraftBundle{
		ReportType: draftBundleType, SchemaVersion: draftBundleSchema, Generator: GeneratorVersion,
		Source: r.Source.File, SpecSHA256: r.SpecSHA256, Operations: []DraftOperation{},
	}
	for _, op := range r.Operations {
		selected := false
		for _, input := range op.Inputs {
			if input.Selected {
				selected = true
				break
			}
		}
		if !selected {
			continue
		}
		draft := DraftOperation{Method: op.Method, Path: op.Path}
		for _, input := range op.Inputs {
			if input.Location != "query" {
				continue
			}
			param := DraftParameter{Name: input.Name, Required: input.Required}
			if input.Selected {
				param.InputID = input.ID
			}
			draft.Parameters = append(draft.Parameters, param)
		}
		out.Operations = append(out.Operations, draft)
	}
	return out
}

// validateBundle checks untrusted generated metadata against the current
// inventory. The caller still supplies the input ID they intend to review.
func (d *Document) validateBundle(ctx context.Context, data []byte, id string) (*InventoryOperation, *Input, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	value, err := strictjson.Parse(data)
	bundle, ok := value.(map[string]any)
	if err != nil || !ok || len(bundle) != 6 ||
		bundle["report_type"] != draftBundleType || bundle["schema_version"] != json.Number(strconv.Itoa(draftBundleSchema)) ||
		bundle["generator_version"] != json.Number(strconv.Itoa(GeneratorVersion)) || bundle["spec_sha256"] != d.digest ||
		bundle["source"] != d.source {
		return nil, nil, errDraftStale
	}
	operations, ok := bundle["operations"].([]any)
	if !ok || len(operations) > 512 {
		return nil, nil, errDraftStale
	}
	var ids []string
	var supplied []DraftOperation
	total := 0
	for _, raw := range operations {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		op, ok := raw.(map[string]any)
		params, paramsOK := op["query_parameters"].([]any)
		method, methodOK := op["method"].(string)
		path, pathOK := op["path"].(string)
		if !ok || len(op) != 3 || !paramsOK || !methodOK || !pathOK || len(params) > 8192-total {
			return nil, nil, errDraftStale
		}
		total += len(params)
		draft := DraftOperation{Method: method, Path: path}
		for _, raw := range params {
			param, ok := raw.(map[string]any)
			inputID, idOK := param["input_id"].(string)
			name, nameOK := param["name"].(string)
			required, requiredOK := param["required"].(bool)
			if !ok || len(param) != 3 || !idOK || !nameOK || !requiredOK {
				return nil, nil, errDraftStale
			}
			draft.Parameters = append(draft.Parameters, DraftParameter{Name: name, Required: required, InputID: inputID})
			if inputID != "" {
				ids = append(ids, inputID)
			}
		}
		supplied = append(supplied, draft)
	}
	inventory, err := d.Inventory(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := inventory.Select(ids); err != nil {
		return nil, nil, errDraftStale
	}
	if !slices.EqualFunc(supplied, inventory.DraftBundle().Operations, func(a, b DraftOperation) bool {
		return a.Method == b.Method && a.Path == b.Path && slices.Equal(a.Parameters, b.Parameters)
	}) {
		return nil, nil, errDraftStale
	}
	op, input := findReviewInput(inventory, id)
	if input == nil || !input.Selected {
		return nil, nil, errDraftStale
	}
	return op, input, nil
}

// MarshalArtifact applies the output ceiling to typed discovery reports and
// bundles. The inventory also charges projected metadata during traversal.
func MarshalArtifact(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if len(data) >= MaxArtifactBytes {
		return nil, ErrArtifactSize
	}
	return append(data, '\n'), nil
}
