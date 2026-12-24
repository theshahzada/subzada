package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

// Schema describes the JSON object that a request wants back. Services that
// can enforce it do so; the answer is checked in any case.
type Schema struct {
	Name string
	JSON map[string]any
}

// field is one entry of an object.
type field struct {
	name string
	form map[string]any
}

// fields keeps its order in JSON. Services make a model fill in the fields in
// the order of the schema, so what an answer depends on has to come first: a
// model that must name the function before the host can only guess.
type fields []field

func (l fields) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range l {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(f.name)
		if err != nil {
			return nil, err
		}
		v, err := json.Marshal(f.form)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// object builds a schema in the form that all services accept: every field
// is required and no others are allowed.
func object(l ...field) map[string]any {
	req := make([]string, 0, len(l))
	for _, f := range l {
		req = append(req, f.name)
	}
	return map[string]any{"type": "object", "properties": fields(l), "required": req, "additionalProperties": false}
}

func listOf(item map[string]any) map[string]any {
	return map[string]any{"type": "array", "items": item}
}

func text(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

func oneOf(values []string) map[string]any {
	return map[string]any{"type": "string", "enum": values}
}

// namesSchema asks zone by zone. In one long list, small models lose track and
// repeat what they were given.
var namesSchema = &Schema{"names", object(
	field{"zones", listOf(object(
		field{"zone", text("a zone as given")},
		field{"runs", text("what the hosts of this zone are for, in a few words")},
		field{"names", listOf(text("a new host of this zone"))},
	))},
)}

var classSchema = &Schema{"classes", object(
	field{"hosts", listOf(object(
		field{"n", map[string]any{"type": "integer"}},
		field{"is", text("the product or purpose that the name refers to, in a few words")},
		field{"function", oneOf(Functions)},
		field{"environment", oneOf(Environments)},
	))},
)}

var readySchema = &Schema{"ready", object(field{"ready", map[string]any{"type": "boolean"}})}

// Check asks p a trivial question and reports whether the answer has the form
// that every other question needs.
func Check(ctx context.Context, p Provider) error {
	s, err := p.Complete(ctx, Request{System: `Answer with the JSON object {"ready": true} and nothing else.`, Prompt: "Are you ready?", Schema: readySchema, MaxTokens: 1000})
	if err != nil {
		return err
	}
	var a struct {
		Ready *bool `json:"ready"`
	}
	if json.Unmarshal([]byte(jsonObject(s)), &a) != nil || a.Ready == nil {
		return fmt.Errorf("it answers, but not in the requested form, so Subzada cannot use it: %q", clip(oneLine(s), 80))
	}
	return nil
}
