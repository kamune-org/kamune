package main

import (
	"reflect"
	"slices"
	"strings"
)

// jsonFields returns the names that encoding/json gives the fields of the
// struct v, sorted.
func jsonFields(v any) []string {
	typ := reflect.TypeOf(v)
	var names []string
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch name {
		case "-":
			continue
		case "":
			name = f.Name
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func propertyNames(schema map[string]any) []string {
	props, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// requiredNames returns the names that schema, its allOf, anyOf and if
// branches and their then and else branches require.
func requiredNames(schema map[string]any) []string {
	var names []string
	for _, r := range asList(schema["required"]) {
		name, _ := r.(string)
		names = append(names, name)
	}
	for _, key := range []string{"allOf", "anyOf"} {
		for _, sub := range asList(schema[key]) {
			names = append(names, requiredNames(asMap(sub))...)
		}
	}
	for _, key := range []string{"if", "then", "else", "not"} {
		if sub, ok := schema[key].(map[string]any); ok {
			names = append(names, requiredNames(sub)...)
		}
	}
	return names
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
