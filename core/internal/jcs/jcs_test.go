package jcs

import "testing"

func TestCanonicalOrderAndEscapes(t *testing.T) {
	v, err := Parse([]byte(`{"b":1,"a":"x\ny","é":true,"array":[3,2,1],"nil":null}`))
	if err != nil { t.Fatal(err) }
	got, err := Canonicalize(v)
	if err != nil { t.Fatal(err) }
	want := `{"a":"x\ny","array":[3,2,1],"b":1,"nil":null,"é":true}`
	if string(got) != want { t.Fatalf("got %s want %s", got, want) }
}

func TestRejectDuplicate(t *testing.T) {
	if _, err := Parse([]byte(`{"a":1,"a":2}`)); err == nil { t.Fatal("duplicate accepted") }
}
func TestRejectFloat(t *testing.T) {
	if _, err := Parse([]byte(`{"a":1.5}`)); err == nil { t.Fatal("float accepted") }
}
func TestRejectLoneSurrogate(t *testing.T) {
	if _, err := Parse([]byte(`{"a":"\ud800"}`)); err == nil { t.Fatal("lone surrogate accepted") }
}
func TestRejectLargeInt(t *testing.T) {
	if _, err := Parse([]byte(`{"a":9007199254740992}`)); err == nil { t.Fatal("large int accepted") }
}
func TestHashStable(t *testing.T) {
	a, _ := Hash(map[string]any{"b": 2, "a": 1})
	b, _ := Hash(map[string]any{"a": 1, "b": 2})
	if a != b || len(a) != 64 { t.Fatalf("hash mismatch %s %s", a, b) }
}
