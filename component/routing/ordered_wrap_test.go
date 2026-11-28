package routing

import (
	"fmt"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestWrapOrderedExprSkipsSerializationRoundTrip(t *testing.T) {
	expr := &OrderedExpr{
		Op: "or",
		Children: []*OrderedExpr{
			{Op: "atom", Atom: &config_parser.Function{Name: "domain", Params: []*config_parser.Param{{Val: "example.com"}}}},
			{Op: "atom", Atom: &config_parser.Function{Name: "dip", Params: []*config_parser.Param{{Val: "1.1.1.1/32"}}}},
		},
	}
	fn, err := WrapOrderedExpr(expr)
	if err != nil {
		t.Fatalf("WrapOrderedExpr error = %v", err)
	}
	if fn.Name != "route_expr" || len(fn.Params) != 0 {
		t.Fatalf("wrapped function = %#v, want route_expr without serialized params", fn)
	}
	got, err := DecodeOrderedExpr(fn)
	if err != nil {
		t.Fatalf("DecodeOrderedExpr error = %v", err)
	}
	if got != expr {
		t.Fatalf("DecodeOrderedExpr did not reuse in-memory OrderedExpr pointer")
	}

	fn.Not = true
	neg, err := DecodeOrderedExpr(fn)
	if err != nil {
		t.Fatalf("DecodeOrderedExpr(not) error = %v", err)
	}
	if neg.Op != "not" || len(neg.Children) != 1 || neg.Children[0] != expr {
		t.Fatalf("negated decoded expr = %#v, want not(expr)", neg)
	}
}

func BenchmarkOrderedExprRoundTrip(b *testing.B) {
	children := make([]*OrderedExpr, 0, 2000)
	for i := 0; i < 2000; i++ {
		children = append(children, &OrderedExpr{
			Op:   "atom",
			Atom: &config_parser.Function{Name: "domain", Params: []*config_parser.Param{{Key: "suffix", Val: fmt.Sprintf("host-%04d.example.com", i)}}},
		})
	}
	root := &OrderedExpr{Op: "or", Children: children}

	b.Run("in_memory_wrap_decode", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			fn, err := WrapOrderedExpr(root)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := DecodeOrderedExpr(fn); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("serialized_encode_decode", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			fn, err := EncodeOrderedExpr(root)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := DecodeOrderedExpr(fn); err != nil {
				b.Fatal(err)
			}
		}
	})
}
