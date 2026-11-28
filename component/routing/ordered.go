package routing

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

// OrderedExpr retains evaluation order where resolving an address is observable.
// route_expr is the serialized form used by imported logical/provider rules.
type OrderedExpr struct {
	MemoID   int                     `json:"memo_id,omitempty"`
	Op       string                  `json:"op"`
	Atom     *config_parser.Function `json:"atom,omitempty"`
	Children []*OrderedExpr          `json:"children,omitempty"`
}
type OrderedRule struct {
	Expr     *OrderedExpr
	Outbound config_parser.Function
}

// Expanded provider rules inline every rule-set entry, so one route_expr can
// be hundreds of kilobytes and the expanded rule list lives as long as the
// loaded config. Large expressions are deflated; "z." marks them ('.' is not in
// the base64url alphabet, so plain values never collide with it) and plain
// values written before this format still decode.
const (
	compressedPrefix        = "z."
	compressMinBytes        = 1024
	maxDecompressedExprSize = 256 << 20
)

var (
	orderedZlibWriterPool = sync.Pool{
		New: func() any {
			zw, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
			return zw
		},
	}
	orderedEncodeBufPool = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}
)

// WrapOrderedExpr embeds an in-memory OrderedExpr directly on a route_expr
// Function without JSON, zlib, or base64 serialization. Use this on in-process
// rule expansion paths; EncodeOrderedExpr remains for text/config serialization.
func WrapOrderedExpr(e *OrderedExpr) (*config_parser.Function, error) {
	if err := e.Walk(func(*config_parser.Function) error { return nil }); err != nil {
		return nil, err
	}
	return &config_parser.Function{
		Name:         "route_expr",
		CompiledExpr: e,
	}, nil
}

func EncodeOrderedExpr(e *OrderedExpr) (*config_parser.Function, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	val := ""
	if len(b) >= compressMinBytes {
		buf := orderedEncodeBufPool.Get().(*bytes.Buffer)
		buf.Reset()
		zw := orderedZlibWriterPool.Get().(*zlib.Writer)
		zw.Reset(buf)
		_, writeErr := zw.Write(b)
		closeErr := zw.Close()
		orderedZlibWriterPool.Put(zw)
		if writeErr != nil {
			buf.Reset()
			orderedEncodeBufPool.Put(buf)
			return nil, writeErr
		}
		if closeErr != nil {
			buf.Reset()
			orderedEncodeBufPool.Put(buf)
			return nil, closeErr
		}
		val = compressedPrefix + base64.RawURLEncoding.EncodeToString(buf.Bytes())
		// Avoid retaining huge buffers in the pool after a giant rule-set encode.
		if buf.Cap() <= 1<<20 {
			buf.Reset()
			orderedEncodeBufPool.Put(buf)
		}
	} else {
		val = base64.RawURLEncoding.EncodeToString(b)
	}
	return &config_parser.Function{Name: "route_expr", Params: []*config_parser.Param{{Val: val}}}, nil
}

func decodeOrderedExprStream(val string, out *OrderedExpr) error {
	if !strings.HasPrefix(val, compressedPrefix) {
		raw, err := base64.RawURLEncoding.DecodeString(val)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, out)
	}
	packed, err := base64.RawURLEncoding.DecodeString(val[len(compressedPrefix):])
	if err != nil {
		return err
	}
	zr, err := zlib.NewReader(bytes.NewReader(packed))
	if err != nil {
		return err
	}
	defer zr.Close()
	buf := orderedEncodeBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 1<<20 {
			buf.Reset()
			orderedEncodeBufPool.Put(buf)
		}
	}()
	if _, err := io.Copy(buf, io.LimitReader(zr, maxDecompressedExprSize+1)); err != nil {
		return err
	}
	if buf.Len() > maxDecompressedExprSize {
		return fmt.Errorf("route_expr expands beyond %d bytes", maxDecompressedExprSize)
	}
	return json.Unmarshal(buf.Bytes(), out)
}

func DecodeOrderedExpr(f *config_parser.Function) (*OrderedExpr, error) {
	if f == nil {
		return nil, fmt.Errorf("route_expr requires one expression")
	}
	if f.CompiledExpr != nil {
		e, ok := f.CompiledExpr.(*OrderedExpr)
		if !ok || e == nil {
			return nil, fmt.Errorf("invalid compiled route_expr")
		}
		if err := e.Walk(func(*config_parser.Function) error { return nil }); err != nil {
			return nil, err
		}
		if f.Not {
			return &OrderedExpr{Op: "not", Children: []*OrderedExpr{e}}, nil
		}
		return e, nil
	}
	if len(f.Params) != 1 || f.Params[0].Key != "" {
		return nil, fmt.Errorf("route_expr requires one expression")
	}
	var e OrderedExpr
	if err := decodeOrderedExprStream(f.Params[0].Val, &e); err != nil {
		return nil, err
	}
	if err := e.Walk(func(*config_parser.Function) error { return nil }); err != nil {
		return nil, err
	}
	if f.Not {
		return &OrderedExpr{Op: "not", Children: []*OrderedExpr{&e}}, nil
	}
	return &e, nil
}
func (e *OrderedExpr) Walk(fn func(*config_parser.Function) error) error {
	if e == nil {
		return fmt.Errorf("nil routing expression")
	}
	switch e.Op {
	case "atom":
		if e.Atom == nil || e.Atom.Name == "route_expr" || len(e.Children) != 0 {
			return fmt.Errorf("invalid routing atom")
		}
		return fn(e.Atom)
	case "not":
		if len(e.Children) != 1 {
			return fmt.Errorf("not requires one child")
		}
	case "and", "or":
		if len(e.Children) == 0 {
			return fmt.Errorf("%s requires children", e.Op)
		}
	default:
		return fmt.Errorf("unknown routing expression %q", e.Op)
	}
	for _, c := range e.Children {
		if err := c.Walk(fn); err != nil {
			return err
		}
	}
	return nil
}
func ExprFromFunction(f *config_parser.Function) (*OrderedExpr, error) {
	if f.Name == "route_expr" {
		return DecodeOrderedExpr(f)
	}
	return &OrderedExpr{Op: "atom", Atom: f}, nil
}

// DNF is used only for the kernel, whose destination address is already known.
func (e *OrderedExpr) DNF(neg bool, limit int) ([][]*config_parser.Function, error) {
	if e.Op == "atom" {
		f := *e.Atom
		f.Not = f.Not != neg
		return [][]*config_parser.Function{{&f}}, nil
	}
	if e.Op == "not" {
		return e.Children[0].DNF(!neg, limit)
	}
	conjunction := (e.Op == "and") != neg
	var result [][]*config_parser.Function
	if conjunction {
		result = [][]*config_parser.Function{{}}
	}
	for _, child := range e.Children {
		terms, err := child.DNF(neg, limit)
		if err != nil {
			return nil, err
		}
		if !conjunction {
			result = append(result, terms...)
		} else {
			if len(terms) > 0 && len(result) > limit/len(terms) {
				return nil, fmt.Errorf("routing expression exceeds %d alternatives", limit)
			}
			var next [][]*config_parser.Function
			for _, a := range result {
				for _, b := range terms {
					t := append([]*config_parser.Function{}, a...)
					t = append(t, b...)
					next = append(next, t)
				}
			}
			result = next
		}
		if len(result) > limit {
			return nil, fmt.Errorf("routing expression exceeds %d alternatives", limit)
		}
	}
	return result, nil
}
func HasOrderedRules(rules []*config_parser.RoutingRule) bool {
	for _, r := range rules {
		for _, f := range r.AndFunctions {
			if f.Name == "route_expr" || f.Name == "ip_no_resolve" || f.Name == "dip_no_resolve" {
				return true
			}
		}
	}
	return false
}
