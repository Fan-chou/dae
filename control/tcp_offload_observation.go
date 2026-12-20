package control

import (
	"expvar"
	"sync/atomic"
)

var tcpOffloadActive, tcpOffloadFINPending atomic.Int64
var tcpOffloadTerminalReaped atomic.Uint64
var (
	tcpOffloadFuseBPFFlow           atomic.Uint64
	tcpOffloadFuseBPFGlobal         atomic.Uint64
	tcpOffloadFuseBPFMem            atomic.Uint64
	tcpOffloadFuseGoFlow            atomic.Uint64
	tcpOffloadFuseGoGlobal          atomic.Uint64
	tcpOffloadFuseGoMem             atomic.Uint64
	tcpOffloadAdmissionRejectBudget atomic.Uint64
	tcpOffloadAdmissionRejectMem    atomic.Uint64
	tcpOffloadCoordinatorStatsFunc  func() map[string]any
)

func init() {
	expvar.Publish("dae_tcp_offload", expvar.Func(func() any {
		out := map[string]any{
			"active":                  tcpOffloadActive.Load(),
			"fin_pending":             tcpOffloadFINPending.Load(),
			"terminal_reaped":         tcpOffloadTerminalReaped.Load(),
			"fuse_bpf_flow":           tcpOffloadFuseBPFFlow.Load(),
			"fuse_bpf_global":         tcpOffloadFuseBPFGlobal.Load(),
			"fuse_bpf_mem":            tcpOffloadFuseBPFMem.Load(),
			"fuse_go_flow":            tcpOffloadFuseGoFlow.Load(),
			"fuse_go_global":          tcpOffloadFuseGoGlobal.Load(),
			"fuse_go_mem":             tcpOffloadFuseGoMem.Load(),
			"admission_reject_budget": tcpOffloadAdmissionRejectBudget.Load(),
			"admission_reject_mem":    tcpOffloadAdmissionRejectMem.Load(),
		}
		if tcpOffloadCoordinatorStatsFunc != nil {
			for k, v := range tcpOffloadCoordinatorStatsFunc() {
				out[k] = v
			}
		}
		return out
	}))
}
