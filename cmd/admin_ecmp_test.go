/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/daeuniverse/dae/component/outbound/ecmp"
)

type ecmpAdminStub struct {
	stubAdminPlane
	snap ecmp.Snapshot
}

func (s *ecmpAdminStub) AdminECMP() ecmp.Snapshot { return s.snap }

func TestAdminHandleECMP(t *testing.T) {
	plane := &ecmpAdminStub{snap: ecmp.Snapshot{
		Enabled:       true,
		PortMin:       20000,
		PortMax:       29999,
		IPv6FlowLabel: true,
		ActivePools:   1,
		TotalHits:     42,
		Pools: []ecmp.PoolSnapshot{{
			NodeName:        "hk-edge",
			Proto:           "tcp4",
			SrcIP:           "172.16.150.15",
			DstIP:           "91.110.231.224",
			DstPort:         50000,
			State:           "active",
			Ready:           12,
			BaselineP50Ms:   14.2,
			PoolMedMs:       12.1,
			BestRTTMs:       11.4,
			FlowLabelActive: false,
		}},
	}}
	srv := newAdminServer(nil, "", t.TempDir(), func() adminPlane { return plane }, nil)
	srv.secret = "secret"

	unauth := httptest.NewRequest(http.MethodGet, "/api/v1/debug/ecmp", nil)
	unauthRR := httptest.NewRecorder()
	srv.buildMux().ServeHTTP(unauthRR, unauth)
	if unauthRR.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", unauthRR.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/debug/ecmp", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rr := httptest.NewRecorder()
	srv.buildMux().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	var got ecmp.Snapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, rr.Body.String())
	}
	if !got.Enabled || got.ActivePools != 1 || got.TotalHits != 42 || len(got.Pools) != 1 {
		t.Fatalf("unexpected response: %+v", got)
	}
}
