package server

import (
	"net/http"

	"github.com/gnacho/netgrip/internal/modules"
)

// Cast across networks (see modules/cast.go).

func (s *Server) handleCastGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, modules.ProbeCast())
}

func (s *Server) handleCastSet(w http.ResponseWriter, r *http.Request) {
	var req modules.CastConfig
	if !decodeJSON(w, r, &req) {
		return
	}
	// A firewall change: serialised with the other risky ones and the
	// revert timer.
	s.riskyMu.Lock()
	defer s.riskyMu.Unlock()
	probe, rb, err := modules.SetCast(req)
	writeModuleResult(w, probe, rb, err)
}

func (s *Server) handleCastDiscover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Networks []string `json:"networks"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	found, err := modules.CastDiscover(req.Networks)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{"devices": found})
}
