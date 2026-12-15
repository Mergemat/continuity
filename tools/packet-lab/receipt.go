package main

import (
	"sync"

	"continuity.local/continuity/internal/labtrace"
)

// A single-device lab lives at most 15 minutes. Bound storage even if
// malformed clients send an independent tag on every datagram.
type receipts struct {
	mu   sync.Mutex
	runs map[labtrace.ID]labtrace.Receipt
}

func (s *receipts) record(p []byte, echoed bool) {
	id, bit, ok := labtrace.Parse(p)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runs == nil {
		s.runs = make(map[labtrace.ID]labtrace.Receipt)
	}
	r, exists := s.runs[id]
	if !exists && len(s.runs) >= 64 {
		return
	}
	r.Duplicates |= r.Seen & bit
	r.Seen |= bit
	if echoed {
		r.Echoed |= bit
	}
	s.runs[id] = r
}

func (s *receipts) lookup(id labtrace.ID) (labtrace.Receipt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.runs[id]
	return r, ok
}
