package main

import (
	"sync"

	"github.com/Mergemat/continuity/internal/labtrace"
)

// A single-device lab lives at most 15 minutes. Bound storage even if
// malformed clients send an independent tag on every datagram.
type receipts struct {
	mu       sync.Mutex
	runs     map[labtrace.ID]labtrace.Receipt
	overflow bool
	// Ignore late arrivals for four consumed batches. Otherwise old
	// probes can recreate their slots between consecutive trials.
	retired     [4]labtrace.ID
	next, count int
}

// Group tags differ only in the low four bits of the last ID byte.
func batchPrefix(id labtrace.ID) labtrace.ID {
	id[len(id)-1] &^= labtrace.BatchGroups - 1
	return id
}

func (s *receipts) record(p []byte, echoed bool) {
	id, bit, ok := labtrace.Parse(p)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix := batchPrefix(id)
	for _, old := range s.retired[:s.count] {
		if prefix == old {
			return
		}
	}
	if s.runs == nil {
		s.runs = make(map[labtrace.ID]labtrace.Receipt)
	}
	r, exists := s.runs[id]
	if !exists && len(s.runs) >= 64 {
		s.overflow = true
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

// Take all measurements at one instant. Each batch consumes its
// entries, keeping the fixed table available to the next trial.
func (s *receipts) consumeBatch(challenge [32]byte) (replies [labtrace.BatchGroups]labtrace.Reply, complete bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range replies {
		key := labtrace.Group(challenge, i)
		id := labtrace.ID(key[:24])
		replies[i] = s.runs[id].Encode(key)
		delete(s.runs, id)
	}
	s.retired[s.next] = batchPrefix(labtrace.ID(challenge[:24]))
	s.next = (s.next + 1) % len(s.retired)
	s.count = min(len(s.retired), s.count+1)
	// A full table could otherwise turn a bookkeeping failure into
	// a spurious report of requests lost before the echo service.
	complete = !s.overflow
	s.overflow = false
	return replies, complete
}
