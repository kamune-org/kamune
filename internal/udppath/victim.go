package udppath

import "math/rand/v2"

// pendingVictimLocked selects one pending path to displace at either cap.
// Count the incoming INIT in nk, and choose uniformly among the largest
// networks. A network with only one path keeps it. The caller holds mu.
func (s *Server) pendingVictimLocked(nk string) *Path {
	if s.pending == 0 {
		return nil
	}
	counts := map[string]int{nk: 1}
	most := 1
	for _, p := range s.paths {
		if p.entry.state == stateAccepted {
			continue
		}
		network := p.entry.network
		counts[network]++
		most = max(most, counts[network])
	}
	if most < 2 {
		return nil
	}
	var top []string
	for network, count := range counts {
		if count == most {
			top = append(top, network)
		}
	}
	pick := top[rand.IntN(len(top))]
	// HALF_OPEN follows creation order. QUEUED follows first valid DATA,
	// which can arrive in a different order even at the same clock time.
	for _, p := range s.paths {
		if p.entry.network == pick && p.entry.state == stateHalfOpen {
			return p
		}
	}
	for _, p := range s.acceptList {
		if p.entry.network == pick {
			return p
		}
	}
	return nil
}
