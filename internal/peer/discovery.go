package peer

import (
	"maps"
	"slices"
	"strings"
)

// Entries describe implemented message types and payload ceilings.
// Consent, availability and feature operation state remain outside this
// contract. No application can claim a reserved Kamune identifier.
type protocol struct {
	id      string
	version uint16
}

type handlers map[protocol]map[uint16]int

type catalog struct {
	standard, applications handlers
}

// Keep independent copies of only the local versions actually offered.
func (c catalog) offered(list advertisement) (handlers, error) {
	used := make(handlers)
	for _, feature := range list {
		known := c.applications
		if strings.HasPrefix(feature.id, "kamune.") {
			known = c.standard
		}
		for _, v := range feature.versions {
			key := protocol{feature.id, v}
			types := known[key]
			if len(types) == 0 {
				return nil, ErrCapabilities
			}
			for kind, limit := range types {
				if kind == 0 || limit < 0 {
					return nil, ErrCapabilities
				}
			}
			used[key] = maps.Clone(types)
		}
	}
	return used, nil
}

type featureView struct {
	selected      map[string]uint16
	local, remote advertisement
	remoteSpent   bool
}

type Capability struct {
	Identifier string
	Versions   []uint16
}

type Capabilities struct {
	Selected      map[string]uint16
	Local, Remote []Capability
	RemoteSpent   bool
}

// The input already owns the version slices cloned by features.
func offers(list advertisement) []Capability {
	if list == nil {
		return nil
	}
	out := make([]Capability, len(list))
	for i, f := range list {
		out[i] = Capability{Identifier: f.id, Versions: f.versions}
	}
	return out
}

type announcing struct {
	done  chan struct{}
	types handlers
	list  advertisement
}

type discovery struct {
	pending *announcing
	types   handlers
	featureView
}

func (list advertisement) clone() advertisement {
	result := slices.Clone(list)
	for i, f := range result {
		result[i].versions = slices.Clone(f.versions)
	}
	return result
}

func (r records) features() (featureView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.in == nil {
		return featureView{}, ErrRetired
	}
	d := &r.discovery
	return featureView{
		local: d.local.clone(), remote: d.remote.clone(),
		selected: maps.Clone(d.selected), remoteSpent: d.remoteSpent,
	}, nil
}

func (d *discovery) prepare(data []byte, c *catalog) (*announcing, error) {
	if d.local != nil || d.pending != nil {
		return nil, ErrAdvertisementSpent
	}
	if c == nil {
		return nil, ErrCapabilities
	}
	list, err := parseAdvertisement(data)
	if err != nil {
		return nil, err
	}
	types, err := c.offered(list)
	if err != nil {
		return nil, err
	}
	return &announcing{done: make(chan struct{}), types: types, list: list}, nil
}

func (d *discovery) sent() {
	p := d.pending
	d.local, d.types = p.list, p.types
	d.pending = nil
	d.selected = selectVersions(d.local, d.remote)
	close(p.done)
}

// An authenticated first attempt spends this direction's opportunity,
// even if the list is invalid. Never install part of a rejected list.
func (d *discovery) receive(data []byte) error {
	if d.remoteSpent {
		return ErrAdvertisementSpent
	}
	d.remoteSpent = true
	list, err := parseAdvertisement(data)
	if err != nil {
		return err
	}
	d.remote = list
	d.selected = selectVersions(d.local, d.remote)
	return nil
}

func validateOperation(
	e extension, selected map[string]uint16, types handlers,
) error {
	if selected[e.id] != e.version {
		return ErrUnselected
	}
	maximum, ok := types[protocol{e.id, e.version}][e.kind]
	if !ok {
		return ErrMessageType
	}
	if len(e.payload) > maximum {
		return ErrTooLarge
	}
	return nil
}

func (r records) advertise(list advertisement, known catalog) error {
	raw, err := list.encode()
	if err != nil {
		return err
	}
	return r.write(outbound{route: capabilities, data: raw, catalog: &known})
}

func (r records) sendExtension(e extension) error {
	raw, err := e.encode()
	if err != nil {
		return err
	}
	return r.send(sessionData, raw)
}

// Called under mu with the read queue held. An immediate reply can
// arrive before our own successful write returns. Wait only for that
// specific announcement, never for a future advertisement or sender.
func (r records) receiveExtension(raw []byte) (*extension, error) {
	e, err := parseExtension(raw)
	if err != nil {
		return nil, err
	}
	d := &r.discovery
	if p := d.pending; p != nil && d.remote != nil {
		possible := selectVersions(p.list, d.remote)
		if err := validateOperation(e, possible, p.types); err != nil {
			return nil, err
		}
		r.mu.Unlock()
		select {
		case <-p.done:
		case <-r.done:
		}
		r.mu.Lock()
		if r.in == nil {
			return nil, ErrRetired
		}
	}
	if err := validateOperation(e, d.selected, d.types); err != nil {
		return nil, err
	}
	return &e, nil
}
