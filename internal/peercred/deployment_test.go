package peercred

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/attest"
)

type serviceRole struct {
	name   string
	sign   func([64]byte) ([]byte, error)
	verify func(attest.PublicIdentity, [64]byte, []byte) error
}

func serviceRoles(d Deployment) []serviceRole {
	return []serviceRole{
		{"relay", d.Relay().SignRelay, VerifyRelay},
		{"broker", d.Broker().SignBroker, VerifyBroker},
	}
}

func TestDeploymentHandleSeparation(t *testing.T) {
	a := require.New(t)
	types := []reflect.Type{
		reflect.TypeFor[Key](), reflect.TypeFor[Deployment](),
		reflect.TypeFor[RelaySigner](), reflect.TypeFor[BrokerSigner](),
	}
	for _, src := range types {
		for _, dst := range types {
			if src != dst {
				a.False(src.ConvertibleTo(dst), "%v to %v", src, dst)
				a.False(reflect.PointerTo(src).ConvertibleTo(reflect.PointerTo(dst)))
			}
		}
	}
	for typ, want := range map[reflect.Type][]string{
		reflect.TypeFor[Deployment]():   {"Broker", "Close", "Identity", "Relay"},
		reflect.TypeFor[RelaySigner]():  {"Identity", "SignRelay"},
		reflect.TypeFor[BrokerSigner](): {"Identity", "SignBroker"},
	} {
		for _, rt := range []reflect.Type{typ, reflect.PointerTo(typ)} {
			var methods []string
			for i := range rt.NumMethod() {
				methods = append(methods, rt.Method(i).Name)
			}
			a.ElementsMatch(want, methods)
		}
	}
	var zero Deployment
	a.Zero(zero.Identity())
	a.Zero(zero.Relay().Identity())
	a.Zero(zero.Broker().Identity())
	zero.Close()
	for _, role := range serviceRoles(zero) {
		proof, err := role.sign([64]byte{})
		a.ErrorIs(err, ErrClosed)
		a.Nil(proof)
	}
}

func deploymentForTest(t testing.TB, ed, ml []byte) Deployment {
	t.Helper()
	a := require.New(t)
	d, err := DeploymentFromSeeds(ed, ml)
	a.NoError(err)
	t.Cleanup(d.Close)
	a.Equal(d.Identity(), d.Relay().Identity())
	a.Equal(d.Identity(), d.Broker().Identity())
	return d
}

func TestDeploymentSeeds(t *testing.T) {
	a := require.New(t)
	ed := bytes.Repeat([]byte{1}, 32)
	ml := bytes.Repeat([]byte{2}, 32)
	for _, tc := range []struct{ ed, ml []byte }{
		{nil, ml}, {ed, nil}, {ed[:31], ml}, {ed, ml[:31]},
		{append(ed, 0), ml}, {ed, append(ml, 0)}, {ed, bytes.Clone(ed)},
	} {
		d, err := DeploymentFromSeeds(tc.ed, tc.ml)
		a.ErrorIs(err, ErrSeeds)
		a.Zero(d)
	}
	d := deploymentForTest(t, ed, ml)
	for _, handle := range []any{d, d.Relay(), d.Broker()} {
		s := fmt.Sprintf("%v %+v %#v %x", handle, handle, handle, handle)
		for _, seed := range [][]byte{ed, ml} {
			a.NotContains(s, hex.EncodeToString(seed))
			a.NotContains(s, fmt.Sprintf("%v", seed))
			a.NotContains(s, string(seed))
		}
	}
	clear(ed)
	clear(ml)
	proof, err := d.Relay().SignRelay([64]byte{})
	a.NoError(err)
	a.NoError(VerifyRelay(d.Identity(), [64]byte{}, proof))
}

func TestDeploymentProofs(t *testing.T) {
	a := require.New(t)
	ed, ml := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	d := deploymentForTest(t, ed, ml)
	other := bytes.Repeat([]byte{3}, 32)
	wrongEd := deploymentForTest(t, other, ml)
	wrongML := deploymentForTest(t, ed, other)
	// Use the same synthetic key material here to isolate context binding.
	peer, err := FromSeeds(ed, ml)
	a.NoError(err)
	defer peer.Close()
	hash := sha512.Sum512([]byte("same checkpoint"))
	id := d.Identity()
	roles := serviceRoles(d)
	for i, role := range roles {
		t.Run(role.name, func(t *testing.T) {
			a := require.New(t)
			proof, err := role.sign(hash)
			a.NoError(err)
			a.Len(proof, ProofSize)
			a.NoError(role.verify(id, hash, proof))
			a.ErrorIs(roles[1-i].verify(id, hash, proof), ErrProof)
			for _, changed := range []attest.PublicIdentity{{}, wrongEd.Identity(), wrongML.Identity()} {
				a.ErrorIs(role.verify(changed, hash, proof), ErrProof)
			}
			modified := hash
			modified[0] ^= 1
			a.ErrorIs(role.verify(id, modified, proof), ErrProof)
			bad := [][]byte{
				nil, proof[:64], proof[64:], proof[:ProofSize-1],
				append(bytes.Clone(proof), 0),
				append(bytes.Clone(proof[64:]), proof[:64]...),
			}
			for _, idx := range []int{0, 63, 64, ProofSize - 1} {
				p := bytes.Clone(proof)
				p[idx] ^= 1
				bad = append(bad, p)
			}
			for _, sign := range []func([64]byte) ([]byte, error){
				roles[1-i].sign, peer.SignInitiator, peer.SignResponder, peer.SignPairLo, peer.SignPairHi,
			} {
				foreign, err := sign(hash)
				a.NoError(err)
				bad = append(bad, foreign,
					append(bytes.Clone(proof[:64]), foreign[64:]...),
					append(bytes.Clone(foreign[:64]), proof[64:]...),
				)
			}
			for _, p := range bad {
				a.ErrorIs(role.verify(id, hash, p), ErrProof)
			}
			for _, verify := range []func(attest.PublicIdentity, [64]byte, []byte) error{
				VerifyInitiator, VerifyResponder, VerifyPairLo, VerifyPairHi,
			} {
				a.ErrorIs(verify(id, hash, proof), ErrProof)
			}
		})
	}
}

func TestDeploymentClose(t *testing.T) {
	a := require.New(t)
	d := deploymentForTest(t, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	alias := d
	roles := serviceRoles(d)
	id := d.Identity()
	ed := d.owner.ed
	var wg sync.WaitGroup
	start := make(chan struct{})
	type result struct {
		role  serviceRole
		proof []byte
		err   error
	}
	results := make(chan result, 16)
	h := sha512.Sum512([]byte("close"))
	for i := range cap(results) {
		wg.Go(func() {
			<-start
			r := roles[i%2]
			p, err := r.sign(h)
			results <- result{r, p, err}
		})
	}
	wg.Go(func() { <-start; alias.Close() })
	close(start)
	d.Close()
	wg.Wait()
	close(results)
	for r := range results {
		if r.err != nil {
			a.ErrorIs(r.err, ErrClosed)
			a.Nil(r.proof)
		} else {
			a.NoError(r.role.verify(id, h, r.proof))
		}
	}
	a.Nil(d.owner.ml)
	a.Equal(make(ed25519.PrivateKey, ed25519.PrivateKeySize), ed)
	a.Equal(id, alias.Identity())
	for _, role := range append(roles, serviceRoles(alias)...) {
		proof, err := role.sign(h)
		a.ErrorIs(err, ErrClosed)
		a.Nil(proof)
	}
}

func BenchmarkDeployment(b *testing.B) {
	d := deploymentForTest(b, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, mldsa.PrivateKeySize))
	h := sha512.Sum512([]byte("deployment"))
	for _, r := range serviceRoles(d) {
		b.Run(r.name+"/sign", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := r.sign(h); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(r.name+"/verify", func(b *testing.B) {
			p, err := r.sign(h)
			require.New(b).NoError(err)
			id := d.Identity()
			b.ReportAllocs()
			for b.Loop() {
				if err := r.verify(id, h, p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
