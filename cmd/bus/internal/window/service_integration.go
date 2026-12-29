//go:build kamune_v3_integration

// Package window contains the test-build Bus binding surface. A
// non-main package keeps Wails method IDs identical in test binaries
// and generated clients.
package window

import (
	"context"
	"encoding/hex"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
)

type V3Service struct {
	ctx      context.Context
	profiles *client.V3Client
}

func New(ctx context.Context, profiles *client.V3Client) *V3Service {
	return &V3Service{ctx: ctx, profiles: profiles}
}

func (v *V3Service) ServiceShutdown() error { return v.profiles.Close() }

type V3Choice struct {
	ID   string `json:"selection_id"`
	Path string `json:"path"`
}

// Use the exact selected path, including a store directory on Darwin.
func (v *V3Service) Select(mode, path string) (V3Choice, error) {
	s, err := v.profiles.Select(client.V3StorageRequest{
		Mode: client.V3Mode(mode), Path: path,
	})
	if err != nil {
		return V3Choice{}, err
	}
	return V3Choice{ID: s.ID(), Path: s.Path()}, nil
}

func (v *V3Service) Cancel(id string) {
	if s, err := v.profiles.Selection(id); err == nil {
		s.Cancel()
	}
}

func (v *V3Service) Submit(
	id, passphrase string, saved, remember bool,
) (client.V3Ready, error) {
	pass := []byte(passphrase)
	defer clear(pass)
	return v.profiles.Submit(id, pass, saved, remember)
}

type V3Comparison struct {
	ID      string `json:"request_id"`
	Contact string `json:"contact_id"`
	Own     string `json:"own_fingerprint"`
	Peer    string `json:"peer_fingerprint"`
}

func (v *V3Service) ChatComparison(
	profile, id string,
) (V3Comparison, error) {
	return Comparison(v.profiles.CompareChat(v.ctx, profile, id))
}

func Comparison(q peerprompt.Question, err error) (V3Comparison, error) {
	if err != nil {
		return V3Comparison{}, err
	}
	return V3Comparison{
		ID: q.ID, Contact: hex.EncodeToString(q.Contact[:]),
		Own: q.Own, Peer: q.Peer,
	}, nil
}

func (v *V3Service) AnswerComparison(id string, accept bool) error {
	return v.profiles.Answer(id, accept)
}

func (v *V3Service) BeginReplacement(
	r client.V3ReplacementRequest,
) (client.V3ReplacementQuestion, error) {
	return v.profiles.BeginReplacement(r)
}

func (v *V3Service) ConfirmReplacement(id string, accept bool) error {
	return v.profiles.ConfirmReplacement(v.ctx, id, accept)
}

func (v *V3Service) History(profile string) (client.V3History, error) {
	return v.profiles.History(profile)
}

func (v *V3Service) Settings(profile string) (client.V3Settings, error) {
	return v.profiles.Settings(profile, nil)
}

func (v *V3Service) SaveSettings(
	profile string, settings client.V3Settings,
) (client.V3Settings, error) {
	return v.profiles.Settings(profile, &settings)
}

func (v *V3Service) WaitHistoryWarning(profile string) (string, error) {
	return v.profiles.WaitHistoryWarning(v.ctx, profile)
}

func (v *V3Service) ChangePassphrase(
	profile, oldPass, newPass string, save bool,
) (client.V3Rotation, error) {
	old, next := []byte(oldPass), []byte(newPass)
	defer clear(old)
	defer clear(next)
	return v.profiles.ChangePassphrase(profile, old, next, save)
}

func (v *V3Service) OpenDirectUDP(
	r client.V3DirectUDPRequest,
) (client.V3ChatHandle, error) {
	return v.profiles.OpenDirectUDP(r)
}

func (v *V3Service) OpenChat(
	r client.V3ChatRequest,
) (client.V3ChatHandle, error) {
	return v.profiles.StartChat(r)
}

func (v *V3Service) NextChat(profile, id string) (client.V3ChatEvent, error) {
	return v.profiles.NextChat(v.ctx, profile, id)
}

func (v *V3Service) ChatCommand(r client.V3ChatCommand) error {
	return v.profiles.ChatCommand(r)
}

func (v *V3Service) RevokePair(
	profile, contact string,
) (client.V3RevokeQuestion, error) {
	return v.profiles.BeginRevoke(profile, contact)
}

func (v *V3Service) ConfirmRevocation(profile, id string, accept bool) error {
	return v.profiles.ConfirmRevoke(profile, id, accept)
}

func (v *V3Service) BeginInvitation(
	r client.V3InvitationRequest, link string,
) (client.V3InvitationQuestion, error) {
	return v.profiles.BeginInvitation(r, link)
}

func (v *V3Service) ConfirmInvitation(
	profile, id string, accepted bool,
) (client.V3ChatHandle, error) {
	return v.profiles.ConfirmInvitation(profile, id, accepted)
}

func (v *V3Service) BeginDeploymentReplacement(
	r client.V3DeploymentRequest,
) (client.V3InvitationQuestion, error) {
	return v.profiles.BeginDeploymentReplacement(r)
}

func (v *V3Service) ConfirmDeploymentReplacement(
	profile, id string, accepted bool,
) (client.V3ChatHandle, error) {
	return v.profiles.ConfirmDeploymentReplacement(profile, id, accepted)
}

func (v *V3Service) ShareInvitation(profile, id string) (string, error) {
	return v.profiles.ShareInvitation(profile, id)
}

func (v *V3Service) ResumeBroker(
	profile, previous string, deny bool,
) (client.V3ChatHandle, error) {
	return v.profiles.ResumeBroker(profile, previous, deny)
}

func (v *V3Service) Route(
	profile, contact, service string,
) (client.V3RouteInfo, error) {
	return v.profiles.Route(profile, contact, service)
}

func (v *V3Service) SetRoute(
	r client.V3Route,
) (client.V3RouteInfo, error) {
	return v.profiles.SetRoute(r)
}

func (v *V3Service) StartPaired(
	profile, contact, service string, deny bool,
) (client.V3ChatHandle, error) {
	return v.profiles.StartPaired(profile, contact, service, deny)
}

func (v *V3Service) Contacts(profile string) (client.V3Contacts, error) {
	return v.profiles.Contacts(profile)
}
