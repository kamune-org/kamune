//go:build !kamune_v3_profile || kamune_v3_integration

package window

import (
	"encoding/hex"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
)

type Comparison struct {
	ID      string `json:"request_id"`
	Contact string `json:"contact_id"`
	Own     string `json:"own_fingerprint"`
	Peer    string `json:"peer_fingerprint"`
}

func (v *Service) ChatComparison(
	profile, id string,
) (Comparison, error) {
	return NewComparison(v.profiles.CompareChat(v.ctx, profile, id))
}

func NewComparison(q peerprompt.Question, err error) (Comparison, error) {
	if err != nil {
		return Comparison{}, err
	}
	return Comparison{
		ID: q.ID, Contact: hex.EncodeToString(q.Contact[:]),
		Own: q.Own, Peer: q.Peer,
	}, nil
}

func (v *Service) AnswerComparison(id string, accept bool) error {
	return v.profiles.Answer(id, accept)
}

func (v *Service) BeginReplacement(
	r client.ReplacementRequest,
) (client.ReplacementQuestion, error) {
	return v.profiles.BeginReplacement(r)
}

func (v *Service) ConfirmReplacement(id string, accept bool) error {
	return v.profiles.ConfirmReplacement(v.ctx, id, accept)
}

func (v *Service) History(profile string) (client.History, error) {
	return v.profiles.History(profile)
}

func (v *Service) Settings(profile string) (client.Settings, error) {
	return v.profiles.Settings(profile, nil)
}

func (v *Service) SaveSettings(
	profile string, settings client.Settings,
) (client.Settings, error) {
	return v.profiles.Settings(profile, &settings)
}

func (v *Service) WaitHistoryWarning(profile string) (string, error) {
	return v.profiles.WaitHistoryWarning(v.ctx, profile)
}

func (v *Service) ChangePassphrase(
	profile, oldPass, newPass string, save bool,
) (client.Rotation, error) {
	old, next := []byte(oldPass), []byte(newPass)
	defer clear(old)
	defer clear(next)
	return v.profiles.ChangePassphrase(profile, old, next, save)
}

func (v *Service) OpenDirectUDP(
	r client.DirectUDPRequest,
) (client.ChatHandle, error) {
	return v.profiles.OpenDirectUDP(r)
}

func (v *Service) OpenChat(
	r client.ChatRequest,
) (client.ChatHandle, error) {
	return v.profiles.StartChat(r)
}

func (v *Service) NextChat(profile, id string) (client.ChatEvent, error) {
	return v.profiles.NextChat(v.ctx, profile, id)
}

func (v *Service) ChatCommand(r client.ChatCommand) error {
	return v.profiles.ChatCommand(r)
}

func (v *Service) RevokePair(
	profile, contact string,
) (client.RevokeQuestion, error) {
	return v.profiles.BeginRevoke(profile, contact)
}

func (v *Service) ConfirmRevocation(profile, id string, accept bool) error {
	return v.profiles.ConfirmRevoke(profile, id, accept)
}

func (v *Service) BeginInvitation(
	r client.InvitationRequest, link string,
) (client.InvitationQuestion, error) {
	return v.profiles.BeginInvitation(r, link)
}

func (v *Service) ConfirmInvitation(
	profile, id string, accepted bool,
) (client.ChatHandle, error) {
	return v.profiles.ConfirmInvitation(profile, id, accepted)
}

func (v *Service) BeginDeploymentReplacement(
	r client.DeploymentRequest,
) (client.InvitationQuestion, error) {
	return v.profiles.BeginDeploymentReplacement(r)
}

func (v *Service) ConfirmDeploymentReplacement(
	profile, id string, accepted bool,
) (client.ChatHandle, error) {
	return v.profiles.ConfirmDeploymentReplacement(profile, id, accepted)
}

func (v *Service) ShareInvitation(profile, id string) (string, error) {
	return v.profiles.ShareInvitation(profile, id)
}

func (v *Service) ResumeBroker(
	profile, previous string, deny bool,
) (client.ChatHandle, error) {
	return v.profiles.ResumeBroker(profile, previous, deny)
}

func (v *Service) Route(
	profile, contact, service string,
) (client.RouteInfo, error) {
	return v.profiles.Route(profile, contact, service)
}

func (v *Service) SetRoute(
	r client.Route,
) (client.RouteInfo, error) {
	return v.profiles.SetRoute(r)
}

func (v *Service) StartPaired(
	profile, contact, service string, deny bool,
) (client.ChatHandle, error) {
	return v.profiles.StartPaired(profile, contact, service, deny)
}

func (v *Service) Contacts(profile string) (client.Contacts, error) {
	return v.profiles.Contacts(profile)
}
