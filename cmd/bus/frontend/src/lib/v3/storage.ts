// Structural subset of the test-only V3Service bindings. The dialogs
// never import the shipping App or its legacy storage operations.
export type Mode = 'create' | 'reopen' | 'incognito';
export type Choice = { selection_id: string; path: string };
export type Ready = { profile_id: string; own_fingerprint: string; saved: boolean };
export type Comparison = {
  request_id: string;
  contact_id: string;
  own_fingerprint: string;
  peer_fingerprint: string;
};

export type Replacement = {
  request_id: string;
  contact_id: string;
  own_fingerprint: string;
  previous_fingerprint: string;
  candidate_fingerprint: string;
};

export type Settings = {
  local_name: string;
  theme: string;
  log_level: string;
  disable_history: boolean;
};

export type History = {
  warning: string;
  conversations: {
    session_id: string;
    contact_id: string;
    peer_fingerprint: string;
    archived: boolean;
    messages: {
      stored: Date;
      sent: Date;
      data: string | number[];
      owner: number;
      local: boolean;
    }[];
  }[];
};

export type Rotation = {
  changed: boolean;
  reopen: boolean;
  keychain: string;
};

export type Chat = { profile_id: string; contact_id: string; chat_id: string; address: string };
export type PairingPurpose = '' | 'recovery' | 'recheck';
export type ChatRequest = {
  pairing: PairingPurpose;
  relay_installation: string;
  profile_id: string;
  contact_id: string;
  address: string;
  previous_chat_id: string;
  listen: boolean;
  deny_fallback: boolean;
};
export type Contact = {
  contact_id: string;
  peer_fingerprint: string;
  paired: boolean;
  pair_eligible: boolean;
};
export type RouteService = 'relay' | 'broker';
export type Route = {
  profile_id: string;
  contact_id: string;
  service: RouteService;
  installation: string;
  address: string;
  allow_private_peers: boolean;
};
export type RouteInfo = { route: Route; listen: boolean };
export type ChatAction =
  | 'send'
  | 'send_paired'
  | 'pair'
  | 'approve_pair'
  | 'decline_pair'
  | 'cancel_pair'
  | 'close'
  | 'approve_recovery'
  | 'decline_recovery'
  | 'approve_recheck'
  | 'decline_recheck'
  | 'replace_pair'
  | 'approve_replace'
  | 'decline_replace';
export type Update = {
  profile_id: string;
  contact_id: string;
  chat_id: string;
  kind: string;
  expires: number;
  session_id: string;
  request_id: string;
  own_fingerprint: string;
  peer_fingerprint: string;
  data: string | number[];
  paired: boolean;
};
export type Revocation = { request_id: string; contact_id: string; peer_fingerprint: string };

export type InvitationRequest = {
  pairing: PairingPurpose;
  profile_id: string;
  contact_id: string;
  installation: string;
  deployment: string;
  issue: boolean;
  address: string;
  expires: number;
  allow_private_peers: boolean;
};
export type DeploymentRequest = Omit<InvitationRequest, 'pairing' | 'issue'>;
export type InvitationQuestion = {
  installation: string;
  service: string;
  previous_deployment_fingerprint: string;
  pairing: PairingPurpose;
  request_id: string;
  contact_id: string;
  address: string;
  issue: boolean;
  expires: number;
  inviter_fingerprint: string;
  deployment_fingerprint: string;
  enrolling: boolean;
  allow_private_peers: boolean;
};

export interface V3Service {
  Contacts(profile: string): Promise<{ contacts: Contact[] }>;
  Route(profile: string, contact: string, service: RouteService): Promise<RouteInfo>;
  SetRoute(route: Route): Promise<RouteInfo>;
  StartPaired(
    profile: string,
    contact: string,
    service: RouteService,
    deny: boolean
  ): Promise<Chat>;
  BeginDeploymentReplacement(request: DeploymentRequest): Promise<InvitationQuestion>;
  ConfirmDeploymentReplacement(profile: string, id: string, accepted: boolean): Promise<Chat>;
  BeginInvitation(request: InvitationRequest, link: string): Promise<InvitationQuestion>;
  ConfirmInvitation(profile: string, id: string, accepted: boolean): Promise<Chat>;
  ShareInvitation(profile: string, chat: string): Promise<string>;
  ResumeBroker(profile: string, previous: string, deny: boolean): Promise<Chat>;
  OpenDirectUDP(request: {
    profile_id: string;
    contact_id: string;
    local_address: string;
    peer_address: string;
    previous_chat_id: string;
    listen: boolean;
  }): Promise<Chat>;
  OpenChat(request: ChatRequest): Promise<Chat>;
  NextChat(profile: string, id: string): Promise<Update>;
  ChatCommand(request: {
    profile_id: string;
    chat_id: string;
    action: ChatAction;
    request_id: string;
    text: string;
  }): Promise<void>;
  ChatComparison(profile: string, chat: string): Promise<Comparison>;
  RevokePair(profile: string, contact: string): Promise<Revocation>;
  ConfirmRevocation(profile: string, id: string, accept: boolean): Promise<void>;
  ChangePassphrase(
    profile: string,
    oldPass: string,
    newPass: string,
    save: boolean
  ): Promise<Rotation>;
  History(profile: string): Promise<History>;
  WaitHistoryWarning(profile: string): Promise<string>;
  Settings(profile: string): Promise<Settings>;
  SaveSettings(profile: string, settings: Settings): Promise<Settings>;
  BeginReplacement(request: {
    profile_id: string;
    contact_id: string;
    identity: string;
  }): Promise<Replacement>;
  ConfirmReplacement(id: string, accepted: boolean): Promise<void>;
  Select(mode: Mode, path: string): Promise<Choice>;
  Submit(id: string, passphrase: string, saved: boolean, remember: boolean): Promise<Ready>;
  Cancel(id: string): Promise<void>;
  AnswerComparison(id: string, accepted: boolean): Promise<void>;
}
