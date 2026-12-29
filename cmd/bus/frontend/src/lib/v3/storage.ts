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
      stored: string;
      sent: string;
      data: string | number[];
      owner: number;
      local: boolean;
    }[];
  }[];
};

export type Rotation = {
  changed: boolean;
  reopen: boolean;
  keychain: 'saved' | 'removed' | 'failed' | 'unchanged';
};

export interface V3Service {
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
  NextComparison(): Promise<Comparison>;
  AnswerComparison(id: string, accepted: boolean): Promise<void>;
}
