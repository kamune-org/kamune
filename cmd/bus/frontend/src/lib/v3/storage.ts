// Structural subset of the test-only V3Service bindings. The dialogs
// never import the shipping App or its legacy storage operations.
export type Mode = 'create' | 'reopen' | 'incognito';
export type Choice = { selection_id: string; path: string };
export type Ready = { own_fingerprint: string; saved: boolean };
export type Comparison = {
  request_id: string;
  contact_id: string;
  own_fingerprint: string;
  peer_fingerprint: string;
};

export interface V3Service {
  Select(mode: Mode, path: string): Promise<Choice>;
  Submit(id: string, passphrase: string, saved: boolean, remember: boolean): Promise<Ready>;
  Cancel(id: string): Promise<void>;
  NextComparison(): Promise<Comparison>;
  AnswerComparison(id: string, accepted: boolean): Promise<void>;
}
