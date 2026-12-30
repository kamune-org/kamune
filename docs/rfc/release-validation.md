# Release validation

This maps [RFC006 §9](RFC006_protocol-rework.md#9-test-plan-across-rfcs)
to production-code tests and the [CI workflow](../../.github/workflows/v3-storage.yml).
The [release gate](RFC006_protocol-rework.md#101-review-gates) remains open.
Test names identify where to reproduce a check. Only the runs listed
under [local evidence](#local-evidence) have been verified in this pass.

## Application interfaces

The [Go client](../SPEC.md#inspecting-a-chat-in-go) implements both
[§7.1](RFC006_protocol-rework.md#71-provider-and-user) inspection
interfaces. Independent design and incremental implementation reviews
found no blocking issues. The session still authenticates live records
and advertisements if classical signatures fail. Separate Ed25519
authorship evidence degrades under that assumption.

- [Signed message tests](../../pkg/client/inspection_integration_test.go)
  verify the original bytes after shutdown with and without history.
  The default is off on every profile open. Neither history nor event
  JSON includes the envelope.
- [Capability tests](../../pkg/client/inspection_integration_test.go)
  use a test-only catalog with the production record path. A paired
  relay continuation keeps the session ID, rejects stale attachments
  and negotiates a different version from fresh offers.
- [Extension consent tests](../../internal/peer/consent_test.go) exercise
  [RFC007 check 15](RFC007_handshake.md#implementation-and-release-checks)
  with a test-only whiteboard handler. Both roles receive requests over
  the production peer record layer. Disabling the board cancels pending
  and approved edits. Restoring it preserves both offers and the selected
  version. Each edit needs fresh approval for its exact ID and colour.
  Both directions continue chat after refusals. Sequence counts include
  every request, decision and edit without a second advertisement.

The shipping clients have no extension handlers. Each future extension
must validate its own policy for active operations and consent. The
file-chunk case in RFC007 check 11 awaits the
[RFC005 revision](RFC007_handshake.md#dispatch).

## Preparing a release

The [release workflow](../../.github/workflows/release.yml) starts when
you push a new version tag such as `v1.2.3` or `v1.2.3-rc.1`. It prepares
one GitHub draft for that tag. A suffix marks the draft as a prerelease.
Branch pushes and pull requests trigger neither workflow.

| Component | Version source | ZIP targets |
| --- | --- | --- |
| Bus | [Bus VERSION](../../cmd/bus/VERSION) | macOS and Windows on amd64 and arm64, Linux on amd64 |
| Relay | [Relay VERSION](../../cmd/relay/VERSION) | macOS, Windows and Linux on amd64 and arm64 |
| Daemon | [Daemon VERSION](../../cmd/daemon/VERSION) | macOS, Windows and Linux on amd64 and arm64 |
| Terminal client | Kamune tag | macOS, Windows and Linux on amd64 and arm64 |

1. Before tagging, run `GITHUB_REF_NAME=v1.2.3 bash .github/release.sh versions`
   with the intended tag. The Bus version must match the macOS
   [bundle metadata](../../cmd/bus/build/darwin/Info.plist), Windows
   [version resource](../../cmd/bus/build/windows/info.json) and
   [manifest](../../cmd/bus/build/windows/wails.exe.manifest).
2. In Actions, run the validation workflow manually on the tagged commit.
   For example, use `gh workflow run v3-storage.yml --ref v1.2.3`.
   The packaging workflow runs independently of the tests.
3. Check the draft's 23 ZIPs and `SHA256SUMS`. From a directory containing
   all the downloaded assets, run `shasum -a 256 -c SHA256SUMS`. The macOS
   app uses ad hoc signing. The workflow does no notarization or Windows
   code signing.
4. Review the generated notes and complete the gates below before
   publishing manually. A rerun stops if a release or draft already
   exists for that tag. Inspect any partial draft before retrying.

## Remaining release gates

- Run the workflow on the candidate commit. Review actual native
  failures, skipped cases and measurements against §6.5 and the owning
  RFCs. Record the runner, limits, observed results and disposition.
  Benchmark success alone does not settle the provisional budgets.
- Complete the separate independent implementation review against
  [§5.0](RFC006_protocol-rework.md#50-review-every-guarantee-after-classical-failure).
  Include metadata visibility, key disposal and remaining assumptions.
- The two English comparison runs cleared integration. Screen-reader
  and narrow-display validation remain deferred under
  [RFC007](RFC007_handshake.md#client-integration-and-accessibility).
  Building the offline study in CI collects no human observations.
- Complete the release notes after resolving the remaining gates.

## Cross-RFC runs

Run these cross-protocol tests for §9. Use
`-tags kamune_v3_integration` in the root module.

- [TestRelayPeerMixedWebSockets](../../internal/peer/relay_websocket_integration_test.go)
  uses one private deployment, a certificate-pinned WSS listener and a
  WS dialer. It checks invitation consumption, first-slot continuation,
  verifier calls, a new ID after expiry and terminal rejection of a
  different responder on a real reconnect.
- [TestPinnedNewConstraints/wrong_listener](../../pkg/relayconn/broker/pin_new_policy_test.go)
  uses a verified pair and a broker match on the shared socket.
  It checks the peer mismatch, both verifier counts and preserved state.
  [TestLiveAdmission](../../internal/peer/listener_test.go) separately
  traces the dialer's actual writes on all four carriers. A mismatched
  responder gets only ClientHello, even with an accept-all verifier.

| Cross-RFC assumption | Negative or boundary evidence |
| --- | --- |
| One deployment identity | `TestDeploymentRestart`, `TestSharedDeployment`, `TestDeploymentAcrossRoles`, `TestTrustRoleReplacement` |
| Separate service roles | `TestDeploymentProofs`, `TestSetupWrongContextAndCredentials`, `TestRoutingIsolation`, `TestTrustBrokerAdoption` |
| Peer constraints precede verification | `TestPolicyDenial`, `TestExpectationsIntersection`, `TestLiveAdmission`, `TestBrokerKCPVerification` |
| Readers survive 100 consecutive errors | `TestReaderBackoff`, `TestEndpointReadErrors`. Real sockets also exercise `TestDirectLiveSocket` and `TestEndpointLoopback`. |
| Relay credentials stay out of logs | `TestRelayApplication` checks debug output for synthetic link, token, digest prefixes and content. `TestRelayFrames` checks redaction. |
| A pinned reconnect still verifies | `TestRelayPeerMixedWebSockets`, `TestPersistentBusDaemon` |

## Acceptance coverage

The table follows the 53 rows of §9 in order. Search for the Go test
names within the repository. Integration tests run in their owning
module. The Bus dispatch test also needs `kamune_v3_window` and generated
bindings. The [14 frozen files](testdata/v3/) are read without regeneration.

| Area | Evidence and scope |
| --- | --- |
| Peer handshake | `TestRecordedHello`, `TestRecordedAuthenticatedFrames`, `TestRecordedConnectionKeys`, `TestOutcomeVectors` |
| Handshake framing | `TestSlotBoundaries`, `TestRejectAuthenticatedPlaintext`, `TestRecordedCarriers`, `TestLiveAdmission` |
| Admission | `TestAdmissionBudgets`, `TestAdmissionLimitsDrainingWork`, `TestAdmissionShutdownBeforeTransfer`. Measure with `BenchmarkPeerAdmission` and `BenchmarkAdmissionHeld`. |
| Identity and version | `TestBothKeysAndRolesRequired`, `TestRejectPublicIdentity`, `TestRejectHello`, `TestHandshakeRejection`, `TestSetupWrongContextAndCredentials` |
| Verification | `TestPinChecksBeforeVerifier`, `TestVerificationDeadline`, `TestRelayNoRelease`, `TestTrustBeforeConfirmation` |
| Deployment recommendations | Clients offer no delegated enrollment. `TestTrustFirstContact`, `TestDeploymentAcrossRoles` and `TestInvitationApprovalScope` require supported local approval. |
| Wire versions | `TestRejectHello`, `TestClientHelloRejection`, `TestWireMalformed`, `TestEndpointDemux`, `TestDatagrams` |
| Implicit handshake suites | `TestRecordedHello`, `TestHelloVectors`, `TestSetupVectors`, `TestRejectPublicIdentity` |
| Domains | `TestDomains`, `TestPathDomains`, `TestZeroTagAndEventBoundaries`, `TestDirectionalBinding` |
| Identity format | `TestPublicIdentityVector`, `TestRecordedPeerIdentities`, `TestDeploymentVectors`, `TestRejectPublicIdentity` |
| Fingerprints | `TestEnglishV1Vectors`, `TestIdentityKeyChange`, `TestExpectEitherKeyChanged` |
| Identity cards | [Bus fingerprint display](../../cmd/bus/frontend/src/lib/Fingerprint.svelte) renders selectable English text only. `TestWorkflowIncognitoSwitch` checks name independence. There is no card import that can grant trust. |
| Invitation links | `TestInvitationVectors`, `TestInvitationFingerprintBeforeDisclosure`, `TestWindow` and [QR tests](../../cmd/bus/frontend/tests/invitation-qr.test.cjs). The live scan uses synthetic pixels and Wails dispatch. |
| Invitation redemption | `TestOneTimeMatch`, `TestRelayPeerReject`, `TestRegistryOneRedemption`, `TestPinnedInvitationCompetingDials` |
| Invitation notification | `TestLocalTimeline`, `TestExistingRelayCutoff`, `TestPinnedInvitationDelayedMatch`, `TestPinnedRegistrationDeliveryDeadline` |
| Invitation expiry | `TestIndependentServiceLimits`, `TestInvitationCommitBoundary`, `TestRegistryExpiry`, `TestServiceLeaseShortening` |
| Sentence encoding | `TestEnglishV1Table`, `TestEnglishV1RoundTrip`, `TestEnglishFingerprints` in all three clients |
| Manual comparison | Integration results and deferred release checks are listed above. |
| Nonce handling | `TestHandshakeOrderAndRandomness`, `TestLiveAdmission`, `TestRecordWireOrder`, `TestUncertainWriteRetiresKeys` |
| Session AEAD and ordering | `TestRecordVectors`, `TestRecordedCarriers`, `TestDirectionalBinding`, `TestContinuationReversesRolesWithFreshTraffic` |
| Record limits | `TestPaddingBoundaries`, `TestRecordLimits`, `TestBothKeyLimitsRetireConnection`, `TestLargestAdvertisementAndRecordLimit` |
| Error handling | `TestExtensionRejectionKeepsSelections`, `TestInvalidFirstAdvertisement`, `TestFailedRecordRetiresBothKeys` |
| Forward secrecy per connection | `TestFreshConnectionMaterial`, `TestNoKeysAfterRefusal`, `TestPeerLedgerLayout`. Review key disposal separately. |
| Signed frames | `TestSignedRoutes`, `TestRecordInnerFailures`, `TestMalformedControlNeverClosesSession` |
| Signed message history | `TestSignedApplicationRecord`, `TestSignedRoutes`, `TestRecordVectors`, `TestBrokerChatInspection`, `TestSignedMessages`, `TestClientHistoryContinues` |
| Application version | `TestLiveAdmission` checks all four presence combinations for new, continued and recovery handshakes. |
| Capability advertisement | `TestAdvertisementOrderAndOwnership`, `TestExplicitEmptyAndUnknownAdvertisement`, `TestNoAdvertisementDeadline`, `TestBrokerChatInspection`, `TestChatCapabilities` |
| Capability lifecycle | `TestImmediateExtensionBeforeWriteReturn`, `TestContinuationStartsWithoutAdvertisements`, `TestPairedCapabilities`, `TestExtensionAvailabilityAndConsent` |
| Feature identifiers | `TestSharedFeatureIdentifiers`, `TestAdvertisementBounds`, `TestExtensionNamespaces` |
| Feature versions | `TestVersionExamples`, `TestAdvertisementOrderAndOwnership`, `TestExtensionRejectionKeepsSelections` |
| Extension routing | `TestExtensionNamespaces`, `TestExtensionEnvelopeBytes`, `TestAdvertisementPreflightAndCompetingSends` |
| Metadata confidentiality | `TestLiveAdmission`, `TestEncryptedMetadataVectors`, `TestRecheckBeforeInitiatorDisclosure`, `TestRegistrationVisibility`. Check §12 in the independent review. |
| Trust changes | `TestPinChecksBeforeVerifier`, `TestReplacementTransaction`, `TestTrustRoleReplacement` |
| Security review | Separate §5.0 implementation review required. |
| Storage | `TestClientStorageBoundary`, `TestNoPromotionBeforeValidation`, `TestRejectForeignStores`, `TestStdioProfileBoundary`, `TestTerminalStorage`, `TestBusStorage` |
| Local identity | `TestExclusiveCreation`, `TestInterruptedCreation`, `TestRejectIncompleteOrInconsistentStore`, `TestPersistentIdentityRace` |
| Approval scope | `TestPeerPromptLifetime`, `TestStaleVerification`, `TestWorkflowFailedPinCommit`, `TestInvitationApprovalScope` |
| Incognito | `TestWorkflowIncognitoSwitch`, `TestWorkflowInvalidation`, `TestIncognitoServices` |
| Pin commits | `TestCompetingApprovals`, `TestPinSurvivesRefusalAndLostConfirm`, `TestWorkflowFailedPinCommit`, `TestSealedTrustAdoption` |
| Recovery after a crash | `TestDirectFailedSuspensionOnDisk`, `TestPeerProcessExit`, `TestBrokerNewProcessExit`, `TestCrashPoolExpiry`, `TestIndeterminateTimeCannotFallback` |
| Live revocation | `TestRevokeAllPeerChats`, `TestPairedDirectUDPRevokeUnderLoad`, `TestWorkflowRevoke` |
| Reconnect progress | `TestReconnectPeerLostConfirmAfterRoleReversal`, `TestRelayPeerLostConfirm`, `TestRediscoveryFirstFrameTimeout`, `TestRediscoveryDeadlineEquality`, `TestPersistentBusDaemon` |
| Service handoff | `TestBrokerClaimRematchAfterLoss`, `TestPinnedPairedLostAccept`, `TestBrokerKCPVerification`, `TestRelayCancelAccept`, `TestDiscoveryDeadlineEndsAtValidHello` |
| Pairing lifetime | `TestDirectReopenAndRevoke`, `TestRelayPeerMixedWebSockets`, `TestPinnedChatAfterExpiry`, `TestPersistentBusDaemon` |
| Pair state agreement | `TestPairIntentMatrix`, `TestRecoveryRestrictions`, `TestMatchingRecheck`, `TestReconnectRootAtAttachment` |
| Lost fallback outcome | `TestLostFallbackConfirm`, `TestDirectFailedFallbackPublication`, `TestPreSendFallbackSurvivesRestart` |
| Logical session continuity | `TestRelayPeerReconnect`, `TestClientHistoryContinues`, `TestFreshConnectionMaterial`, `TestPersistentBusDaemon` |
| Reconnect decisions | `TestReconnectPeerFallback`, `TestReconnectPeerBusyPrecedesPolicy`, `TestDirectBusyAndRelease`, `TestWorkflowSelectedReconnect` |
| Automatic rendezvous | `TestPersistentBusDaemon`, `TestOwnedSearchEligibilityChanges`, `TestBrokerFreshDialDisableDuringBind` |
| Interrupted pairing | `TestPairInterruptEachStage`, `TestPairCommitFailureAndDrop`, `TestPairUncertainLastConfirmation`, `TestRecoveryInterruptedBeforeReplacement` |
| Datagrams | `TestDatagrams`, `TestRoundTripSetupLoss`, `TestBrokerDialRetries`, `TestDirectLiveSocket`, `TestEndpointLoopback`, `BenchmarkPinnedNew` |
| Transport independence | `TestRecordedCarriers`, `TestLiveAdmission`, `TestPairedDirectUDP`, `TestPinnedReconnectExchange`. The direct test continues across TCP and UDP. |
| Deployment | `TestServiceListeners`, `TestAllCarriers`, `TestRelayApplication`, `TestPersistentBusDaemon`, `TestTerminalDaemon` |

## CI evidence

- Native integration runs on Linux, Windows and macOS. All five modules
  get vet and race checks on macOS and Windows. Linux Bus uses server
  mode without cgo or the race detector. The macOS production job also
  runs untagged race tests and vet after building the shipping frontend.
- The Linux fuzz job runs all 24 targets with two workers and ten
  seconds per target. Corpus preparation and minimization take extra time.
- [Measurements](../../.github/benchmarks.sh) appear in the job summaries.
  Three iterations sample latency and allocations. Capacity cases run
  once. A missing benchmark family fails the job. Compare measurements
  on like runners. Keep synthetic capacity fixtures separate from
  `BenchmarkServiceRenewals`, which exercises the shipping broker caps.
- `BenchmarkRelayContinue` measures batches of one and four sessions
  through the same private relay. It counts TCP payload at the relay,
  including WebSocket upgrades and TLS on one leg. The timing includes
  loss detection and attachment. These loopback samples exclude human
  approvals. Allocation totals and retained heap samples do not measure
  peak process memory.

## Local evidence

Focused macOS checks passed for the added peer, relay, broker, UDP,
profile, Wails and QR cases. The peer, hub, UDP, broker and client
regressions also ran with the race detector. Focused vet, workflow
lint, a one-second metadata fuzz run and a two-iteration relay
benchmark smoke check passed. No frozen files changed.

Focused macOS race runs passed for the signed record vectors, rejected
frames and Go inspection workflows, including paired relay continuation.
Production and offline API checks, the daemon payload schema test and
vet of the affected packages also passed.

The whiteboard case passed on macOS with the default build and in the
focused integration race run for discovery and extension routing.
Peer vet passed. Independent design and implementation reviews found
no blocking issues for this validation case.

Native Windows and Linux results, the full five-module runs, sustained
resource measurements and final review remain pending. The controlled
broker network exercises synthetic mappings. It provides no evidence
about reachability through a particular real NAT.
