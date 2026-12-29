.PHONY: test
test:
	go test -race ./... -v

FUZZ_TIME ?= 10s

.PHONY: fuzz
# The two udppath lines cap minimizer time, so that inputs bred from the
# 65535-byte seed do not spend the fuzz budget in the minimizer.
fuzz: fuzz-v3
	go test . -run '^$$' -fuzz '^FuzzTransportReceiveEnvelope$$' \
		-fuzztime $(FUZZ_TIME)
	go test . -run '^$$' -fuzz '^FuzzTransportReceiveRaw$$' \
		-fuzztime $(FUZZ_TIME)
	go test . -run '^$$' -fuzz '^FuzzParseClientHello$$' \
		-fuzztime $(FUZZ_TIME)
	go test . -run '^$$' -fuzz '^FuzzParseServerHello$$' \
		-fuzztime $(FUZZ_TIME)
	go test . -run '^$$' -fuzz '^FuzzParseAuthPlain$$' \
		-fuzztime $(FUZZ_TIME)
	go test . -run '^$$' -fuzz '^FuzzParseConfirmPlain$$' \
		-fuzztime $(FUZZ_TIME)
	go test . -run '^$$' -fuzz '^FuzzServerServe$$' \
		-fuzztime $(FUZZ_TIME)
	go test . -run '^$$' -fuzz '^FuzzSanitizePeerName$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./pkg/exchange -run '^$$' -fuzz '^FuzzParseMergedExchange$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./pkg/storage -run '^$$' -fuzz '^FuzzDecodeChatEntry$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./pkg/storage -run '^$$' -fuzz '^FuzzPackedListCodec$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./internal/udppath -run '^$$' -fuzz '^FuzzServerInput$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 5s
	go test ./internal/udppath -run '^$$' -fuzz '^FuzzClientInput$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 5s

.PHONY: fuzz-v3
fuzz-v3:
	go test ./pkg/attest -run '^$$' -fuzz '^FuzzPublicIdentity$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/engine -run '^$$' -fuzz '^FuzzV3PinTable$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/servicepin -run '^$$' -fuzz '^FuzzDeploymentTable$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/peerstate -run '^$$' -fuzz '^FuzzPeerLedger$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/peer -run '^$$' -fuzz '^FuzzHandshakeFields$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./internal/peer -run '^$$' -fuzz '^FuzzMetadata$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./internal/peer -run '^$$' -fuzz '^FuzzEnvelope$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/peer -run '^$$' -fuzz '^FuzzAdvertisement$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./internal/peer -run '^$$' -fuzz '^FuzzExtension$$' \
		-fuzztime $(FUZZ_TIME)
	go test ./internal/peer -run '^$$' -fuzz '^FuzzPairingPayload$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/serviceaddr -run '^$$' -fuzz '^FuzzServiceAddress$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/serviceaddr -run '^$$' -fuzz '^FuzzSharedEndpoint$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/invitation -run '^$$' -fuzz '^FuzzInvitation$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/invitation -run '^$$' -fuzz '^FuzzInvitationText$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./internal/relaywire -run '^$$' -fuzz '^FuzzRelayFrame$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./pkg/relayconn/relayleg -run '^$$' -fuzz '^FuzzV3Hellos$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./pkg/relayconn/relayleg -run '^$$' -fuzz '^FuzzV3Record$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./pkg/relayconn/relayleg -run '^$$' -fuzz '^FuzzV3Access$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./pkg/relayconn/broker -run '^$$' -fuzz '^FuzzV3Operation$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./pkg/relayconn/broker -run '^$$' -fuzz '^FuzzV3Record$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s
	go test ./pkg/relayconn/broker -run '^$$' -fuzz '^FuzzV3Packet$$' \
		-fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s

.PHONY: bench
bench:
	go test ./... -bench .

.PHONY: gen-proto
gen-proto:
	@protoc --go_out=. --go_opt=paths=source_relative \
		internal/relaywire/pb/relay_v3.proto
	@protoc -I=internal/box --go_out=internal/box internal/box/*.proto

.PHONY: lint fmt align-structs

# Check every module. Does not write. Bus uses the server build so
# Linux does not need GTK or WebKit. Findings are expected.
lint:
	golangci-lint run ./...
	cd cmd/relay && golangci-lint run ./...
	cd cmd/tui && golangci-lint run ./...
	cd cmd/daemon && golangci-lint run ./...
	cd cmd/bus && CGO_ENABLED=0 golangci-lint run --build-tags server ./...

fmt:
	golangci-lint fmt
	cd cmd/relay && golangci-lint fmt
	cd cmd/tui && golangci-lint fmt
	cd cmd/daemon && golangci-lint fmt
	cd cmd/bus && golangci-lint fmt

.PHONY: build
build: relay bus daemon

.PHONY: relay
relay:
	cd cmd/relay && bash scripts/build.sh

.PHONY: bus
bus:
	cd cmd/bus && bash scripts/build.sh

.PHONY: daemon
daemon:
	cd cmd/daemon && bash scripts/build.sh

RELAY_VERSION ?= $(shell cat cmd/relay/VERSION 2>/dev/null | tr -d '[:space:]')
REGISTRY ?= hossein1376

.PHONY: relay-docker-push
relay-docker-push:
	docker buildx build -f cmd/relay/Dockerfile \
		--platform linux/amd64,linux/arm64 \
		-t $(REGISTRY)/kamune-relay:$(RELAY_VERSION) \
		-t $(REGISTRY)/kamune-relay:latest \
		--push .
