package confirmation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/kvlt/key-vault/internal/commissioning"
)

type releaseStore struct {
	state     FlightReleaseState
	commits   int
	interrupt bool
	loseAck   bool
	readError bool
}

func (s *releaseStore) ReadRelease(context.Context) (FlightReleaseState, error) {
	if s.readError {
		return FlightReleaseState{}, errors.New("untrusted state")
	}
	return s.state, nil
}

func (s *releaseStore) CommitRelease(_ context.Context, expected FlightReleaseState, commit FlightReleaseCommit) error {
	s.commits++
	if expected != s.state || s.interrupt {
		return errors.New("interrupted before durable commit")
	}
	s.state.Commit, s.state.ReleaseAnchor = commit, [32]byte{9}
	s.state.Phase = commissioning.Operational
	if s.loseAck {
		return errors.New("lost commit response")
	}
	return nil
}

type unavailableSigner struct{ ed25519.PublicKey }

func (s unavailableSigner) Public() crypto.PublicKey { return s.PublicKey }
func (unavailableSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("device signer unavailable")
}

func testSigningKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func signedApproval(t *testing.T, binding ReleaseBinding, authority ed25519.PrivateKey) ReleaseApproval {
	t.Helper()
	approval := ReleaseApproval{Binding: binding, NotBefore: 10, Expires: 30}
	message, err := approval.ApprovalMessage()
	if err != nil {
		t.Fatal(err)
	}
	copy(approval.Signature[:], ed25519.Sign(authority, message))
	return approval
}

func TestReleaseCommitsBeforeSigningAndRecoversLostReceipt(t *testing.T) {
	ground := &GroundConfirmation{
		transcript: Transcript{Transaction: [32]byte{1}, Profile: [32]byte{2}, Ground: [32]byte{3}, Flight: [32]byte{4}},
		anchor:     [32]byte{5}, exchange: [32]byte{6},
	}
	snapshot := [32]byte{7}
	issuer, issuerKey := testSigningKey(t)
	device, deviceKey := testSigningKey(t)
	approval := signedApproval(t, ground.ReleaseBinding(snapshot), issuerKey)
	now := time.Unix(20, 0)
	store := &releaseStore{state: FlightReleaseState{Phase: commissioning.InstalledLocked, Binding: approval.Binding}, interrupt: true}
	if receipt, err := ReleaseFlight(t.Context(), store, approval, issuer, device, deviceKey, now); receipt != (FlightReleaseReceipt{}) || !errors.Is(err, ErrRelease) {
		t.Fatal("uncommitted operation returned a receipt")
	}
	if store.commits != 1 || store.state.Commit != (FlightReleaseCommit{}) {
		t.Fatal("interrupted write changed release state")
	}
	store.interrupt = false
	store.loseAck = true
	if receipt, err := ReleaseFlight(t.Context(), store, approval, issuer, device, unavailableSigner{device}, now); receipt != (FlightReleaseReceipt{}) || !errors.Is(err, ErrRelease) {
		t.Fatal("signer failure returned a receipt")
	}
	if store.commits != 2 || store.state.Commit.CommittedAt != now.Unix() {
		t.Fatal("durable commit was not retained after signer failure")
	}
	reopened := &releaseStore{state: store.state}
	afterExpiry := time.Unix(60, 0)
	receipt, err := ReleaseFlight(t.Context(), reopened, approval, issuer, device, deviceKey, afterExpiry)
	if err != nil || reopened.commits != 0 {
		t.Fatalf("receipt recovery: %v", err)
	}
	retried, err := ReleaseFlight(t.Context(), reopened, approval, issuer, device, deviceKey, afterExpiry)
	if err != nil || receipt != retried || reopened.commits != 0 {
		t.Fatalf("receipt was not stable: %v", err)
	}
	accepted, err := ground.VerifyFlightRelease(approval, receipt, snapshot, issuer, device, afterExpiry)
	if err != nil || accepted.Binding() != approval.Binding || accepted.ApprovalDigest() != receipt.Commit.ApprovalDigest || accepted.ReceiptDigest() == ([32]byte{}) {
		t.Fatalf("ground rejected durable receipt: %v", err)
	}
	other := approval.Binding
	other.Exchange[0] ^= 1
	wrongApproval := signedApproval(t, other, issuerKey)
	if _, err := ReleaseFlight(t.Context(), reopened, wrongApproval, issuer, device, deviceKey, now); !errors.Is(err, ErrRelease) {
		t.Fatal("committed state accepted a different exchange")
	}
	if _, err := ReleaseFlight(t.Context(), reopened, approval, issuer, device, deviceKey, time.Unix(19, 0)); !errors.Is(err, ErrRelease) {
		t.Fatal("flight accepted a commit from the future")
	}
	for _, tamper := range []func(*FlightReleaseReceipt){
		func(r *FlightReleaseReceipt) { r.Signature[0] ^= 1 },
		func(r *FlightReleaseReceipt) { r.Commit.ApprovalDigest[0] ^= 1 },
		func(r *FlightReleaseReceipt) { r.ReleaseAnchor = [32]byte{} },
		func(r *FlightReleaseReceipt) { r.Commit.CommittedAt = approval.Expires },
	} {
		altered := receipt
		tamper(&altered)
		if grant, err := ground.VerifyFlightRelease(approval, altered, snapshot, issuer, device, afterExpiry); grant != nil || !errors.Is(err, ErrRelease) {
			t.Fatal("tampered receipt permitted ground release")
		}
	}
	if _, err := ground.VerifyFlightRelease(approval, receipt, [32]byte{8}, issuer, device, afterExpiry); !errors.Is(err, ErrRelease) {
		t.Fatal("receipt accepted for the wrong snapshot")
	}
	if _, err := ground.VerifyFlightRelease(approval, receipt, snapshot, issuer, issuer, afterExpiry); !errors.Is(err, ErrRelease) {
		t.Fatal("approval key was accepted as the device key")
	}
}

func TestReleaseRejectsInvalidAuthorityAndFlightState(t *testing.T) {
	issuer, issuerKey := testSigningKey(t)
	device, deviceKey := testSigningKey(t)
	other, otherKey := testSigningKey(t)
	binding := ReleaseBinding{[32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}, [32]byte{5}, [32]byte{6}, [32]byte{7}}
	approval := signedApproval(t, binding, issuerKey)
	for _, invalid := range []ReleaseApproval{{}, {Binding: ReleaseBinding{}, NotBefore: 1, Expires: 2}} {
		if _, err := invalid.ApprovalMessage(); !errors.Is(err, ErrRelease) {
			t.Fatal("invalid approval message accepted")
		}
	}
	store := &releaseStore{state: FlightReleaseState{Phase: commissioning.InstalledLocked, Binding: binding}}
	reject := func(a ReleaseApproval, issuer, device ed25519.PublicKey, signer crypto.Signer, now int64) {
		t.Helper()
		if got, err := ReleaseFlight(t.Context(), store, a, issuer, device, signer, time.Unix(now, 0)); got != (FlightReleaseReceipt{}) || !errors.Is(err, ErrRelease) {
			t.Fatal("invalid release attempt produced a receipt")
		}
	}
	reject(approval, other, device, deviceKey, 20)
	reject(approval, issuer, device, otherKey, 20)
	reject(approval, issuer, issuer, issuerKey, 20)
	reject(approval, issuer, device, nil, 20)
	reject(approval, issuer, device, deviceKey, 9)
	reject(approval, issuer, device, deviceKey, 30)
	store.readError = true
	reject(approval, issuer, device, deviceKey, 20)
	store.readError = false
	store.state.Phase = commissioning.Commissioning
	reject(approval, issuer, device, deviceKey, 20)
	store.state.Phase = commissioning.InstalledLocked
	store.state.ReleaseAnchor[0] = 1
	reject(approval, issuer, device, deviceKey, 20)
	if store.commits != 0 {
		t.Fatal("invalid release reached persistence")
	}
	message, _ := approval.ApprovalMessage()
	ground := &GroundConfirmation{transcript: Transcript{Transaction: binding.Transaction, Profile: binding.Profile, Ground: binding.Ground, Flight: binding.Flight}, anchor: binding.GroundAnchor, exchange: binding.Exchange}
	if len(message) != len("TC-RELEASE-APPROVE-V1\x00")+7*32+16 || !bytes.Contains(message, binding.Exchange[:]) || ground.ReleaseBinding(binding.FlightSnapshot) != binding {
		t.Fatal("approval binding format mismatch")
	}
}
