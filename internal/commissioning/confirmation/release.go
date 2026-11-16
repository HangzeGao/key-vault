package confirmation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/kvlt/key-vault/internal/commissioning"
)

var ErrRelease = errors.New("commissioning: release evidence rejected")

type ReleaseBinding struct {
	Transaction, Profile, Ground, Flight, GroundAnchor, FlightSnapshot, Exchange [32]byte
}

type ReleaseApproval struct {
	Binding            ReleaseBinding
	NotBefore, Expires int64 // UTC Unix seconds
	Signature          [ed25519.SignatureSize]byte
}

type FlightReleaseCommit struct {
	ApprovalDigest [32]byte
	CommittedAt    int64
}

type FlightReleaseState struct {
	Phase         commissioning.Phase
	Binding       ReleaseBinding
	Commit        FlightReleaseCommit
	ReleaseAnchor [32]byte
}

type FlightReleaseReceipt struct {
	Commit        FlightReleaseCommit
	ReleaseAnchor [32]byte
	Signature     [ed25519.SignatureSize]byte
}

// FlightReleaseStore provides an anti-rollback state snapshot tied to a
// verified cold boot and completed mutual confirmation. CommitRelease must
// compare the expected state, persist the operation and advance its trusted
// anchor. The caller serializes this sequence with maintenance and reception.
type FlightReleaseStore interface {
	ReadRelease(context.Context) (FlightReleaseState, error)
	CommitRelease(context.Context, FlightReleaseState, FlightReleaseCommit) error
}

func exchangeDigest(transcript []byte, flight, ground Proof) [32]byte {
	return sha256.Sum256(bytes.Join([][]byte{[]byte("TC-CONFIRM-EXCHANGE-V1\x00"), transcript, flight[:], ground[:]}, nil))
}

// ApprovalMessage is the canonical input to the independent approval signer.
func (a ReleaseApproval) ApprovalMessage() ([]byte, error) {
	b := a.Binding
	if a.NotBefore <= 0 || a.Expires <= a.NotBefore || b.Ground == b.Flight {
		return nil, ErrRelease
	}
	message := []byte("TC-RELEASE-APPROVE-V1\x00")
	for _, field := range [...][32]byte{b.Transaction, b.Profile, b.Ground, b.Flight, b.GroundAnchor, b.FlightSnapshot, b.Exchange} {
		if field == ([32]byte{}) {
			return nil, ErrRelease
		}
		message = append(message, field[:]...)
	}
	message = binary.BigEndian.AppendUint64(message, uint64(a.NotBefore))
	return binary.BigEndian.AppendUint64(message, uint64(a.Expires)), nil
}

func (a ReleaseApproval) verify(authority ed25519.PublicKey) ([32]byte, error) {
	message, err := a.ApprovalMessage()
	if err != nil || len(authority) != ed25519.PublicKeySize || !ed25519.Verify(authority, message, a.Signature[:]) {
		return [32]byte{}, ErrRelease
	}
	return sha256.Sum256(append(message, a.Signature[:]...)), nil
}

func (r FlightReleaseReceipt) message() []byte {
	message := append([]byte("TC-RELEASE-FLIGHT-V1\x00"), r.Commit.ApprovalDigest[:]...)
	message = append(message, r.ReleaseAnchor[:]...)
	return binary.BigEndian.AppendUint64(message, uint64(r.Commit.CommittedAt))
}

func (a ReleaseApproval) permitsCommit(at int64) bool { return at >= a.NotBefore && at < a.Expires }

// ReleaseFlight issues a receipt only after verifying the durable commit. A
// lost commit response is recovered by readback of the same approved operation.
// Retries can retrieve its receipt after expiry without reopening the action.
func ReleaseFlight(ctx context.Context, store FlightReleaseStore, approval ReleaseApproval,
	authority, device ed25519.PublicKey, signer crypto.Signer, now time.Time) (FlightReleaseReceipt, error) {
	digest, err := approval.verify(authority)
	if err != nil || store == nil || signer == nil || len(device) != ed25519.PublicKeySize || bytes.Equal(device, authority) {
		return FlightReleaseReceipt{}, ErrRelease
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(public, device) {
		return FlightReleaseReceipt{}, ErrRelease
	}
	state, err := store.ReadRelease(ctx)
	if err != nil || state.Binding != approval.Binding {
		return FlightReleaseReceipt{}, ErrRelease
	}
	if state.Commit == (FlightReleaseCommit{}) {
		if state.Phase != commissioning.InstalledLocked || state.ReleaseAnchor != ([32]byte{}) || !approval.permitsCommit(now.Unix()) {
			return FlightReleaseReceipt{}, ErrRelease
		}
		intended := FlightReleaseCommit{ApprovalDigest: digest, CommittedAt: now.Unix()}
		// Only an authenticated readback can decide whether the write occurred.
		_ = store.CommitRelease(ctx, state, intended)
		state, err = store.ReadRelease(ctx)
		if err != nil || state.Binding != approval.Binding || state.Commit != intended {
			return FlightReleaseReceipt{}, ErrRelease
		}
	}
	if state.Phase != commissioning.Operational || state.Commit.ApprovalDigest != digest || state.ReleaseAnchor == ([32]byte{}) ||
		!approval.permitsCommit(state.Commit.CommittedAt) || state.Commit.CommittedAt > now.Unix() {
		return FlightReleaseReceipt{}, ErrRelease
	}
	receipt := FlightReleaseReceipt{Commit: state.Commit, ReleaseAnchor: state.ReleaseAnchor}
	message := receipt.message()
	signature, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(device, message, signature) {
		return FlightReleaseReceipt{}, ErrRelease
	}
	copy(receipt.Signature[:], signature)
	return receipt, nil
}

// AcceptedRelease is evidence for a subsequent durable ground publication.
// Its creation does not modify flight or ground operational state.
type AcceptedRelease struct {
	binding        ReleaseBinding
	approvalDigest [32]byte
	receiptDigest  [32]byte
}

func (g *GroundConfirmation) ReleaseBinding(flightSnapshot [32]byte) ReleaseBinding {
	t := g.transcript
	return ReleaseBinding{t.Transaction, t.Profile, t.Ground, t.Flight, g.anchor, flightSnapshot, g.exchange}
}

func (r *AcceptedRelease) Binding() ReleaseBinding  { return r.binding }
func (r *AcceptedRelease) ApprovalDigest() [32]byte { return r.approvalDigest }
func (r *AcceptedRelease) ReceiptDigest() [32]byte  { return r.receiptDigest }

func (g *GroundConfirmation) VerifyFlightRelease(approval ReleaseApproval, receipt FlightReleaseReceipt,
	flightSnapshot [32]byte, authority, device ed25519.PublicKey, now time.Time) (*AcceptedRelease, error) {
	if g == nil || len(device) != ed25519.PublicKeySize || bytes.Equal(device, authority) {
		return nil, ErrRelease
	}
	want := g.ReleaseBinding(flightSnapshot)
	digest, err := approval.verify(authority)
	if err != nil || approval.Binding != want || receipt.Commit.ApprovalDigest != digest || receipt.ReleaseAnchor == ([32]byte{}) ||
		!approval.permitsCommit(receipt.Commit.CommittedAt) || receipt.Commit.CommittedAt > now.Unix() {
		return nil, ErrRelease
	}
	message := receipt.message()
	if !ed25519.Verify(device, message, receipt.Signature[:]) {
		return nil, ErrRelease
	}
	return &AcceptedRelease{binding: want, approvalDigest: digest, receiptDigest: sha256.Sum256(append(message, receipt.Signature[:]...))}, nil
}
