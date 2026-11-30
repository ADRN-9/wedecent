package scmbroker

import (
	"errors"
	"testing"
)

func TestVerificationOperationRejectsInvalidResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result verificationResult
		cancel bool
	}{
		{"cancelled", verificationResult{1, 1, true}, true},
		{"session", verificationResult{2, 1, true}, false},
		{"operation", verificationResult{1, 2, true}, false},
		{"incomplete", verificationResult{1, 1, false}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var v verificationOperation
			if err := v.begin(1, 1); err != nil {
				t.Fatal(err)
			}
			if tc.cancel {
				v.cancel()
			}
			if v.observe(tc.result) == nil || v.observe(verificationResult{1, 1, true}) == nil {
				t.Fatal("invalidated operation accepted evidence")
			}
			if v.begin(2, 2) == nil {
				t.Fatal("operation reused before cleanup")
			}
		})
	}
}

func TestVerificationOperationRejectsDuplicateAndStaleEvidence(t *testing.T) {
	var v verificationOperation
	if err := v.begin(1, 1); err != nil {
		t.Fatal(err)
	}
	result := verificationResult{1, 1, true}
	if err := v.observe(result); err != nil {
		t.Fatal(err)
	}
	if v.observe(result) == nil {
		t.Fatal("duplicate evidence accepted")
	}
	if err := v.cleanup(1, 1, nil); err != nil {
		t.Fatal(err)
	}
	if v.begin(1, 1) == nil {
		t.Fatal("reused identity")
	}
	if err := v.begin(2, 2); err != nil {
		t.Fatal(err)
	}
	if v.observe(result) == nil {
		t.Fatal("stale evidence accepted")
	}
}

func TestVerificationOperationCleanupFailurePoisonsOwner(t *testing.T) {
	for _, failure := range []error{nil, errors.New("cleanup failed")} {
		var v verificationOperation
		if err := v.begin(1, 1); err != nil {
			t.Fatal(err)
		}
		v.cancel()
		session := uint64(1)
		if failure == nil {
			session = 2
		}
		if v.cleanup(session, 1, failure) == nil || v.cleanup(1, 1, nil) == nil || v.begin(2, 2) == nil {
			t.Fatal("uncertain cleanup allowed continuation")
		}
	}
}
