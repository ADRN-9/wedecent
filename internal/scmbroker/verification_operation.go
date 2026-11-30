package scmbroker

import "errors"

// verificationOperation is a serial-owner, deny-only lifecycle model.
// A completed result is evidence, never authorization.
type verificationOperation struct {
	session, operation uint64
	terminal           bool
	clean              bool
	poisoned           bool
}

type verificationResult struct {
	session, operation uint64
	complete           bool
}

func (v *verificationOperation) begin(session, operation uint64) error {
	if v.poisoned || (v.operation != 0 && !v.clean) || session == 0 || operation == 0 || session <= v.session || operation <= v.operation {
		return errors.New("verification operation cannot begin")
	}
	*v = verificationOperation{session: session, operation: operation}
	return nil
}

func (v *verificationOperation) cancel() {
	v.terminal = true
}

// observe consumes one matching result. Incomplete or mismatched results
// invalidate the active operation. No result can authorize an operation.
func (v *verificationOperation) observe(result verificationResult) error {
	if v.operation == 0 || v.terminal || v.poisoned {
		return errors.New("verification operation inactive")
	}
	v.terminal = true
	if result.session != v.session || result.operation != v.operation || !result.complete {
		return errors.New("invalid verification result")
	}
	return nil
}

func (v *verificationOperation) cleanup(session, operation uint64, err error) error {
	if v.operation == 0 || session != v.session || operation != v.operation || !v.terminal || v.clean || err != nil || v.poisoned {
		v.poisoned = true
		return errors.New("verification cleanup uncertain")
	}
	v.clean = true
	return nil
}
