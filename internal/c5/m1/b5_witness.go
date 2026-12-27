package m1

import (
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
)

// DeliveryWitness exposes the same assignment as Prove for isolated measurement.
// Includes the sender's secrets. Never serialize it into a benchmark record.
func DeliveryWitness(t *Task, d *Delivery) (witness.Witness, error) {
	return frontend.NewWitness(buildRdElWitness(t, d), ecc.BLS12_381.ScalarField())
}
