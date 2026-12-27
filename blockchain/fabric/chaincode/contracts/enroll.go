package contracts

import (
	"c5full/blockchain/fabric/chaincode/verify"
	"c5full/internal/c5/m1"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/hyperledger/fabric-contract-api-go/contractapi"
	"os"
)

// Only the designated Org1 registrar can assign the receiver and server set.
// The deployment pins its User1 enrollment certificate independently of PoP.
func registrar(ctx contractapi.TransactionContextInterface) error {
	id := ctx.GetClientIdentity()
	m, e := id.GetMSPID()
	if e != nil || m != "Org1MSP" || ctx.GetStub().GetChannelID() != m1.ExecutionDomain {
		return fmt.Errorf("REGISTRAR_DENIED")
	}
	cert, e := id.GetX509Certificate()
	if e != nil || cert == nil || fmt.Sprintf("%x", sha256.Sum256(cert.Raw)) != os.Getenv("C5_REGISTRAR_SHA256") {
		return fmt.Errorf("REGISTRAR_DENIED")
	}
	return nil
}
func (c *C5Contract) NextC5(ctx contractapi.TransactionContextInterface) (string, error) {
	l, e := ledgerOf(ctx)
	if e != nil {
		return "", e
	}
	return verify.NextSlot(l)
}
func (c *C5Contract) EnrollC5(ctx contractapi.TransactionContextInterface, payload string) (string, error) {
	if e := registrar(ctx); e != nil {
		return "", e
	}
	l, e := ledgerOf(ctx)
	if e != nil {
		return "", e
	}
	var a verify.Enrollment
	if e = json.Unmarshal([]byte(payload), &a); e != nil {
		return "", e
	}
	if e = verify.Enroll(l, a); e != nil {
		return "", e
	}
	return a.Desc.Task.TaskID, nil
}
func (c *C5Contract) ReadC5(ctx contractapi.TransactionContextInterface, id, stage string) (string, error) {
	l, e := ledgerOf(ctx)
	if e != nil {
		return "", e
	}
	var obj any
	switch stage {
	case "active":
		obj, e = verify.ReadEnrollment(l, id)
	case "final":
		obj, e = verify.ReadFinal(l, id)
	case "presence":
		obj, e = verify.Presence(l, id)
	default:
		return "", fmt.Errorf("bad stage")
	}
	if e != nil {
		return "", e
	}
	b, e := json.Marshal(obj)
	return string(b), e
}
