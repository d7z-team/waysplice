package service

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"reflect"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/renewal"
	"gopkg.d7z.net/waysplice/service/localapi"
)

var (
	errNoExtension          = errors.New("issuer returned the current certificate")
	errCredentialDurability = errors.New("credential replacement durability is uncertain")
)

type renewalJob struct {
	localapi.RenewalStatus
	bases []string
	path  string
	root  *x509.Certificate
	leaf  *x509.Certificate
}

func roleChain(set waysplice.LocalCertificates, role string) [][]byte {
	if role == renewal.Grant {
		return set.Grant
	}
	return set.Node.Certificate
}

func (j *renewalJob) schedule(set waysplice.LocalCertificates) {
	raw := roleChain(set, j.Role)[0]
	j.leaf, _ = x509.ParseCertificate(raw)
	lifetime := j.leaf.NotAfter.Sub(j.leaf.NotBefore)
	hash := sha256.Sum256(raw)
	j.NextAttempt = renewal.WindowStart(j.leaf).Add(lifetime / 32 / 256 * time.Duration(hash[0]))
	j.LastError = ""
	j.State = "scheduled"
}

// Persistence precedes activation so another role's temporary failure cannot lose a renewal.
func (j *renewalJob) persistCandidate(desired *waysplice.LocalCertificates, der [][]byte) error {
	chain, err := pki.ParseChain(der)
	if err != nil {
		return err
	}
	leaf := chain[0]
	oldDER := roleChain(*desired, j.Role)
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, j.leaf.RawSubjectPublicKeyInfo) || !reflect.DeepEqual(leaf.Subject.Names, j.leaf.Subject.Names) {
		return errors.New("renewal changed the key or subject")
	}
	equalDER := func(c *x509.Certificate, der []byte) bool { return bytes.Equal(c.Raw, der) }
	if !slices.EqualFunc(chain[1:], oldDER[1:], equalDER) {
		return errors.New("renewal changed the issuer chain")
	}
	if bytes.Equal(leaf.Raw, j.leaf.Raw) {
		return errNoExtension
	}
	if !reflect.DeepEqual(leaf.Extensions, j.leaf.Extensions) {
		return errors.New("renewal changed certificate extensions")
	}
	if !leaf.NotAfter.After(j.leaf.NotAfter) || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("invalid renewed validity")
	}
	// Verify the direct signature before persisting a candidate that may await other credentials.
	issuer := j.root
	if len(chain) > 1 {
		issuer = chain[1]
	}
	if err = leaf.CheckSignatureFrom(issuer); err != nil {
		return err
	}
	disk, err := readChain(j.path)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(disk, oldDER, equalDER) {
		return errors.New("credential file changed on disk")
	}
	next := *desired
	if j.Role == renewal.Grant {
		next.Grant = der
	} else {
		next.Node.Certificate = der
		next.Node.Leaf = leaf
	}
	var data []byte
	for _, cert := range chain {
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	name, err := atomicfile.Stage(j.path, data)
	if err != nil {
		return err
	}
	replaced, err := atomicfile.Replace(name, j.path)
	if err != nil {
		_ = os.Remove(name)
		if replaced {
			return errors.Join(errCredentialDurability, err)
		}
		return err
	}
	*desired = next
	return nil
}

func (j *renewalJob) finishRenewal(c *config, requested waysplice.LocalCertificates, chain [][]byte, resultErr error) error {
	desired := &c.opts.Auth.Certificates
	if !slices.EqualFunc(roleChain(*desired, j.Role), roleChain(requested, j.Role), bytes.Equal) {
		j.schedule(*desired)
		return nil
	}
	state := "retrying"
	if resultErr == nil {
		resultErr = j.persistCandidate(desired, chain)
		state = "install_failed"
	} else {
		var response *pkihttp.ResponseError
		if errors.As(resultErr, &response) && (response.Code == http.StatusForbidden || response.Code == http.StatusNotFound || response.Code == http.StatusConflict) {
			state = "needs_review"
		}
	}
	if resultErr == nil {
		j.schedule(*desired)
		j.State = "awaiting_authorization"
		c.logger.Printf("renewed %s until %s", j.Role, j.leaf.NotAfter)
		return nil
	}
	j.schedule(*desired)
	if errors.Is(resultErr, errNoExtension) {
		j.NextAttempt = time.Now().Add(time.Hour)
		return nil
	}
	j.State = state
	j.LastError = resultErr.Error()
	delay := min(time.Hour, max(5*time.Second, time.Until(j.leaf.NotAfter)/8))
	j.NextAttempt = time.Now().Add(delay)
	c.logger.Printf("%s renewal failed: %v", j.Role, resultErr)
	return resultErr
}
