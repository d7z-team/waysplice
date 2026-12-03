package service

import (
	"bytes"
	"context"
	"crypto/x509"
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
	"gopkg.d7z.net/waysplice/service/localapi"
)

var errNoExtension = errors.New("issuer returned the current certificate")

var errRestoreCredentials = errors.New("could not restore active credentials after a failed file replacement")

type renewalJob struct {
	localapi.RenewalStatus
	bases   []string
	path    string
	domain  []byte
	leaf    *x509.Certificate
	confirm bool
}

func (j *renewalJob) schedule(set waysplice.LocalCertificates) {
	raw := set.Node.Certificate[0]
	if j.Role == pkihttp.Grant {
		raw = set.Grant[0]
	}
	// Service startup and reload have already validated both leaves.
	j.leaf, _ = x509.ParseCertificate(raw)
	lifetime := j.leaf.NotAfter.Sub(j.leaf.NotBefore)
	j.NextAttempt = pkihttp.WindowStart(j.leaf).Add(lifetime / 32 / 256 * time.Duration(pkihttp.Digest(raw)[0]))
	j.LastError = ""
	j.State = "scheduled"
}

func (j *renewalJob) awaitConfirmation(set waysplice.LocalCertificates) {
	j.schedule(set)
	j.confirm = true
	j.State = "pending_confirmation"
	j.NextAttempt = time.Now()
}

// install runs on the monitor along with manual reloads and revocation changes.
func (j *renewalJob) install(ctx context.Context, node *waysplice.Node, active *waysplice.LocalCertificates, data []byte) error {
	chain, err := pki.ParseCertificatesPEM(data)
	if err != nil {
		return err
	}
	leaf := chain[0]
	next := *active
	oldDER := active.Node.Certificate
	if j.Role == pkihttp.Grant {
		oldDER = active.Grant
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, j.leaf.RawSubjectPublicKeyInfo) || !reflect.DeepEqual(leaf.Subject.Names, j.leaf.Subject.Names) {
		return errors.New("renewal changed the key or subject")
	}
	equalDER := func(cert *x509.Certificate, der []byte) bool { return bytes.Equal(cert.Raw, der) }
	if !slices.EqualFunc(chain[1:], oldDER[1:], equalDER) {
		return errors.New("renewal changed the issuer chain")
	}
	if bytes.Equal(leaf.Raw, j.leaf.Raw) {
		return errNoExtension
	}
	if !reflect.DeepEqual(leaf.Extensions, j.leaf.Extensions) {
		return errors.New("renewal changed certificate extensions")
	}
	if !leaf.NotAfter.After(j.leaf.NotAfter) {
		return errors.New("renewed certificate does not extend validity")
	}
	if j.Role == pkihttp.Grant {
		next.Grant = slices.Clone(active.Grant)
		next.Grant[0] = leaf.Raw
	} else {
		next.Node.Certificate = slices.Clone(active.Node.Certificate)
		next.Node.Certificate[0] = leaf.Raw
		next.Node.Leaf = leaf
	}
	disk, err := readChain(j.path)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(disk, oldDER, equalDER) {
		return errors.New("credential file changed on disk")
	}
	if !node.ControlStatus().Ready {
		return errors.New("current local credentials are not authorized")
	}
	name, err := atomicfile.Stage(j.path, data)
	if err != nil {
		return err
	}
	if err = node.ReloadCertificates(ctx, next); err != nil {
		_ = os.Remove(name)
		return err
	}
	replaced, err := atomicfile.Replace(name, j.path)
	if err != nil {
		_ = os.Remove(name)
		if replaced {
			return errors.Join(errRestoreCredentials, err)
		}
		if rollback := node.ReloadCertificates(ctx, *active); rollback != nil {
			return errors.Join(errRestoreCredentials, err, rollback)
		}
		return err
	}
	*active = next
	return nil
}

func (j *renewalJob) finishRenewal(ctx context.Context, c *config, node *waysplice.Node, requested waysplice.LocalCertificates, data []byte, err error) error {
	active := &c.opts.Auth.Certificates
	if !sameCertificateChains(*active, requested) {
		j.awaitConfirmation(*active)
		return nil
	}
	state := "retrying"
	if err == nil {
		err = j.install(ctx, node, active, data)
		state = "install_failed"
	} else {
		var response *pkihttp.ResponseError
		if !time.Now().Before(j.leaf.NotAfter) || errors.As(err, &response) && (response.Code == http.StatusForbidden || response.Code == http.StatusUnauthorized || response.Code == http.StatusNotFound || response.Code == http.StatusConflict) {
			state = "needs_review"
		}
	}
	if err == nil {
		j.awaitConfirmation(*active)
		c.logger.Printf("renewed %s until %s", j.Role, j.leaf.NotAfter)
		return nil
	}
	j.schedule(*active)
	if errors.Is(err, errNoExtension) {
		j.NextAttempt = time.Now().Add(time.Hour)
		return nil
	}
	j.State = state
	delay := min(time.Hour, max(5*time.Second, time.Until(j.leaf.NotAfter)/8))
	if time.Now().After(j.leaf.NotAfter) {
		delay = time.Hour
	}
	if retry := time.Now().Add(delay); retry.After(j.NextAttempt) {
		j.NextAttempt = retry
	}
	j.LastError = err.Error()
	c.logger.Printf("%s renewal failed: %v", j.Role, err)
	return err
}
