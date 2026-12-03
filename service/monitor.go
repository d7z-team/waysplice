package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func (c *config) monitor(ctx context.Context, node *waysplice.Node, r *trustPolicy, requests <-chan managementRequest) error {
	client := pkihttp.NewClient(pkihttp.ClientOptions{HostDial: c.hostDialer().DialContext, MeshDial: node.DialCertificateTCP, RootCA: c.opts.Auth.RootCA})
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var jobs []*renewalJob
	auth := &c.opts.Auth
	for _, j := range []*renewalJob{
		{RenewalStatus: localapi.RenewalStatus{Role: pkihttp.Identity}, bases: c.PKI.Renew[pkihttp.Identity], path: c.PKI.Cert, domain: auth.RootCA.Raw},
		{RenewalStatus: localapi.RenewalStatus{Role: pkihttp.Grant}, bases: c.PKI.Renew[pkihttp.Grant], path: c.PKI.Grant, domain: auth.ClusterCA.Raw},
	} {
		if len(j.bases) > 0 {
			j.awaitConfirmation(auth.Certificates)
			jobs = append(jobs, j)
		}
	}
	type renewalResult struct {
		requested waysplice.LocalCertificates
		data      []byte
		url       string
		err       error
		confirm   bool
	}
	renewed := make(chan renewalResult)
	var next *renewalJob
	var wake <-chan time.Time
	for {
		if next == nil && len(jobs) > 0 {
			for _, j := range jobs {
				if next == nil || j.NextAttempt.Before(next.NextAttempt) {
					next = j
				}
			}
			wake = time.After(time.Until(next.NextAttempt))
		}
		select {
		case <-wake:
			wake = nil
			next.Pending = true
			next.NextAttempt = time.Time{}
			job, set, confirming := next, auth.Certificates, next.confirm
			wg.Go(func() {
				targetChain := set.Node.Certificate
				if job.Role == pkihttp.Grant {
					targetChain = set.Grant
				}
				action := "renew"
				if confirming {
					action = "confirm"
				}
				issuer := auth.RootCA.Raw
				if len(targetChain) > 1 {
					issuer = targetChain[1]
				}
				binding := pkihttp.Binding{Action: action, Role: job.Role, Issuer: pkihttp.Digest(issuer), Authority: pkihttp.Digest(job.domain)}
				data, url, err := pkihttp.Exchange(ctx, client, job.bases, binding, set.Node, targetChain)
				select {
				case renewed <- renewalResult{set, data, url, err, confirming}:
				case <-ctx.Done():
				}
			})
		case res := <-renewed:
			next.Pending = false
			next.URL = res.url
			if res.confirm {
				if sameCertificateChains(auth.Certificates, res.requested) {
					next.schedule(auth.Certificates)
					next.confirm = res.err != nil
					if res.err != nil {
						next.State = "confirmation_failed"
						next.LastError = res.err.Error()
						next.NextAttempt = time.Now().Add(time.Minute)
					}
				} else {
					next.awaitConfirmation(auth.Certificates)
				}
			} else if err := next.finishRenewal(ctx, c, node, res.requested, res.data, res.err); errors.Is(err, errRestoreCredentials) {
				return err
			}
			next = nil
		case <-ctx.Done():
			return context.Cause(ctx)
		case req := <-requests:
			var report localapi.Report
			if req.reload {
				report = c.reload(ctx, node, r)
				c.logger.Printf("reload applied=%q unchanged=%q failed=%q restart_required=%q ready=%t", report.Applied, report.Unchanged, report.Failed, report.Restart, node.ControlStatus().Ready)
				for _, j := range jobs {
					if !j.Pending {
						j.awaitConfirmation(auth.Certificates)
					}
				}
				if wake != nil {
					next, wake = nil, nil
				}
			}
			list := r.active.Load()
			report.DeniedPeers = len(list.peers)
			report.DeniedCertificates = len(list.certificates)
			report.CRLs = node.RevocationStatus()
			for _, j := range jobs {
				report.Renewals = append(report.Renewals, j.RenewalStatus)
			}
			req.reply <- report
		}
	}
}
