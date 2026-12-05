package service

import (
	"context"
	"crypto"
	"errors"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki/renewal"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func (c *config) monitor(ctx context.Context, node *waysplice.Node, r *trustPolicy, requests <-chan managementRequest) error {
	client := pkihttp.NewClient(pkihttp.ClientOptions{HostDial: c.hostDialer().DialContext, MeshDial: node.DialCertificateTCP, Roots: c.opts.Auth.ServiceRoots})
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var jobs []*renewalJob
	auth := &c.opts.Auth
	for _, j := range []*renewalJob{{RenewalStatus: localapi.RenewalStatus{Role: renewal.Identity}, bases: c.PKI.Renew[renewal.Identity], path: c.PKI.Cert}, {RenewalStatus: localapi.RenewalStatus{Role: renewal.Grant}, bases: c.PKI.Renew[renewal.Grant], path: c.PKI.Grant}} {
		if len(j.bases) > 0 {
			j.root = auth.RootCA
			j.schedule(auth.Certificates)
			jobs = append(jobs, j)
		}
	}
	type result struct {
		job       *renewalJob
		requested waysplice.LocalCertificates
		response  renewal.Response
		url       string
		err       error
	}
	type activationResult struct {
		requested waysplice.LocalCertificates
		err       error
	}
	activated := make(chan activationResult)
	activating, wantActivation := false, false
	activatedSet := auth.Certificates
	results := make(chan result)
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	activation := time.NewTicker(5 * time.Second)
	defer activation.Stop()
	for {
		now := time.Now()
		for _, j := range jobs {
			if j.Pending || now.Before(j.NextAttempt) {
				continue
			}
			j.Pending = true
			job, set := j, auth.Certificates
			chain := roleChain(set, job.Role)
			issuer := job.root.Raw
			if len(chain) > 1 {
				issuer = chain[1]
			}
			wg.Go(func() {
				response, url, err := pkihttp.Renew(ctx, client, job.bases, set.Node.PrivateKey.(crypto.Signer), issuer, chain[0])
				select {
				case results <- result{job, set, response, url, err}:
				case <-ctx.Done():
				}
			})
		}
		if wantActivation && !activating {
			snapshot := auth.Certificates
			activating = true
			wantActivation = false
			wg.Go(func() {
				err := node.ReloadCertificates(ctx, snapshot)
				select {
				case activated <- activationResult{snapshot, err}:
				case <-ctx.Done():
				}
			})
		}
		select {
		case <-timer.C:
		case res := <-results:
			j := res.job
			j.Pending = false
			j.URL = res.url
			if err := j.finishRenewal(c, res.requested, res.response.Chain, res.err); errors.Is(err, errCredentialDurability) {
				return err
			}
			wantActivation = !sameCertificateChains(auth.Certificates, activatedSet)
		case <-activation.C:
			wantActivation = !sameCertificateChains(auth.Certificates, activatedSet)
		case res := <-activated:
			activating = false
			if res.err == nil {
				activatedSet = res.requested
			}
			if !sameCertificateChains(auth.Certificates, res.requested) {
				wantActivation = true
				continue
			}
			for _, j := range jobs {
				if j.State == "awaiting_authorization" {
					if res.err == nil {
						j.State = "scheduled"
						j.LastError = ""
					} else {
						j.LastError = res.err.Error()
					}
				}
			}
		case <-ctx.Done():
			return context.Cause(ctx)
		case req := <-requests:
			var report localapi.Report
			if req.reload {
				report = c.reload(ctx, node, r)
				wantActivation = true
				for _, j := range jobs {
					if !j.Pending {
						j.schedule(auth.Certificates)
					}
				}
				c.logger.Printf("reload applied=%q failed=%q ready=%t", report.Applied, report.Failed, node.ControlStatus().Ready)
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
