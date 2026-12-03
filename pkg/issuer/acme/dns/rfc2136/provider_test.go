/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package rfc2136

import (
	"encoding/json"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	whapi "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
)

func TestBuildDNSProviderTSIGSecretRefs(t *testing.T) {
	const (
		ns         = "cert-manager"
		secretName = "dns-rfc2136-tsig"
	)

	secretRef := func(name, key string) cmmeta.SecretKeySelector {
		return cmmeta.SecretKeySelector{
			Name: name,
			Key:  key,
		}
	}
	ptr := func(sks cmmeta.SecretKeySelector) *cmmeta.SecretKeySelector {
		return &sks
	}

	tsigSecret := &corev1.Secret{
		Namespace: ns,
		Name:      secretName,
		Data: map[string][]byte{
			"secret_name":      []byte("tsig.example.com."),
			"secret_algorithm": []byte("hmacsha256"),
			"secret_value":     []byte("c2VjcmV0dmFsdWU="),
		},
	}

	tests := []struct {
		name       string
		secrets    []*corev1.Secret
		cfg        cmacme.ACMEIssuerDNS01ProviderRFC2136
		wantName   string
		wantAlg    string
		wantSecret string
		wantErr    string
	}{
		{
			name:    "key name, algorithm and secret from Secrets",
			secrets: []*corev1.Secret{tsigSecret},
			cfg: cmacme.ACMEIssuerDNS01ProviderRFC2136{
				Nameserver:          "10.11.12.13",
				TSIGSecret:          secretRef(secretName, "secret_value"),
				TSIGKeyNameSecret:   ptr(secretRef(secretName, "secret_name")),
				TSIGAlgorithmSecret: ptr(secretRef(secretName, "secret_algorithm")),
			},
			wantName:   "tsig.example.com.",
			wantAlg:    dns.HmacSHA256,
			wantSecret: "c2VjcmV0dmFsdWU=",
		},
		{
			name:    "key name from Secret and algorithm from the plain field",
			secrets: []*corev1.Secret{tsigSecret},
			cfg: cmacme.ACMEIssuerDNS01ProviderRFC2136{
				Nameserver:        "10.11.12.13",
				TSIGAlgorithm:     "HMACSHA1",
				TSIGSecret:        secretRef(secretName, "secret_value"),
				TSIGKeyNameSecret: ptr(secretRef(secretName, "secret_name")),
			},
			wantName:   "tsig.example.com.",
			wantAlg:    dns.HmacSHA1,
			wantSecret: "c2VjcmV0dmFsdWU=",
		},
		{
			name:    "plain key name and algorithm",
			secrets: []*corev1.Secret{tsigSecret},
			cfg: cmacme.ACMEIssuerDNS01ProviderRFC2136{
				Nameserver:    "10.11.12.13",
				TSIGKeyName:   "plain.example.com.",
				TSIGAlgorithm: "HMACSHA512",
				TSIGSecret:    secretRef(secretName, "secret_value"),
			},
			wantName:   "plain.example.com.",
			wantAlg:    dns.HmacSHA512,
			wantSecret: "c2VjcmV0dmFsdWU=",
		},
		{
			name:    "missing Secret",
			secrets: []*corev1.Secret{tsigSecret},
			cfg: cmacme.ACMEIssuerDNS01ProviderRFC2136{
				Nameserver:        "10.11.12.13",
				TSIGSecret:        secretRef(secretName, "secret_value"),
				TSIGKeyNameSecret: ptr(secretRef("missing", "secret_name")),
			},
			wantErr: `secret "missing" not found`,
		},
		{
			name:    "missing data key",
			secrets: []*corev1.Secret{tsigSecret},
			cfg: cmacme.ACMEIssuerDNS01ProviderRFC2136{
				Nameserver:        "10.11.12.13",
				TSIGSecret:        secretRef(secretName, "secret_value"),
				TSIGKeyNameSecret: ptr(secretRef(secretName, "no-such-key")),
			},
			wantErr: `data entry with key "no-such-key" not found in secret`,
		},
		{
			name: "unsupported algorithm in Secret",
			secrets: []*corev1.Secret{{
				Namespace: ns,
				Name:      secretName,
				Data: map[string][]byte{
					"secret_name":      []byte("tsig.example.com."),
					"secret_algorithm": []byte("HAMMOCK"),
					"secret_value":     []byte("c2VjcmV0dmFsdWU="),
				},
			}},
			cfg: cmacme.ACMEIssuerDNS01ProviderRFC2136{
				Nameserver:          "10.11.12.13",
				TSIGSecret:          secretRef(secretName, "secret_value"),
				TSIGKeyNameSecret:   ptr(secretRef(secretName, "secret_name")),
				TSIGAlgorithmSecret: ptr(secretRef(secretName, "secret_algorithm")),
			},
			wantErr: "is not supported",
		},
		{
			name:    "empty name in a Secret reference",
			secrets: []*corev1.Secret{tsigSecret},
			cfg: cmacme.ACMEIssuerDNS01ProviderRFC2136{
				Nameserver: "10.11.12.13",
				TSIGSecret: secretRef(secretName, "secret_value"),
				TSIGKeyNameSecret: &cmmeta.SecretKeySelector{
					Key: "secret_name",
				},
			},
			wantErr: "secret name must be specified",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
			for _, secret := range tt.secrets {
				require.NoError(t, indexer.Add(secret))
			}
			solver := &Solver{secretLister: corelisters.NewSecretLister(indexer)}

			raw, err := json.Marshal(tt.cfg)
			require.NoError(t, err)

			got, err := solver.buildDNSProvider(&whapi.ChallengeRequest{
				ResourceNamespace: ns,
				Config:            &apiextensionsv1.JSON{Raw: raw},
			})
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantName, got.tsigKeyName)
			assert.Equal(t, tt.wantAlg, got.tsigAlgorithm)
			assert.Equal(t, tt.wantSecret, got.tsigSecret)
		})
	}
}
