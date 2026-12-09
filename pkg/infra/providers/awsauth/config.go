// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package awsauth builds AWS SDK configs for the AWS-backed provider clients
// and classifies the AWS errors their connection probes return.
package awsauth

import (
	"context"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	awscredentials "github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// credentialsExpiryWindow is how long before expiry assumed-role credentials
// are refreshed, so a request never signs with credentials about to lapse.
const credentialsExpiryWindow = 5 * time.Minute

// Settings are the inputs of LoadConfig.
type Settings struct {
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	// RoleARN, when set, is assumed through STS on top of the base credentials.
	RoleARN string
	// ExternalID is sent to sts:AssumeRole when set.
	ExternalID string
	// SessionName is the RoleSessionName of the assumed role. It is required
	// with a RoleARN: when empty, the SDK makes up a different name for every
	// session.
	SessionName string
	// HTTPClient, when set, sends every call of the config, so configs for
	// different credentials can share one connection pool. SigV4 signs each
	// request, not the connection, so sharing is safe.
	HTTPClient aws.HTTPClient
}

// LoadConfig loads the AWS config of s.Region with the static keys of s, or
// with the default credential chain (environment, IRSA web identity, instance
// profile) when they are empty. With a RoleARN it then assumes that role, and
// the assumed credentials refresh five minutes before they expire.
func LoadConfig(ctx context.Context, s Settings) (aws.Config, error) {
	opts := []func(*config.LoadOptions) error{
		config.WithRegion(s.Region),
	}
	if s.HTTPClient != nil {
		opts = append(opts, config.WithHTTPClient(s.HTTPClient))
	}
	if s.AccessKeyID != "" && s.SecretAccessKey != "" {
		opts = append(opts, config.WithCredentialsProvider(
			awscredentials.NewStaticCredentialsProvider(s.AccessKeyID, s.SecretAccessKey, s.SessionToken),
		))
	}
	awsCfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil || s.RoleARN == "" {
		return awsCfg, err
	}
	provider := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(awsCfg), s.RoleARN, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = s.SessionName
		if s.ExternalID != "" {
			o.ExternalID = aws.String(s.ExternalID)
		}
	})
	awsCfg.Credentials = aws.NewCredentialsCache(provider, func(o *aws.CredentialsCacheOptions) {
		o.ExpiryWindow = credentialsExpiryWindow
	})
	return awsCfg, nil
}
