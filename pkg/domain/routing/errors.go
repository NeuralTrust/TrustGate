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

package routing

import (
	"errors"
	"fmt"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
)

var (
	ErrInvalidModelRef       = fmt.Errorf("routing: invalid model reference: %w", commonerrors.ErrValidation)
	ErrUnknownPoolAlias      = fmt.Errorf("routing: unknown pool alias: %w", commonerrors.ErrValidation)
	ErrSR1PolicyExhausted    = errors.New("routing: no available smart-routing route at or above the committed rung")
	ErrModelDenied           = errors.New("routing: model denied")
	ErrNoRegistryServesModel = errors.New("routing: no registry serves the requested model")
	ErrNoHealthyRoute        = errors.New("routing: no healthy route left in the pool")
)

// ModelDeniedError is an ErrModelDenied whose Reason is safe to return to the
// API client; Error keeps the routing prefix for logs.
type ModelDeniedError struct {
	Reason string
}

func (e *ModelDeniedError) Error() string { return ErrModelDenied.Error() + ": " + e.Reason }

func (e *ModelDeniedError) Unwrap() error { return ErrModelDenied }

// DenyModel builds a ModelDeniedError from a formatted reason.
func DenyModel(format string, args ...any) error {
	return &ModelDeniedError{Reason: fmt.Sprintf(format, args...)}
}
