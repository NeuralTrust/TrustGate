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

package httpio

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"

	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"

	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/domain/secretref"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/gofiber/fiber/v2"
)

// ErrorBody is the JSON shape emitted on every error response. Handlers
// MUST go through MapDomainError so the wire format stays consistent.
type ErrorBody struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
	// Code is the stable trustgate_* code of a proxy error (pkg/domain/errcode).
	// The admin and control APIs leave it empty, so it is omitted there.
	Code string `json:"code,omitempty"`
}

// BedrockErrorBody is the error body of a native Amazon Bedrock Runtime route.
// The gateway merges __type and message into its own error object, so the
// fields of ErrorBody stay readable beside them, and the x-amzn-ErrorType header
// carries the same exception name for an AWS SDK.
type BedrockErrorBody struct {
	Type    string `json:"__type" example:"AccessDeniedException"`
	Message string `json:"message"`
}

// WriteBedrockError answers a native Amazon Bedrock Runtime route with the AWS
// envelope: the gateway's error body with __type and message merged in, and the
// x-amzn-ErrorType header an AWS SDK classifies the exception by.
func WriteBedrockError(c *fiber.Ctx, status int, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		raw = nil
	}
	headers, out := adapter.BedrockErrorEnvelope(status, raw)
	for name, values := range headers {
		for _, v := range values {
			c.Set(name, v)
		}
	}
	return c.Status(status).Send(out)
}

// NotFoundBody returns the canonical client-safe not-found response body.
func NotFoundBody() ErrorBody {
	return ErrorBody{Error: "not_found", Message: msgNotFound}
}

const (
	msgNotFound                = "No resource matched this request. Check the id in the URL and that it exists for this gateway or tenant."
	msgInternal                = "An unexpected error occurred. Retry the request; if it keeps failing, contact support and include the X-Request-ID response header."
	msgValidationHint          = "Check the request body fields against the Admin API schema and retry."
	msgConflictHint            = "Fetch the current resource, resolve the conflict, and retry."
	msgAlreadyExistsHint       = "Use a different unique name or slug, or update the existing resource instead of creating a new one."
	msgHasDependentsHint       = "Remove or reassign dependent resources first, then retry the delete."
	msgInvalidConfigHint       = "Check the configuration fields and types against the Admin API docs and retry."
	msgResultTooLargeHint      = "Narrow the query with filters or pagination (smaller page size) and retry."
	msgStaleStoreRequest       = "This request is for an MCP server that was deleted. Deny it and ask the requester to request access again."
	msgOwnedKeyHint            = "This key belongs to a user and only its owner can change it. Delete it to revoke it."
	msgApplicationKeyHint      = "Budgets and owner groups apply only to personal keys. Cap an application key with a token_rate_limiter policy instead."
	msgPersonalKeyHint         = "The owner already holds a key on this gateway for this group, or a personal key when no group is named. Rotate or revoke it instead."
	msgGroupKeyOnlyHint        = "Only a group key has a group name to change. This is the owner's personal key, which belongs to no group."
	msgUpstreamUnavailableHint = "Check the registry's endpoint and credentials, then retry."
)

// MapDomainError translates an application/domain error into the matching
// HTTP status code and a stable error code string. Entity-specific
// sentinels add their cases here as their `<entity>-a` slices land.
//
// Unknown errors collapse to 500 + "internal_error" — callers should
// have already logged the underlying error with the request context.
func MapDomainError(err error) (int, ErrorBody) {
	switch {
	case err == nil:
		return fiber.StatusOK, ErrorBody{}
	case errors.Is(err, ErrInvalidUUIDParam):
		return fiber.StatusBadRequest, ErrorBody{Error: "invalid_uuid", Message: publicMessage(err, "")}
	case errors.Is(err, ErrInvalidQuery):
		return fiber.StatusBadRequest, ErrorBody{Error: "invalid_query", Message: publicMessage(err, "")}
	case errors.Is(err, ErrInvalidBody):
		return fiber.StatusBadRequest, ErrorBody{Error: "invalid_body", Message: publicMessage(err, "")}
	case errors.Is(err, ErrInvalidPage), errors.Is(err, ErrInvalidSize):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "invalid_pagination", Message: publicMessage(err, "")}
	case errors.Is(err, ErrInvalidSort):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "invalid_sort", Message: publicMessage(err, "")}
	case errors.Is(err, ErrInvalidFilter):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "invalid_filter", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrMissingScope):
		return fiber.StatusForbidden, ErrorBody{Error: "missing_scope", Message: publicMessage(err, "")}
	case errors.Is(err, commonerrors.ErrForbidden):
		return fiber.StatusForbidden, ErrorBody{Error: "forbidden", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrInvalidReference):
		return fiber.StatusBadRequest, ErrorBody{Error: "invalid_secret_reference", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrReferencesNotSupported):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "secret_references_not_supported", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrUnknownStore):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "unknown_secret_store", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrPathNotAllowed):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "secret_path_not_allowed", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrDestinationNotAllowed):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "secret_destination_not_allowed", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrDataPlaneTooOld), errors.Is(err, consumerdomain.ErrDataPlaneTooOld):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "data_plane_too_old", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrTestRunsOnDataPlane), errors.Is(err, policydomain.ErrTestRunsOnDataPlane):
		return fiber.StatusConflict, ErrorBody{Error: "test_runs_on_data_plane", Message: publicMessage(err, "")}
	case errors.Is(err, registrydomain.ErrSecretUnavailable):
		return fiber.StatusServiceUnavailable, ErrorBody{Error: "secret_unavailable", Message: publicMessage(err, "")}
	case errors.Is(err, secretref.ErrStoreUnverified):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "secret_store_unverified", Message: publicMessage(err, "")}
	case errors.Is(err, commonerrors.ErrNotFound):
		body := NotFoundBody()
		body.Message = notFoundMessage(err)
		return fiber.StatusNotFound, body
	case errors.Is(err, authdomain.ErrOwnedKeyExists):
		return fiber.StatusConflict, ErrorBody{Error: "already_exists", Message: publicMessage(err, msgPersonalKeyHint)}
	case errors.Is(err, commonerrors.ErrAlreadyExists):
		return fiber.StatusConflict, ErrorBody{Error: "already_exists", Message: publicMessage(err, msgAlreadyExistsHint)}
	case errors.Is(err, commonerrors.ErrHasDependents):
		return fiber.StatusConflict, ErrorBody{Error: "has_dependents", Message: publicMessage(err, msgHasDependentsHint)}
	case errors.Is(err, installationdomain.ErrStaleRequest):
		return fiber.StatusConflict, ErrorBody{Error: "stale_request", Message: msgStaleStoreRequest}
	case errors.Is(err, commonerrors.ErrConflict):
		return fiber.StatusConflict, ErrorBody{Error: "conflict", Message: publicMessage(err, msgConflictHint)}
	case errors.Is(err, authdomain.ErrOwnedKey):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "owned_key", Message: publicMessage(err, msgOwnedKeyHint)}
	case errors.Is(err, authdomain.ErrApplicationKey):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "application_key", Message: publicMessage(err, msgApplicationKeyHint)}
	case errors.Is(err, authdomain.ErrPersonalKey):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "personal_key", Message: publicMessage(err, msgGroupKeyOnlyHint)}
	case errors.Is(err, commonerrors.ErrValidation):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "validation_failed", Message: publicMessage(err, msgValidationHint)}
	case errors.Is(err, commonerrors.ErrInvalidConfig):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "invalid_config", Message: publicMessage(err, msgInvalidConfigHint)}
	case errors.Is(err, appstore.ErrConfigInvalid):
		// Install config errors name the variable and the rule. They do not
		// include the supplied value, so a secret passed inline cannot leak.
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "invalid_install_config", Message: publicMessage(err, "")}
	case errors.Is(err, commonerrors.ErrResultTooLarge):
		return fiber.StatusUnprocessableEntity, ErrorBody{Error: "result_too_large", Message: publicMessage(err, msgResultTooLargeHint)}
	case errors.Is(err, commonerrors.ErrUpstreamUnavailable):
		return fiber.StatusBadGateway, ErrorBody{Error: "upstream_unavailable", Message: publicMessage(err, msgUpstreamUnavailableHint)}
	default:
		return fiber.StatusInternalServerError, ErrorBody{Error: "internal_error", Message: msgInternal}
	}
}

// publicMessage builds a client-facing message from err, optionally appending
// a how-to-fix hint. Bare sentinel text is replaced by the hint alone so the
// wire response stays actionable. Secrets and upstream payloads must never be
// placed in err strings that reach this helper.
func publicMessage(err error, hint string) string {
	msg := strings.TrimSpace(err.Error())
	if isBareSentinel(msg) {
		if hint != "" {
			return hint
		}
		return msg
	}
	if hint == "" || strings.Contains(msg, hint) {
		return msg
	}
	return msg + ". " + hint
}

func isBareSentinel(msg string) bool {
	switch msg {
	case commonerrors.ErrNotFound.Error(),
		commonerrors.ErrAlreadyExists.Error(),
		commonerrors.ErrConflict.Error(),
		commonerrors.ErrHasDependents.Error(),
		commonerrors.ErrValidation.Error(),
		commonerrors.ErrInvalidConfig.Error(),
		commonerrors.ErrResultTooLarge.Error(),
		commonerrors.ErrUpstreamUnavailable.Error():
		return true
	default:
		return false
	}
}

func notFoundMessage(err error) string {
	msg := strings.TrimSpace(err.Error())
	suffix := ": " + commonerrors.ErrNotFound.Error()
	entity, ok := strings.CutSuffix(msg, suffix)
	if !ok || !isPublicNotFoundEntity(entity) {
		return msgNotFound
	}
	return fmt.Sprintf("No %s matched this request. Check the id in the URL and that it exists for this gateway or tenant.", entity)
}

func isPublicNotFoundEntity(entity string) bool {
	switch entity {
	case "auth", "consumer", "gateway", "policy", "registry", "role":
		return true
	default:
		return false
	}
}

// WriteError is a convenience wrapper around MapDomainError + JSON write.
// Every error funnelled through here is logged at Error level with the caller
// site and a stack trace, so a failing endpoint always leaves a trace even when
// the wire response collapses to a generic code (e.g. 500 "internal_error").
func WriteError(c *fiber.Ctx, err error) error {
	status, body := MapDomainError(err)
	if err != nil {
		logError(c, status, err)
		c.Locals(errorCodeKey, body.Error)
	}
	return c.Status(status).JSON(body)
}

const errorCodeKey = "trustgate.httpio.error_code"

// ErrorCode returns the stable error code WriteError answered the request with,
// or "" when the request did not fail through WriteError.
func ErrorCode(c *fiber.Ctx) string {
	code, _ := c.Locals(errorCodeKey).(string)
	return code
}

// stackSkip drops the runtime.Callers, logError and WriteError frames so the
// reported origin starts at the handler that called WriteError.
const stackSkip = 3

// stackDepth caps how many frames we walk when building the trace.
const stackDepth = 16

func logError(c *fiber.Ctx, status int, err error) {
	caller, stack := captureStack()
	slog.Default().LogAttrs(c.UserContext(), slog.LevelError, "request failed",
		slog.String("error", err.Error()),
		slog.Int("status", status),
		slog.String("method", c.Method()),
		slog.String("path", c.Path()),
		slog.String("request_id", c.Get(fiber.HeaderXRequestID)),
		slog.String("caller", caller),
		slog.String("stack", stack),
	)
}

// captureStack returns the immediate caller ("file:line") and a multi-frame
// trace of the application call path that reached WriteError. Frames inside the
// fiber framework and the Go runtime are trimmed to keep the trace readable.
func captureStack() (caller string, stack string) {
	pcs := make([]uintptr, stackDepth)
	n := runtime.Callers(stackSkip, pcs)
	if n == 0 {
		return "", ""
	}
	frames := runtime.CallersFrames(pcs[:n])
	var sb strings.Builder
	for {
		frame, more := frames.Next()
		if frame.Function == "" {
			break
		}
		if strings.Contains(frame.Function, "gofiber/fiber") {
			break
		}
		if caller == "" {
			caller = fmt.Sprintf("%s:%d", frame.File, frame.Line)
		}
		fmt.Fprintf(&sb, "%s\n\t%s:%d\n", frame.Function, frame.File, frame.Line)
		if !more {
			break
		}
	}
	return caller, strings.TrimRight(sb.String(), "\n")
}
