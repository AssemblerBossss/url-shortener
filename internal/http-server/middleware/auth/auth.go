package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/render"
	"golang.org/x/exp/slog"

	resp "url-shortener/internal/lib/api/response"
	"url-shortener/internal/lib/jwt"
	"url-shortener/internal/lib/logger/sl"
)

var (
	ErrInvalidToken       = errors.New("invalid token")
	ErrFailedIsAdminCheck = errors.New("failed to check if user is admin")
)

type PermissionProvider interface {
	IsAdmin(ctx context.Context, userID int64) (bool, error)
}

type contextKey int

const (
	uidKey contextKey = iota
	isAdminKey
	errorKey
)

// New verifies bearer tokens and puts the user identity or an error in the request context.
func New(log *slog.Logger, appSecret string, permProvider PermissionProvider) func(http.Handler) http.Handler {
	log = log.With(slog.String("op", "middleware.auth.New"))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeaders := r.Header.Values("Authorization")
			if len(authHeaders) == 0 {
				next.ServeHTTP(w, r)
				return
			}

			claims, err := jwt.Parse(extractBearerToken(authHeaders), appSecret)
			if err != nil {
				log.WarnContext(r.Context(), "invalid bearer token")

				ctx := context.WithValue(r.Context(), errorKey, ErrInvalidToken)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			isAdmin, err := permProvider.IsAdmin(r.Context(), claims.UID)
			if err != nil {
				log.ErrorContext(r.Context(), "failed to check if user is admin", sl.Err(err))

				ctx := context.WithValue(r.Context(), errorKey, ErrFailedIsAdminCheck)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			ctx := context.WithValue(r.Context(), uidKey, claims.UID)
			ctx = context.WithValue(ctx, isAdminKey, isAdmin)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireUser rejects requests without a verified identity. Run it after New.
func RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		authErr, _ := ErrorFromContext(ctx)
		if errors.Is(authErr, ErrFailedIsAdminCheck) {
			render.Status(r, http.StatusServiceUnavailable)
			render.JSON(w, r, resp.Error("authorization service unavailable"))
			return
		}

		if _, ok := UIDFromContext(ctx); !ok || authErr != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			render.Status(r, http.StatusUnauthorized)
			render.JSON(w, r, resp.Error("valid bearer token required"))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func UIDFromContext(ctx context.Context) (int64, bool) {
	uid, ok := ctx.Value(uidKey).(int64)
	return uid, ok
}

func ErrorFromContext(ctx context.Context) (error, bool) {
	err, ok := ctx.Value(errorKey).(error)
	return err, ok
}

func IsAdminFromContext(ctx context.Context) (bool, bool) {
	isAdmin, ok := ctx.Value(isAdminKey).(bool)
	return isAdmin, ok
}

func extractBearerToken(headers []string) string {
	if len(headers) != 1 {
		return ""
	}

	parts := strings.Fields(headers[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}

	return parts[1]
}
