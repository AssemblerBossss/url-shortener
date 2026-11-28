package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"url-shortener/internal/http-server/middleware/auth"
	"url-shortener/internal/lib/logger/handlers/slogdiscard"
)

type permissionProviderFunc func(context.Context, int64) (bool, error)

func (f permissionProviderFunc) IsAdmin(ctx context.Context, uid int64) (bool, error) {
	return f(ctx, uid)
}

func TestRequireUser(t *testing.T) {
	const secret = "test-app-secret"
	const userID int64 = 42
	now := time.Now()
	validClaims := jwtlib.MapClaims{"uid": userID, "exp": now.Add(time.Hour).Unix()}
	validToken := signToken(t, jwtlib.SigningMethodHS256, secret, validClaims)
	expiredToken := signToken(t, jwtlib.SigningMethodHS256, secret, jwtlib.MapClaims{"uid": userID, "exp": now.Add(-time.Hour).Unix()})
	noExpiration := signToken(t, jwtlib.SigningMethodHS256, secret, jwtlib.MapClaims{"uid": userID})
	wrongKey := signToken(t, jwtlib.SigningMethodHS256, "different-secret", validClaims)
	wrongAlgorithm := signToken(t, jwtlib.SigningMethodHS384, secret, validClaims)

	cases := []struct {
		name        string
		headers     []string
		status      int
		checkCalled bool
		isAdmin     bool
		checkErr    error
	}{
		{name: "missing header", status: http.StatusUnauthorized},
		{name: "malformed header", headers: []string{"prefix Bearer " + validToken}, status: http.StatusUnauthorized},
		{name: "duplicate headers", headers: []string{"Bearer " + validToken, "Bearer " + validToken}, status: http.StatusUnauthorized},
		{name: "expired token", headers: []string{"Bearer " + expiredToken}, status: http.StatusUnauthorized},
		{name: "missing expiry", headers: []string{"Bearer " + noExpiration}, status: http.StatusUnauthorized},
		{name: "wrong secret", headers: []string{"Bearer " + wrongKey}, status: http.StatusUnauthorized},
		{name: "wrong algorithm", headers: []string{"Bearer " + wrongAlgorithm}, status: http.StatusUnauthorized},
		{name: "regular user", headers: []string{"bearer " + validToken}, status: http.StatusNoContent, checkCalled: true},
		{name: "admin", headers: []string{"Bearer " + validToken}, status: http.StatusNoContent, checkCalled: true, isAdmin: true},
		{name: "SSO error", headers: []string{"Bearer " + validToken}, status: http.StatusServiceUnavailable, checkCalled: true, checkErr: errors.New("SSO unavailable")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkCalled := false
			provider := permissionProviderFunc(func(_ context.Context, uid int64) (bool, error) {
				checkCalled = true
				require.Equal(t, userID, uid)
				return tc.isAdmin, tc.checkErr
			})
			handler := auth.New(slogdiscard.NewDiscardLogger(), secret, provider)(
				auth.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					uid, ok := auth.UIDFromContext(r.Context())
					require.True(t, ok)
					require.Equal(t, userID, uid)
					isAdmin, ok := auth.IsAdminFromContext(r.Context())
					require.True(t, ok)
					require.Equal(t, tc.isAdmin, isAdmin)
					w.WriteHeader(http.StatusNoContent)
				})),
			)
			req := httptest.NewRequest(http.MethodPost, "/url", nil)
			for _, header := range tc.headers {
				req.Header.Add("Authorization", header)
			}

			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			require.Equal(t, tc.status, w.Code)
			require.Equal(t, tc.checkCalled, checkCalled)
			if tc.status == http.StatusUnauthorized {
				require.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

func signToken(t *testing.T, method jwtlib.SigningMethod, secret string, claims jwtlib.Claims) string {
	t.Helper()
	token, err := jwtlib.NewWithClaims(method, claims).SignedString([]byte(secret))
	require.NoError(t, err)
	return token
}
