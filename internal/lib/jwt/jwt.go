package jwt

import (
	"errors"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	UID int64 `json:"uid"`
	jwtlib.RegisteredClaims
}

func Parse(tokenStr, appSecret string) (*Claims, error) {
	if appSecret == "" {
		return nil, errors.New("empty app secret")
	}

	claims := &Claims{}
	_, err := jwtlib.ParseWithClaims(
		tokenStr,
		claims,
		func(_ *jwtlib.Token) (any, error) {
			return []byte(appSecret), nil
		},
		jwtlib.WithValidMethods([]string{jwtlib.SigningMethodHS256.Alg()}),
		jwtlib.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	if claims.UID <= 0 {
		return nil, errors.New("invalid uid")
	}

	return claims, nil
}
