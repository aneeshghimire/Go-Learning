package middleware

import (
	"authentication/auth"
	"context"
	"net/http"
)

type contextKey string

const userIDKey contextKey = "userID"

func ExportUserIDKey(ctx context.Context) (int, bool) {
	userID, ok := ctx.Value(userIDKey).(int)
	return userID, ok
}

func AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		//Extract the access token from the cookie
		cookie, err := r.Cookie("access_token")
		if err != nil {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}

		claims, err := auth.VerifyToken(cookie.Value)

		if err != nil {
			http.Error(w, "Invalid or expired token", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(
			r.Context(),
			userIDKey,
			claims.UserID,
		)

		//Attach the new context to the request
		r = r.WithContext(ctx)

		next.ServeHTTP(w, r)
	})
}
