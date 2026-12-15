package handlers

import (
	"authentication/auth"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
)

func LogoutHandler(pool *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {

		token, err := r.Cookie("refresh_token")
		if err != nil {
			http.Error(w, "No refresh token found", http.StatusUnauthorized)
			return
		}

		hashedToken := auth.HashRefreshToken(token.Value)

		_, err = pool.Exec(
			r.Context(),
			`UPDATE refresh_tokens
             SET revoked = TRUE
             WHERE token_hash = $1
               AND revoked = FALSE`,
			hashedToken,
		)

		if err != nil {
			http.Error(w, "Failed to logout", http.StatusInternalServerError)
			return
		}

		// Delete access token cookie
		http.SetCookie(w, &http.Cookie{
			Name:     "access_token",
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   false,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})

		// Delete refresh token cookie
		http.SetCookie(w, &http.Cookie{
			Name:     "refresh_token",
			Value:    "",
			Path:     "/auth",
			HttpOnly: true,
			Secure:   false,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})

		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"message": "Logged out Successfully",
		})
	}
}
