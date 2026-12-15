package handlers

import (
	"authentication/auth"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func RefreshTokenHandler(pool *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, err := r.Cookie("refresh_token")
		if err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		var hashID, userID int

		hashedToken := auth.HashRefreshToken(token.Value)

		txn, err := pool.Begin(r.Context())
		if err != nil {
			http.Error(w, "Database Error", http.StatusInternalServerError)
			return
		}

		defer txn.Rollback(r.Context())

		row := txn.QueryRow(r.Context(), `SELECT id, user_id from refresh_tokens where token_hash = $1 
												AND revoked = FALSE
  												AND expires_at > NOW() FOR UPDATE`, hashedToken)

		err = row.Scan(&hashID, &userID)
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, "refresh token not found", http.StatusBadRequest)
			return
		}

		newAccessToken, err := auth.GenerateJWT(userID)
		if err != nil {
			http.Error(w, "Could not generate access token", http.StatusInternalServerError)
			return
		}

		newRefreshToken, err := auth.GenerateRefreshToken()
		if err != nil {
			http.Error(w, "failed to create new refresh token", http.StatusInsufficientStorage)
			return
		}
		hashedNewRefreshToken := auth.HashRefreshToken(newRefreshToken)
		refreshExpiry := time.Now().Add(time.Hour * 24 * 7)

		_, err = txn.Exec(r.Context(), "UPDATE refresh_tokens SET token_hash = $1, expires_at = $2 WHERE id = $3", hashedNewRefreshToken, refreshExpiry, hashID)

		if err != nil {
			http.Error(w, "failed to rotate refresh token", http.StatusInternalServerError)
			return
		}

		err = txn.Commit(r.Context())
		if err != nil {
			http.Error(w, "Failed to rotate refresh token", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "access_token",
			Value:    newAccessToken,
			Path:     "/",
			HttpOnly: true,
			Secure:   false,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   15 * 60,
		})

		http.SetCookie(w, &http.Cookie{
			Name:     "refresh_token",
			Value:    newRefreshToken,
			Path:     "/auth",
			HttpOnly: true,
			Secure:   false,
			SameSite: http.SameSiteLaxMode,
			Expires:  refreshExpiry,
		})
		w.WriteHeader(http.StatusOK)
	}
}
