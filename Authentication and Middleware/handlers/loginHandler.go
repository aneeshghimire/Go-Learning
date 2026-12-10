package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"authentication/auth"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type LoginRequest struct {
	Gmail    string `json:"gmail"`
	Password string `json:"password"`
}

type UserAuth struct {
	ID       int
	Gmail    string
	Password string
}

func LoginHandler(pool *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var loginData LoginRequest
		err := json.NewDecoder(r.Body).Decode(&loginData)
		if err != nil {
			http.Error(w, "Invalid request data", http.StatusBadRequest)
			return
		}

		if loginData.Gmail == "" || loginData.Password == "" {
			http.Error(w, "Email and password required", http.StatusBadRequest)
			return
		}

		result := pool.QueryRow(r.Context(), "SELECT id, gmail, password from users where gmail = $1 ", loginData.Gmail)
		var userAuth UserAuth
		err = result.Scan(&userAuth.ID, &userAuth.Gmail, &userAuth.Password)
		fmt.Println(userAuth.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, "Invalid credentials", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		err = bcrypt.CompareHashAndPassword([]byte(userAuth.Password), []byte(loginData.Password))
		if err != nil {
			http.Error(w, "credentials mismatch", http.StatusUnauthorized)
			return
		}

		// Creating Access token, valid for 15 minutes as defined in jwt.go
		token, err := auth.GenerateJWT(userAuth.ID)
		if err != nil {
			http.Error(w, "couldn't generate access token", http.StatusInternalServerError)
			return
		}

		// Creating Refresh Token, valid for 7 days

		refreshToken, err := auth.GenerateRefreshToken()
		if err != nil {
			http.Error(w, "failed to create refresh token", http.StatusInternalServerError)
			return
		}
		hashedRefreshToken := auth.HashRefreshToken(refreshToken)
		expiresAt := time.Now().Add(time.Hour * 24 * 7)
		_, err = pool.Exec(r.Context(), "Insert into refresh_tokens(user_id, token_hash, expires_at) values ($1,$2,$3)", userAuth.ID, hashedRefreshToken, expiresAt)
		if err != nil {
			http.Error(w, "couldn't store refresh token", http.StatusInternalServerError)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     "access_token",
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			Secure:   false,
			SameSite: http.SameSiteLaxMode,
		})
		http.SetCookie(w, &http.Cookie{
			Name:     "refresh_token",
			Value:    refreshToken,
			Path:     "/auth/refresh",
			HttpOnly: true,
			Secure:   false,
			SameSite: http.SameSiteLaxMode,
			Expires:  expiresAt,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"message": "logged in successfully",
		})
	}
}
