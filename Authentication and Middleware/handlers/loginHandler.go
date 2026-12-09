package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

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

		token, err := auth.GenerateJWT(userAuth.ID)
		if err != nil {
			http.Error(w, "couldn't generate error", http.StatusInternalServerError)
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"message": "logged in successfully",
		})
	}
}
