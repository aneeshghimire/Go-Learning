package handlers

import (
	// "encoding/json"
	"authentication/database"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func UserHandler(pool *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			fmt.Print("Fetching Users....")
			users, err := database.FetchUsers(pool)
			if err != nil {
				http.Error(w, "Failed to fetch users", http.StatusInternalServerError)
			}

			w.Header().Set("content-type", "application/json")

			json.NewEncoder(w).Encode(users)

		case http.MethodPost:
			var user database.User
			err := json.NewDecoder(r.Body).Decode(&user)

			if err != nil {
				http.Error(w, "Couldn't Extract Data", http.StatusBadRequest)
				return
			}

			err = user.Validate()
			if err != nil {
				http.Error(w, fmt.Sprintf("Validation error: %s", err), http.StatusBadRequest)
				return
			}
			password := user.Password
			hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			result, err := pool.Exec(r.Context(),
				"INSERT INTO users(name, gender, age, gmail, password) VALUES ($1,$2,$3,$4, $5)", user.Name, user.Gender, user.Age, user.Gmail, hashedPassword)

			if err != nil {
				http.Error(w, "Failed to create user", http.StatusInternalServerError)
				return
			}

			w.Header().Set("content-type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"message":       "Record added Successfully",
				"rows_affected": result.RowsAffected(),
			})
		}

	}
}
