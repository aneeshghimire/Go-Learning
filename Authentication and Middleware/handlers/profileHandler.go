package handlers

import (
	"authentication/database"
	"authentication/middleware"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func ProfileHandler(pool *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var user database.User
		// This is needed if authorization is needed to check is someone is trying to access other's profile

		// urlUserID, err := strconv.Atoi(r.URL.Query().Get("id"))
		// if err != nil {
		// 	http.Error(w, "Invalid ID", http.StatusBadRequest)
		// 	return
		// }
		userID, ok := middleware.ExportUserIDKey(r.Context())
		if !ok {
			http.Error(w, "User ID not found", http.StatusInternalServerError)
			return
		}
		// Authorization above continue
		// if urlUserID != userID {
		// 	http.Error(w, "not authorized to access this user's profile", http.StatusForbidden)
		// 	return
		// }

		result := pool.QueryRow(r.Context(), "SELECT name, gender, age, gmail from users where id = $1", userID)
		err := result.Scan(&user.Name, &user.Gender, &user.Age, &user.Gmail)
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, "no user found", http.StatusBadRequest)
		}

		json.NewEncoder(w).Encode(map[string]interface{}{
			"message": "Welcome to your profile",
			"user": map[string]interface{}{
				"id":     userID,
				"name":   user.Name,
				"gender": user.Gender,
				"gmail":  user.Gmail,
			},
		})
	}
}
