package main

import (
	// "context"
	"authentication/database"
	"authentication/handlers"
	"authentication/middleware"
	"log"
	"net/http"

	"github.com/joho/godotenv"
)

func main() {
	err := godotenv.Load()
	if err != nil {
		log.Fatal("Error loading .env:", err)
	}
	pool, err := database.Connect()
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	http.HandleFunc("/user", handlers.UserHandler(pool))
	http.Handle("/login", handlers.LoginHandler(pool))
	http.Handle(
		"/profile",
		middleware.AuthMiddleware((handlers.ProfileHandler(pool))),
	)
	http.HandleFunc("POST /auth/refresh", handlers.RefreshTokenHandler(pool))
	http.HandleFunc("POST /auth/logout", handlers.LogoutHandler(pool))

	// Start server
	log.Println("Server running on http://localhost:8080")

	err = http.ListenAndServe(":8080", nil)
	if err != nil {
		log.Fatal(err)
	}
}
