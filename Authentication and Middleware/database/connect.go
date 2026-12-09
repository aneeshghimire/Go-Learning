package database

import (
	"context"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
)

func Connect() (*pgxpool.Pool, error) {
	connString := os.Getenv("DATABASE_URL")
	pool, err := pgxpool.New(context.Background(), connString)

	if err != nil {
		return nil, fmt.Errorf("Error Occured: %w\n", err)
	}

	err = pool.Ping(context.Background())
	if err != nil {
		return nil, fmt.Errorf("Database connection failed: %w\n", err)
	}

	fmt.Println("Successfully connected to Supabase!\n")

	return pool, nil
}
