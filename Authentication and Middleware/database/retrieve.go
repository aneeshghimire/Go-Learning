package database

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

type User struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Gender   string `json:"gender"`
	Age      int    `json:"age"`
	Gmail    string `json:"gmail"`
	Password string `json:"password"`
}

var gmailRegex = regexp.MustCompile(
	`^[a-zA-Z0-9.]+@gmail\.com$`,
)

func (u User) Validate() error {
	// Name validation
	name := strings.TrimSpace(u.Name)
	if name == "" {
		return errors.New("name field empty.")
	}
	if len(name) < 3 {
		return errors.New("name's length less than 3 lettters.")
	}

	// Password validation
	if u.Password == "" {
		return errors.New("password is missing")
	}

	if len(u.Password) < 6 {
		return errors.New("password must be greater than 6 characters")
	}
	// Age validation
	if u.Age <= 0 || u.Age >= 100 {
		return errors.New("inappropriate age range")
	}

	// Gender Validation
	gender := strings.ToLower(strings.TrimSpace(u.Gender))

	genderList := []string{"m", "f", "male", "female", "others"}

	validGender := slices.Contains(genderList, gender)
	if !validGender {
		return errors.New("invalid gender")
	}

	// Gmail Validation

	gmail := strings.TrimSpace(u.Gmail)
	if gmail == "" {
		return errors.New("gmail is empty")
	}

	// this below comparison returns true if gmail is matched with regex, else false
	if !gmailRegex.MatchString(u.Gmail) {
		return errors.New("invalid gmail")
	}

	return nil

}

func FetchUsers(pool *pgxpool.Pool) ([]User, error) {
	var users = make([]User, 0)
	rows, err := pool.Query(context.Background(), "SELECT * from users;")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var user User
		err := rows.Scan(
			&user.ID, &user.Name, &user.Gender, &user.Age, &user.Gmail, &user.Password)

		if err != nil {
			return nil, err
		}

		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return users, nil
}
