package main

func handle(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT name FROM users WHERE id = '" + id + "'")
	defer rows.Close()
}
