package main

func handle(w http.ResponseWriter, r *http.Request) {
	answer, _ := http.Get("https://api.example.com/users/" + url.PathEscape(r.URL.Query().Get("id")))
	defer answer.Body.Close()
}
