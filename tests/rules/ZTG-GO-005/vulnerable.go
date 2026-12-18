package main

func handle(w http.ResponseWriter, r *http.Request) {
	answer, _ := http.Get(r.URL.Query().Get("url"))
	defer answer.Body.Close()
}
