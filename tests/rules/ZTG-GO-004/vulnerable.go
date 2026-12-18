package main

func handle(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(filepath.Join("reports", r.URL.Query().Get("name")))
	w.Write(data)
}
