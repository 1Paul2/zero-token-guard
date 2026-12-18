package main

func handle(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(filepath.Join("reports", filepath.Base(r.URL.Query().Get("name"))))
	w.Write(data)
}
