package main

func handle(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.Where("name = '" + r.FormValue("name") + "'").Find(&users)
}
