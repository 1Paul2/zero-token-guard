package main

import (
	"html/template"
	"net/http"
)

var page = template.Must(template.New("page").Parse("<h1>{{.}}</h1>"))

func handle(w http.ResponseWriter, r *http.Request) {
	page.Execute(w, r.URL.Query().Get("name"))
}
