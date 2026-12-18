package main

func find(c *gin.Context) {
	query := fmt.Sprintf("SELECT * FROM orders WHERE status = '%s'", c.Query("status"))
	db.Query(query)
}
