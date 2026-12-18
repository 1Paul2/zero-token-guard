package main

func find(c *gin.Context) {
	db.Query("SELECT * FROM orders WHERE status = ?", c.Query("status"))
}
