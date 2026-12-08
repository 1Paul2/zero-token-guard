const path = require("path");

app.get("/reports", (req, res) => {
  const { name } = req.query;
  res.sendFile(path.join(__dirname, "reports", name));
});
