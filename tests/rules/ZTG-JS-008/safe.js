const path = require("path");

app.get("/reports", (req, res) => {
  const { name } = req.query;
  res.sendFile(path.basename(name), { root: path.join(__dirname, "reports") });
});
