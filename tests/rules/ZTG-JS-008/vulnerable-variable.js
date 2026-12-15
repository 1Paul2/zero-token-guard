const fs = require("fs");
const path = require("path");

app.get("/file", (req, res) => {
  const { name } = req.query;
  const full = path.join(FOLDER, name);
  res.send(fs.readFileSync(full));
});
