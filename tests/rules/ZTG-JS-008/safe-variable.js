const fs = require("fs");
const path = require("path");

app.get("/file", (req, res) => {
  const { name } = req.query;
  const full = path.resolve(FOLDER, name);
  if (!full.startsWith(FOLDER + path.sep)) return res.sendStatus(400);
  res.send(fs.readFileSync(full));
});
