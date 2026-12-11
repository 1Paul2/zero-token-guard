const multer = require("multer");

const upload = multer({ dest: "data/uploads" });
app.post("/upload", upload.single("file"), (req, res) => res.sendStatus(201));
