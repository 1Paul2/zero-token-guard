const express = require("express");
const multer = require("multer");
const app = express();
const storage = multer.diskStorage({
  destination: "data/uploads",
  filename: (req, file, cb) => cb(null, file.originalname),
});
app.post("/upload", multer({ storage }).single("file"), (req, res) => res.sendStatus(201));
