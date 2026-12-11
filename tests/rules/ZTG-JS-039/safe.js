const crypto = require("crypto");
const express = require("express");
const multer = require("multer");
const app = express();
const storage = multer.diskStorage({
  destination: "private/uploads",
  filename: (req, file, cb) => cb(null, crypto.randomUUID()),
});
const images = (req, file, cb) => cb(null, ["image/png", "image/jpeg"].includes(file.mimetype));
const upload = multer({ storage, fileFilter: images, limits: { fileSize: 1000000 } });
app.post("/upload", upload.single("file"), (req, res) => res.sendStatus(201));
