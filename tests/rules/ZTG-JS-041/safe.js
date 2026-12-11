const multer = require("multer");

const images = (req, file, cb) => cb(null, ["image/png", "image/jpeg"].includes(file.mimetype));
const upload = multer({ dest: "data/uploads", fileFilter: images, limits: { fileSize: 1000000 } });
app.post("/upload", upload.single("file"), (req, res) => res.sendStatus(201));
