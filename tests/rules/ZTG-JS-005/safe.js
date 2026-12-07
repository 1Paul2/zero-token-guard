const https = require("https");
const fs = require("fs");

// rejectUnauthorized: false is not needed with the internal CA
const agent = new https.Agent({ ca: fs.readFileSync("certs/internal-ca.pem") });
