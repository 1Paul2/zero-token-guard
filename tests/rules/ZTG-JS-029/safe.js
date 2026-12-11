app.post("/webhook", (req, res) => {
  const expected = crypto.createHmac("sha256", KEY).update(req.rawBody).digest();
  const given = Buffer.from(req.headers["x-signature"] || "", "hex");
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    return res.sendStatus(401);
  }
  res.sendStatus(200);
});
