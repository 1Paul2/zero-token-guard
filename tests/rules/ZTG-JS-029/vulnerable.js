app.post("/webhook", (req, res) => {
  const expected = crypto.createHmac("sha256", KEY).update(req.rawBody).digest("hex");
  if (req.headers["x-signature"] !== expected) return res.sendStatus(401);
  res.sendStatus(200);
});
