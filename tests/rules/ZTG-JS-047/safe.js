app.post("/webhooks/github", async (req, res) => {
  const expected = crypto.createHmac("sha256", WEBHOOK_SECRET).update(req.rawBody).digest();
  const given = Buffer.from(req.get("X-Hub-Signature-256").slice(7), "hex");
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    return res.sendStatus(401);
  }
  const payload = req.body;
  if (payload.action === "published") {
    await deploy(payload.release.tag_name);
  }
  res.sendStatus(204);
});
