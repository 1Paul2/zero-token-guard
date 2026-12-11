import crypto from "node:crypto";

app.post("/webhook/github", async (req, res) => {
  const signature = req.headers["x-hub-signature-256"];
  const expected =
    "sha256=" + crypto.createHmac("sha256", SECRET).update(JSON.stringify(req.body)).digest("hex");
  if (!signature || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
    return res.status(401).json({ error: "bad signature" });
  }
  if (req.headers["x-github-event"] === "push") {
    await onPush(req.body);
  }
  res.json({ received: true });
});
