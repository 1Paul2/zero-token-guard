app.post("/webhook/github", async (req, res) => {
  const event = req.headers["x-github-event"];
  if (event === "push") {
    await onPush(req.body);
  }
  res.json({ received: true });
});
