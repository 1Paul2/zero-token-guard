app.post("/webhooks/github", async (req, res) => {
  const payload = req.body;
  if (payload.action === "published") {
    await deploy(payload.release.tag_name);
  }
  res.sendStatus(204);
});
