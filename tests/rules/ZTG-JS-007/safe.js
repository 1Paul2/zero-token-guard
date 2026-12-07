app.get("/orders/:id", async (req, res) => {
  try {
    res.json(await loadOrder(req.params.id));
  } catch (err) {
    const errorId = crypto.randomUUID();
    logger.error({ errorId, stack: err.stack });
    res.status(500).json({ error: "internal error", id: errorId });
  }
});
