app.post("/name", (req, res) => {
  if (!/^\w+(\s\w+)*$/.test(req.body.name)) {
    return res.sendStatus(400);
  }
  res.json(save(req.body.name));
});
