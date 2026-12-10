app.get('/search', (req, res) => {
  const pattern = new RegExp(req.query.q);
  res.json(titles.filter((title) => pattern.test(title)));
});
