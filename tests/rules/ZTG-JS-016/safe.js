app.get('/search', (req, res) => {
  res.json(titles.filter((title) => title.includes(req.query.q)));
});
