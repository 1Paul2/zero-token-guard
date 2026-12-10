app.get('/go', (req, res) => {
  const next = req.query.next;
  if (!PAGES.includes(next)) return res.redirect('/home');
  res.redirect(next);
});
