function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object') merge(target[key], source[key]);
    else target[key] = source[key];
  }
}

app.post('/settings', (req, res) => {
  merge(settings, req.body);
  res.end();
});
