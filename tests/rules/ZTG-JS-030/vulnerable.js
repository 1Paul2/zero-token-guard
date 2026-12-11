const libxmljs = require('libxmljs');

app.post('/import', (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: true });
  res.json({ items: doc.find('//item').length });
});
