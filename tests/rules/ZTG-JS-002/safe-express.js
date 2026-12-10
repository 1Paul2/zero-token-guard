app.get("/hi", (req, res) => {
  res.send(`<h1>Hi ${escapeHtml(req.query.name)}</h1>`);
});
$.getJSON("/comments/1", (comment) => $("#comment").text(comment.text));
