const completion = await openai.chat.completions.create({
  model: 'gpt-4o',
  messages: [{ role: 'user', content: `Which product is this about? ${question}` }],
});
const name = completion.choices[0].message.content;
const rows = await db.query('SELECT * FROM products WHERE name = $1', [name]);
