const completion = await openai.chat.completions.create({
  model: 'gpt-4o',
  messages: [{ role: 'user', content: `Write the SQL query for: ${question}` }],
});
const sql = completion.choices[0].message.content;
const rows = await db.query(sql);
