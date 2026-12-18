export async function ask(question: string) {
  const answer = await fetch('https://api.openai.com/v1/responses', {
    method: 'POST',
    headers: { Authorization: `Bearer ${import.meta.env.VITE_OPENAI_API_KEY}` },
    body: JSON.stringify({ model: 'gpt-5', input: question }),
  });
  return answer.json();
}
