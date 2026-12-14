export async function ask(question: string) {
  const answer = await fetch('/api/ask', {
    method: 'POST',
    body: JSON.stringify({ question }),
  });
  return answer.json();
}
