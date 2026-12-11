import { NextRequest } from 'next/server';

export async function GET(request: NextRequest) {
  const id = Number(request.nextUrl.searchParams.get('id'));
  const answer = await fetch(`https://api.example.com/pages/${id}`);
  return Response.json(await answer.json());
}
