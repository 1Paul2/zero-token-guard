export function compile(body: string) {
  return new Function("data", body);
}
