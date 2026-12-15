export async function weather(city) {
  return fetch(`https://api.example.com/weather?city=${encodeURIComponent(city)}`);
}
