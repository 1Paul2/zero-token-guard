export async function weather(city) {
  return fetch(`http://api.example.com/weather?city=${encodeURIComponent(city)}`);
}
