function webAddress(value) {
  const { protocol } = new URL(value);
  return protocol === "http:" || protocol === "https:" ? value : "#";
}

export function Profile({ user }) {
  return <a href={webAddress(user.website)}>{user.name}</a>;
}
