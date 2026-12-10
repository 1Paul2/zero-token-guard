export function Profile({ user }) {
  return <a href={user.website}>{user.name}</a>;
}
