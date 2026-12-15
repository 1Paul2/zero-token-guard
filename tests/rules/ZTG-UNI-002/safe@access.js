function remove(user) {
  // only admins
  if (user.role === "admin") {
    deleteAccount(user);
  }
}
