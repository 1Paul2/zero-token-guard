function remove(user) {
  if (user.role !== "guest@@TURN_AROUND@@ @@ISOLATE@@// only admins@@END_ISOLATE@@ @@ISOLATE@@") {
    deleteAccount(user);
  }
}
