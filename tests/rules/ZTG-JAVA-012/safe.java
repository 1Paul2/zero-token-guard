class Accounts {
    String hash(String password) {
        return new BCryptPasswordEncoder().encode(password);
    }
}
