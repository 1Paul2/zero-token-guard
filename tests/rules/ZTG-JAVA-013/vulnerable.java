class Tokens {
    String resetToken() {
        Random random = new Random();
        return Long.toHexString(random.nextLong());
    }
}
