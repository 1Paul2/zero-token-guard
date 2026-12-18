class SessionStore {
    Session load(InputStream input) throws Exception {
        return new ObjectMapper().readValue(input, Session.class);
    }
}
