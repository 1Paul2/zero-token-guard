class OrderServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM orders WHERE id = ?");
        statement.setString(1, request.getParameter("id"));
        statement.executeQuery();
    }
}
