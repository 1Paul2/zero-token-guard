class OrderServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String id = request.getParameter("id");
        Statement statement = connection.createStatement();
        statement.executeQuery("SELECT * FROM orders WHERE id = " + id);
    }
}
