public class UsersController : Controller
{
    [HttpGet]
    public IActionResult Find(string name)
    {
        var command = new SqlCommand("SELECT * FROM Users WHERE Name = @name", connection);
        command.Parameters.AddWithValue("@name", name);
        return Ok(command.ExecuteScalar());
    }
}
