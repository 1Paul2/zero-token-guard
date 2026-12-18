public class UsersController : Controller
{
    public IActionResult Find([FromQuery] string name)
    {
        return Ok(db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}").ToList());
    }
}
