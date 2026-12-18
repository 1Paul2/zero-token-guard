public class FilesController : Controller
{
    [HttpGet]
    public IActionResult Read(string name)
    {
        return Ok(System.IO.File.ReadAllText(Path.Combine("/srv/files", name)));
    }
}
