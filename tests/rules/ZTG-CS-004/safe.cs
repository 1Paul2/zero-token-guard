public class FilesController : Controller
{
    [HttpGet]
    public IActionResult Read(string name)
    {
        var file = Path.GetFileName(name);
        return Ok(System.IO.File.ReadAllText(Path.Combine("/srv/files", file)));
    }
}
