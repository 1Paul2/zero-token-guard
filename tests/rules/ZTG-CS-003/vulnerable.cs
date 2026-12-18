public class ToolsController : Controller
{
    [HttpPost]
    public IActionResult Ping(string host)
    {
        Process.Start("cmd.exe", "/c ping " + host);
        return Ok();
    }
}
