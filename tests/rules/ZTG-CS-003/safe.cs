public class ToolsController : Controller
{
    [HttpPost]
    public IActionResult Ping(string host)
    {
        var start = new ProcessStartInfo("ping");
        start.ArgumentList.Add(host);
        Process.Start(start);
        return Ok();
    }
}
