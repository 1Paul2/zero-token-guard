public class PageController : Controller
{
    [HttpGet]
    public IActionResult Hello(string name)
    {
        return Content("<h1>Hello " + name + "</h1>", "text/html");
    }
}
