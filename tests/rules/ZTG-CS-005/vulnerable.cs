public class PreviewController : Controller
{
    [HttpGet]
    public async Task<IActionResult> Preview(string url)
    {
        return Ok(await httpClient.GetStringAsync(url));
    }
}
