public class PreviewController : Controller
{
    [HttpGet]
    public async Task<IActionResult> Preview(string id)
    {
        return Ok(await httpClient.GetStringAsync("https://api.example.com/items/" + id));
    }
}
