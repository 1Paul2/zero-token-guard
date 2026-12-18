public class AccountController : Controller
{
    [HttpGet]
    public IActionResult Done(string returnUrl)
    {
        return LocalRedirect(returnUrl);
    }
}
