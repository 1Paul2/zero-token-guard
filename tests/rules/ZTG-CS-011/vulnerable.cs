public class Tokens
{
    public string NewResetToken()
    {
        var random = new Random();
        return random.Next().ToString("x");
    }
}
