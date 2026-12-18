public class Tokens
{
    public string NewResetToken()
    {
        return Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    }
}
