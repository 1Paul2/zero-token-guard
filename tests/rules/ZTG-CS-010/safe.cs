public class Accounts
{
    public string Hash(User user, string password)
    {
        return new PasswordHasher<User>().HashPassword(user, password);
    }
}
