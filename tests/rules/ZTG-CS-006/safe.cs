public class SessionStore
{
    public Session Load(Stream input)
    {
        return JsonSerializer.Deserialize<Session>(input);
    }
}
