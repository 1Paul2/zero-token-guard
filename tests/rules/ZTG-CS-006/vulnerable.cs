public class SessionStore
{
    public object Load(Stream input)
    {
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(input);
    }
}
