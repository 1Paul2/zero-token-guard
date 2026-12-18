public class ClientFactory
{
    public HttpClient Create()
    {
        return new HttpClient(new HttpClientHandler());
    }
}
