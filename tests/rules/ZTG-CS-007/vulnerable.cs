public class Importer
{
    public XmlReader Open(Stream input)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse,
            XmlResolver = new XmlUrlResolver(),
        };
        return XmlReader.Create(input, settings);
    }
}
