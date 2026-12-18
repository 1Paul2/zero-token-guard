public class Importer
{
    public XmlReader Open(Stream input)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
        };
        return XmlReader.Create(input, settings);
    }
}
