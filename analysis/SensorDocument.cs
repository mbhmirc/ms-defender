// Read the saved JSON as data only. FeedDocument rejects root arrays,
// repeated keys (including case aliases), invalid escapes and trailing input.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.IO;

    public static class SensorDocument
    {
        static readonly string[] keys={"orgId","mdeAadTenantId","vortexGeoLocation","partnerGeoLocation"};

        public static Dictionary<string,string> Read(string text,bool mapping)
        {
            var doc=new FeedDocument(new StringReader(text)).Descriptor();
            if (doc.ContainsKey("body"))
            {
                if (mapping) throw new InvalidDataException("Unexpected wrapper.");
                foreach (string key in keys)
                    if (doc.ContainsKey(key)) throw new InvalidDataException("Ambiguous wrapper.");
                var body=doc.Value("body");
                doc=body is string?new FeedDocument(new StringReader((string)body)).Descriptor():body as JsonFields;
                if (doc==null || doc.ContainsKey("body")) throw new InvalidDataException("Invalid body.");
            }
            // Preserve a present but invalid value as null. It must not be
            // treated as an absent source during the comparison.
            var result=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            foreach (string key in keys)
                if (doc.ContainsKey(key)) result.Add(key,doc.Value(key) as string);
            return result;
        }
    }
}
