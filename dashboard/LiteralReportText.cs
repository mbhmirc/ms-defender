// PowerShell 7 before ConvertFrom-Json -DateKind converts date-like JSON
// strings to DateTime and may change their zone or fractional precision.
// Restore only converted leaves. Keep the cmdlet's objects and number types.
namespace DefenderEvidence
{
    using System;
    using System.Management.Automation;
    using System.Text.Json;

    public static class LiteralReportText
    {
        public static void Restore(PSObject report,string source)
        {
            using (var doc=JsonDocument.Parse(source))
                RestoreNode(report,doc.RootElement);
        }

        static void RestoreNode(object value,JsonElement raw)
        {
            var obj=value as PSObject;
            if (obj!=null && raw.ValueKind==JsonValueKind.Object)
            {
                System.Collections.Generic.HashSet<string> dates=null;
                foreach (var pair in raw.EnumerateObject())
                {
                    var field=obj.Properties[pair.Name];
                    if (field==null || !(field is PSNoteProperty) || field.Name!=pair.Name)
                        throw new InvalidOperationException("Ambiguous report property.");
                    object child=field.Value;
                    if (dates!=null && dates.Contains(pair.Name))
                        throw new InvalidOperationException("Repeated timestamp property.");
                    if (child is DateTime)
                    {
                        if (dates==null) dates=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
                        dates.Add(pair.Name);
                        field.Value=pair.Value.GetString();
                    }
                    else if (child is PSObject || child is object[]) RestoreNode(child,pair.Value);
                }
            }
            else if (value is object[] && raw.ValueKind==JsonValueKind.Array)
            {
                var items=(object[])value;
                if (items.Length!=raw.GetArrayLength()) throw new InvalidOperationException("Invalid report array.");
                int index=0;
                foreach (var entry in raw.EnumerateArray())
                {
                    object child=items[index];
                    if (child is DateTime) items[index]=entry.GetString();
                    else if (child is PSObject || child is object[]) RestoreNode(child,entry);
                    index++;
                }
            }
        }
    }
}
